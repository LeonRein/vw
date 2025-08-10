#!/usr/bin/env python3
"""Vaultwarden (Bitwarden) JSON export optimizer.

Features implemented:
1. Merge duplicate/near-duplicate login entries that share (username, password, primary domain).
2. Simplify entry names by stripping subdomains (accounts.epicgames.com -> epicgames.com).
3. Deduplicate and union URIs, FIDO2 credentials, and collection IDs while merging.
4. Preserve TOTP secrets; if conflicting TOTPs are found in a merge group they are appended to notes.
5. Generate a human-readable merge report (optional).

Usage:
  python optimize_vault.py export.json -o optimized.json --report report.txt

By default performs merging & name simplification. Use --no-merge or --no-simplify to disable pieces.

Safety:
  The script never overwrites input. Output path required (or --in-place) to save modifications.
"""
from __future__ import annotations

import argparse
import copy
import dataclasses as dc
import datetime as dt
import hashlib
import json
import os
import sys
import textwrap
from collections import defaultdict
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

try:
    import tldextract  # type: ignore
except ImportError:  # pragma: no cover - fallback
    tldextract = None  # type: ignore


# ---------------- Domain utilities ---------------- #

PUBLIC_SUFFIX_FALLBACK_MULTI = {
    "co.uk", "com.au", "com.br", "com.ar", "co.nz", "co.jp", "co.kr", "com.sg",
}


def extract_host(raw_uri: str) -> Optional[str]:
    """Extract host from a Bitwarden URI entry string.

    Supports: http(s)://, android://, otpauth:// (ignored), custom schemes (ignored).
    Returns None if no host parseable.
    """
    if not raw_uri or not isinstance(raw_uri, str):
        return None
    # Strip surrounding spaces
    u = raw_uri.strip()
    # android://<fingerprint>@package/ -> host is after '@' until next '/'? We'll just skip those
    if u.startswith("http://") or u.startswith("https://"):
        # Basic parse without importing urllib (fast path)
        rest = u.split("://", 1)[1]
        host_port = rest.split("/", 1)[0]
        host = host_port.split("@")[-1]  # remove potential creds
        # Strip port
        host = host.split(":")[0]
        return host.lower() or None
    return None


def is_android_uri(u: str) -> bool:
    return isinstance(u, str) and u.startswith('android://')


def registrable_domain(host: str) -> str:
    """Return the registrable (e2LD) domain for host.

    Uses tldextract when available; otherwise heuristics: last 2 labels unless
    a known multi-part public suffix appears.
    """
    if not host:
        return host
    host = host.lower().strip('.')
    if tldextract is not None:
        ext = tldextract.extract(host)
        if ext.domain and ext.suffix:
            return f"{ext.domain}.{ext.suffix}".lower()
        if ext.domain:  # no suffix (local / intranet)
            return ext.domain.lower()
        return host
    # Fallback heuristic
    parts = host.split('.')
    if len(parts) <= 2:
        return host
    # Check multi-part suffix
    for n in (2, 3):  # check last 2 or 3 for multi-suffix
        if len(parts) >= n + 1:
            suffix = '.'.join(parts[-n:])
            if suffix in PUBLIC_SUFFIX_FALLBACK_MULTI:
                return '.'.join(parts[-(n + 1):])
    return '.'.join(parts[-2:])


def simplify_name(name: str) -> str:
    if not name or not isinstance(name, str):
        return name
    candidate = name.strip()
    # If looks like a hostname (contains dot, no spaces)
    if '.' in candidate and ' ' not in candidate:
        return registrable_domain(candidate)
    return candidate


def postprocess_names(items: List[Dict[str, Any]]):
    """Further refine names:
    - Optionally remove TLD (domain.suffix -> Domain) if unique after removal.
    - Capitalize first letter / words when removing TLD or when name is all lowercase.
    Heuristics avoid collisions.
    """
    # Collect prospective domain-based names pattern: domain.suffix (no spaces, one dot)
    # Collect domain -> list of items and base-> set of suffixes
    base_suffixes: Dict[str, set] = {}
    base_items: Dict[str, List[Dict[str, Any]]] = {}
    for it in items:
        nm = it.get('name') or ''
        if nm.count('.') == 1 and ' ' not in nm:
            base, suffix = nm.split('.', 1)
            if not base or not suffix:
                continue
            if not all(c.isalnum() or c in '-_' for c in base):
                continue
            bcf = base.casefold()
            base_suffixes.setdefault(bcf, set()).add(suffix.lower())
            base_items.setdefault(bcf, []).append(it)

    for bcf, suffix_set in base_suffixes.items():
        if len(suffix_set) != 1:
            continue  # multiple TLD variants exist
        base_items_list = base_items.get(bcf, [])
        if not base_items_list:
            continue
        base_original = base_items_list[0]['name'].split('.', 1)[0]
        base = base_original
        if '-' in base or '_' in base:
            parts = [p for p in base.replace('_', '-').split('-') if p]
            pretty = ' '.join(p.capitalize() if p else '' for p in parts)
        else:
            pretty = base[0].upper() + base[1:] if base else base
        for it in base_items_list:
            it['name'] = pretty


def apply_subdomain_descriptors(items: List[Dict[str, Any]]):
    """Assign Brand + Descriptor names for meaningful subdomains.

    Logic:
      - Inspect first HTTP(S) URI host per item.
      - Determine registrable domain (RD) and leading subdomain labels.
      - If group for a brand (base of RD) has at least one base variant (no subdomain or 'www')
        and at least one meaningful subdomain (not 'www'), then rename those subdomain items
        to 'Brand <Descriptor>' where Descriptor is TitleCase of the first non-www label.
      - Leaves existing item names for base variants so later postprocess_names can turn
        'brand.tld' into 'Brand'.
      - Skips items already having spaces in their name (assume user customized / already processed).
    """
    brand_groups: Dict[str, Dict[str, Any]] = {}
    # brand_groups[brand] = { 'base_items': [...], 'sub_items': [(item, descriptor_label), ...] }

    for it in items:
        name = it.get('name') or ''
        login = it.get('login') or {}
        if ' ' in name:  # already human friendly, skip
            continue
        # derive first http(s) host
        host = None
        for uo in (login.get('uris') or []):
            uri = uo.get('uri') if isinstance(uo, dict) else None
            if not uri:
                continue
            h = extract_host(uri)
            if h:
                host = h
                break
        if not host:
            continue
        rd = registrable_domain(host)
        if not rd or '.' not in rd:
            continue
        base = rd.split('.', 1)[0]
        # Determine subdomain portion
        if host.endswith(rd):
            sub_part = host[: -len(rd)].rstrip('.')
        else:
            sub_part = ''
        if sub_part == '':
            sub_labels = []
        else:
            sub_labels = [lbl for lbl in sub_part.split('.') if lbl]
        brand_entry = brand_groups.setdefault(base, {'base_items': [], 'sub_items': []})
        if not sub_labels or (len(sub_labels) == 1 and sub_labels[0] == 'www'):
            brand_entry['base_items'].append(it)
        else:
            # meaningful subdomain; take first label not www
            for lbl in sub_labels:
                if lbl == 'www':
                    continue
                descriptor = lbl
                break
            else:
                descriptor = sub_labels[0]
            brand_entry['sub_items'].append((it, descriptor))

    for base, grp in brand_groups.items():
        if not grp['base_items'] or not grp['sub_items']:
            continue  # need both base and descriptor to rename
        brand = base[0].upper() + base[1:] if base else base
        for it, descriptor in grp['sub_items']:
            # Only rename if current name still domain-like (no spaces, maybe dot) to avoid overriding custom names
            nm = it.get('name') or ''
            if ' ' in nm:
                continue
            # Basic title-case descriptor (split on -/_)
            if '-' in descriptor or '_' in descriptor:
                parts = [p for p in descriptor.replace('_', '-').split('-') if p]
                desc_pretty = ' '.join(p.capitalize() for p in parts)
            else:
                desc_pretty = descriptor.capitalize()
            it['name'] = f"{brand} {desc_pretty}"


# ---------------- Data structures ---------------- #

@dc.dataclass
class MergeGroup:
    key: Tuple[str, str, str]  # (username, password, primary_domain)
    items: List[Dict[str, Any]] = dc.field(default_factory=list)

    def merge(self) -> Dict[str, Any]:
        # Start from earliest creation item (deterministic) clone
        base = copy.deepcopy(sorted(self.items, key=lambda i: i.get('creationDate') or '')[0])
        # Collect unions
        all_names = [simplify_name(i.get('name')) for i in self.items if i.get('name')]
        primary_domain = self.key[2]
        if all(n == primary_domain for n in all_names if n):
            new_name = primary_domain
        else:
            # prefer shortest name containing primary_domain
            candidates = [n for n in all_names if primary_domain in (n or '')]
            new_name = min(candidates, key=len) if candidates else primary_domain
        base['name'] = new_name

        login = base.get('login') or {}
        # URIs
        uri_objs: List[Dict[str, Any]] = []
        seen_uri_hash = set()
        for item in self.items:
            l = item.get('login') or {}
            for uo in l.get('uris') or []:
                # Deduplicate by full uri string
                uri_val = uo.get('uri')
                if uri_val is None:
                    continue
                h = hashlib.sha1(uri_val.encode()).hexdigest()
                if h in seen_uri_hash:
                    continue
                seen_uri_hash.add(h)
                uri_objs.append(uo)
        login['uris'] = uri_objs

        # FIDO2 Credentials union by credentialId
        cred_map = {}
        for item in self.items:
            for cred in (item.get('login') or {}).get('fido2Credentials') or []:
                cid = cred.get('credentialId')
                if cid and cid not in cred_map:
                    cred_map[cid] = cred
        login['fido2Credentials'] = list(cred_map.values())

        # TOTP handling
        totps = { (item.get('login') or {}).get('totp') for item in self.items if (item.get('login') or {}).get('totp') }
        if len(totps) == 1:
            login['totp'] = next(iter(totps))
        elif len(totps) == 0:
            login['totp'] = None
        else:
            # Conflict – keep one (arbitrary) and put note
            chosen = sorted(totps)[0]
            login['totp'] = chosen
            note_lines = ["Merged entries had multiple TOTPs:"] + [f" - {t}" for t in sorted(totps)]
            existing_notes = base.get('notes') or ''
            base['notes'] = (existing_notes + '\n' if existing_notes else '') + '\n'.join(note_lines)

        # Username/password already identical by key. Ensure preserved.
        login['username'] = self.key[0] or login.get('username')
        login['password'] = self.key[1] or login.get('password')
        base['login'] = login

        # Combine collectionIds (list) if present
        coll_ids = []
        for item in self.items:
            cis = item.get('collectionIds') or []
            for c in cis:
                if c not in coll_ids:
                    coll_ids.append(c)
        base['collectionIds'] = coll_ids or None

        # Update metadata dates
        now_iso = dt.datetime.utcnow().replace(microsecond=0).isoformat() + 'Z'
        base['revisionDate'] = now_iso
        # creationDate keep earliest (already ensured by base selection)
        # id: keep base id (others will be effectively removed)
        return base


def build_merge_key(item: Dict[str, Any]) -> Optional[Tuple[str, str, str]]:
    login = item.get('login') or {}
    username = (login.get('username') or '').strip()
    password = (login.get('password') or '')
    if not password:  # avoid merging items without password (likely placeholders)
        return None
    # Determine primary domain from first http(s) uri
    hosts = []
    for uo in login.get('uris') or []:
        uri = uo.get('uri') if isinstance(uo, dict) else None
        host = extract_host(uri) if uri else None
        if host:
            hosts.append(host)
    if not hosts:
        return None  # can't classify
    # Choose shortest registrable domain (most generic) among hosts
    domains = [registrable_domain(h) for h in hosts]
    primary = min(domains, key=len)
    return (username, password, primary)


def enrich_android_pairs(items: List[Dict[str, Any]], annotate: bool = True):
    """Attach synthetic https URIs to android-only entries so they can merge with their
    web counterparts sharing the same (username,password).

    Strategy:
      1. Group items by (username,password)
      2. For any group containing at least one http(s) host entry and at least one android-only entry,
         derive primary domain from http(s) entries and append synthetic URI to android entries.
      3. If group has only android entries, attempt heuristic from package name (com.brand.app): brand.com
         only if that brand.com also exists elsewhere in dataset; prevents over-aggressive merging.
    """
    # Build global set of known web domains
    web_domains: set[str] = set()
    for it in items:
        login = it.get('login') or {}
        for uo in login.get('uris') or []:
            uri = uo.get('uri') if isinstance(uo, dict) else None
            h = extract_host(uri) if uri else None
            if h:
                web_domains.add(registrable_domain(h))

    groups: Dict[Tuple[str, str], List[Dict[str, Any]]] = {}
    for it in items:
        login = it.get('login') or {}
        user = (login.get('username') or '').strip()
        pwd = login.get('password') or ''
        if not pwd:
            continue
        groups.setdefault((user, pwd), []).append(it)

    for (user, pwd), group_items in groups.items():
        http_items = []
        android_only_items = []
        for it in group_items:
            login = it.get('login') or {}
            uris = login.get('uris') or []
            has_http = any((uo.get('uri') or '').startswith(('http://', 'https://')) for uo in uris if isinstance(uo, dict))
            has_android = any(is_android_uri(uo.get('uri')) for uo in uris if isinstance(uo, dict))
            if has_android and not has_http:
                android_only_items.append(it)
            if has_http:
                http_items.append(it)

        if not android_only_items:
            continue

        target_domain: Optional[str] = None
        if http_items:
            # Derive domain from first http item
            for it in http_items:
                login = it.get('login') or {}
                for uo in login.get('uris') or []:
                    uri = uo.get('uri') if isinstance(uo, dict) else None
                    host = extract_host(uri) if uri else None
                    if host:
                        target_domain = registrable_domain(host)
                        break
                if target_domain:
                    break
        else:
            # Heuristic using package reverse domain if plausible
            # Collect candidate brand parts from android package names
            brand_counts: Dict[str, int] = {}
            for it in android_only_items:
                login = it.get('login') or {}
                for uo in login.get('uris') or []:
                    uri = uo.get('uri') if isinstance(uo, dict) else None
                    if not uri:
                        continue
                    if not is_android_uri(uri):
                        continue
                    # android://FINGERPRINT@com.brand.app/
                    after_at = uri.split('@', 1)[-1]
                    pkg = after_at.strip('/').split('/', 1)[0]
                    parts = pkg.split('.')
                    if len(parts) >= 2:
                        brand = parts[1]
                        brand_counts[brand] = brand_counts.get(brand, 0) + 1
            # choose most common brand that exists as domain in dataset
            for brand, _count in sorted(brand_counts.items(), key=lambda x: -x[1]):
                candidate_domain = f"{brand}.com"
                if candidate_domain in web_domains:
                    target_domain = candidate_domain
                    break
        if not target_domain:
            continue
        # Attach synthetic URI
        for it in android_only_items:
            login = it.get('login') or {}
            uris = list(login.get('uris') or [])
            # Avoid duplicating if already added
            if any((uo.get('uri') or '').startswith('https://'+target_domain) for uo in uris if isinstance(uo, dict)):
                continue
            uris.append({'match': None, 'uri': f'https://{target_domain}/'})
            login['uris'] = uris
            if annotate:
                note = it.get('notes') or ''
                addition = f"Synthetic URI added for merge: https://{target_domain}/"
                if addition not in note:
                    it['notes'] = (note + '\n' if note else '') + addition
            it['login'] = login


def _parse_iso(ts: Optional[str]) -> Optional[dt.datetime]:
    if not ts or not isinstance(ts, str):
        return None
    # Basic Z suffix handling
    try:
        if ts.endswith('Z'):
            ts = ts[:-1]
            return dt.datetime.fromisoformat(ts)
        return dt.datetime.fromisoformat(ts)
    except Exception:
        return None


def detect_orphans(items: List[Dict[str, Any]], proximity_seconds: int = 300) -> List[str]:
    """Detect orphan entries: missing username, same domain as another entry with username
    created within proximity window. Return list of item IDs considered orphans.
    Does not mutate items.
    """
    # Map domain -> list of (item, time, has_username)
    domain_map: Dict[str, List[Tuple[Dict[str, Any], Optional[dt.datetime], bool]]] = {}
    for it in items:
        login = it.get('login') or {}
        uname = (login.get('username') or '').strip()
        # derive domain from first http(s) uri
        hosts = []
        for uo in login.get('uris') or []:
            uri = uo.get('uri') if isinstance(uo, dict) else None
            h = extract_host(uri) if uri else None
            if h:
                hosts.append(h)
        if not hosts:
            continue
        dom = registrable_domain(hosts[0])
        domain_map.setdefault(dom, []).append((it, _parse_iso(it.get('creationDate')), bool(uname)))

    orphan_ids: List[str] = []
    for dom, lst in domain_map.items():
        # Separate missing vs present usernames
        with_user = [t for t in lst if t[2]]
        without_user = [t for t in lst if not t[2]]
        if not with_user or not without_user:
            continue
        for orphan_item, orphan_time, _ in without_user:
            if orphan_item.get('login', {}).get('password') is None:
                continue  # skip if no password at all
            # Check proximity to any with_user
            for candidate_item, cand_time, _ in with_user:
                if orphan_time and cand_time:
                    delta = abs((cand_time - orphan_time).total_seconds())
                    if delta <= proximity_seconds:
                        oid = orphan_item.get('id')
                        if oid:
                            orphan_ids.append(oid)
                            break
    return orphan_ids


def optimize(data: Dict[str, Any], do_merge: bool = True, simplify_names: bool = True, prune_orphans: bool = False, merge_android: bool = False):
    items: List[Dict[str, Any]] = data.get('items') or []
    original_count = len(items)
    merge_groups: Dict[Tuple[str, str, str], MergeGroup] = {}
    skipped_no_key = 0
    if merge_android:
        enrich_android_pairs(items)

    if do_merge:
        unmergeable: List[Dict[str, Any]] = []
        for item in items:
            key = build_merge_key(item)
            if key is None:
                skipped_no_key += 1
                unmergeable.append(item)
                continue
            merge_groups.setdefault(key, MergeGroup(key)).items.append(item)

        merged_items: List[Dict[str, Any]] = []
        merged_out = 0
        for g in merge_groups.values():
            if len(g.items) == 1:
                merged_items.append(g.items[0])
            else:
                merged_out += len(g.items) - 1
                merged_items.append(g.merge())
        # Append the unmergeable items untouched
        merged_items.extend(unmergeable)
        items = merged_items
    else:
        merged_out = 0

    # Name simplification pass (independent of merging)
    if simplify_names:
        for item in items:
            nm = item.get('name')
            if nm:
                simple = simplify_name(nm)
                item['name'] = simple
    # Introduce brand + subdomain descriptor naming before final domain postprocessing
    apply_subdomain_descriptors(items)
    # Additional post processing (remove TLDs when safe, capitalization)
    postprocess_names(items)

    # Orphan detection (before final assignment, operate on current items list)
    orphan_ids = detect_orphans(items)
    pruned_orphans = 0
    if prune_orphans and orphan_ids:
        new_items = []
        for it in items:
            if it.get('id') in orphan_ids:
                pruned_orphans += 1
            else:
                new_items.append(it)
        items = new_items

    data['items'] = items
    return {
        'original': original_count,
        'final': len(items),
        'merged_removed': merged_out,
        'skipped_unmergeable': skipped_no_key,
        'orphans_detected': len(orphan_ids),
        'orphans_pruned': pruned_orphans,
    }


def load_json(path: str) -> Dict[str, Any]:
    with open(path, 'r', encoding='utf-8') as f:
        return json.load(f)


def save_json(path: str, data: Dict[str, Any]):
    with open(path, 'w', encoding='utf-8') as f:
        json.dump(data, f, ensure_ascii=False, indent=2)
        f.write('\n')


def write_report(path: str, stats: Dict[str, Any]):
    lines = [
        'Vaultwarden Optimization Report',
        '=' * 32,
        f"Original item count : {stats['original']}",
        f"Final item count    : {stats['final']}",
        f"Merged items removed: {stats['merged_removed']}",
        f"Skipped (no key)    : {stats['skipped_unmergeable']}",
    f"Orphans detected    : {stats.get('orphans_detected', 0)}",
    f"Orphans pruned      : {stats.get('orphans_pruned', 0)}",
        '',
        'Notes:',
    '- Items without both password and at least one HTTP(S) URI are kept (previous bug caused them to be dropped; now fixed).',
        '- Names simplified by trimming to registrable domain when they looked like hostnames.',
        '- Multiple TOTP secrets in a merge group were preserved in notes.',
    '- Orphan pruning only removes entries missing username that appeared to be transient duplicates.',
    ]
    with open(path, 'w', encoding='utf-8') as f:
        f.write('\n'.join(lines))


def parse_args(argv: Sequence[str]) -> argparse.Namespace:
    p = argparse.ArgumentParser(description='Optimize Vaultwarden (Bitwarden) JSON export.')
    p.add_argument('input', help='Path to export JSON file')
    p.add_argument('-o', '--output', help='Path to write optimized JSON (default: <input>_optimized.json)')
    p.add_argument('--report', help='Write a human-readable report to this path')
    p.add_argument('--no-merge', action='store_true', help='Disable merging of duplicate entries')
    p.add_argument('--no-simplify', action='store_true', help='Disable simplification of names')
    p.add_argument('--in-place', action='store_true', help='Overwrite the input file with optimized data')
    # Default ON behaviors with opt-out flags
    p.add_argument('--no-prune-orphans', dest='prune_orphans', action='store_false', help='Disable pruning of orphan (username-missing) duplicate entries (enabled by default)')
    p.add_argument('--no-merge-android', dest='merge_android', action='store_false', help='Disable merging of android:// app entries with web counterparts (enabled by default)')
    p.set_defaults(prune_orphans=True, merge_android=True)
    return p.parse_args(argv)


def main(argv: Sequence[str] | None = None):
    ns = parse_args(argv or sys.argv[1:])
    data = load_json(ns.input)
    stats = optimize(
        data,
        do_merge=not ns.no_merge,
        simplify_names=not ns.no_simplify,
        prune_orphans=ns.prune_orphans,
        merge_android=ns.merge_android,
    )

    if ns.in_place:
        out_path = ns.input
    else:
        out_path = ns.output or f"{os.path.splitext(ns.input)[0]}_optimized.json"
    save_json(out_path, data)
    if ns.report:
        write_report(ns.report, stats)

    print(json.dumps(stats, indent=2))
    print(f"Optimized file written to: {out_path}")
    if ns.report:
        print(f"Report written to: {ns.report}")
    # Suggest installing tldextract if not present
    if tldextract is None:
        print("(Tip) Install 'tldextract' for more accurate domain parsing: pip install tldextract", file=sys.stderr)


if __name__ == '__main__':  # pragma: no cover
    main()
