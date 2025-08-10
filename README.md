# Vaultwarden Export Optimizer

Python tool to optimize (self-hosted) Vaultwarden / Bitwarden JSON exports.

## Features

- Merge entries sharing identical (username, password, primary domain) into a single login.
- Simplify names by stripping subdomains: `accounts.example-app.com` -> `example-app.com`.
- Further simplify domains by dropping TLD when only one TLD variant exists for that base (even if multiple entries share it): `sample.org` -> `Sample`, `shop.example.com` -> `Shop Example`. If multiple TLDs (e.g. `example.com` & `example.de`) appear, full domains are kept.
- Deduplicate URIs & FIDO2 credentials.
- Preserve all TOTP secrets; conflicting secrets annotated in the `notes` field.
- Merge android:// app entries with matching web entries automatically (disable with `--no-merge-android`).
- Prune orphan signup duplicates (missing username) by default (disable with `--no-prune-orphans`).
- Generate a concise optimization report.

## Usage

Install dependency (optional but recommended for accurate domain parsing):
```
pip install -r requirements.txt
```

Run (example filenames):
```
python optimize_vault.py bitwarden_export_YYYYMMDDHHMMSS.json -o optimized.json --report report.txt
```

Flags:
```
--no-merge            Disable merging (just simplify names)
--no-simplify         Disable name simplification
--in-place            Overwrite input file
--report FILE         Write human-readable stats
--no-prune-orphans    Keep orphan (username-missing) duplicates (pruning ON by default)
--no-merge-android    Keep android:// and web entries separate (android merging ON by default)
```

## Additional Optimization Ideas

Potential future enhancements (not yet implemented):
1. Detect reused passwords across different domains & emit a security report.
2. Identify very old passwords (e.g., >1 year) and tag them for rotation.
3. Flag entries with missing TOTP where service is known to support 2FA (via curated list).
4. Normalize usernames (consistent casing for emails) & add secondary emails into notes.
5. Detect and merge entries differing only by localized signup/login URLs.
6. Convert android:// scheme entries into canonical https:// web equivalents when a mapping exists.
7. Remove obviously broken placeholder passwords (null/empty) into a separate section for cleanup.
8. Export a CSV summary (domain, username, has_totp, fido2_count, password_len, reused_count).

Contributions or requests welcome—adjust the script as needed.

## Security & Hardening

This repository intentionally excludes sensitive data:
- All vault exports and reports reside under `vault_data/` which is `.gitignore`d.
- Example domains in this README are synthetic / generic.

Recommended hardening steps (already partially implemented):
1. Pre-commit hook blocks committing Bitwarden exports or obvious secrets.
2. Avoid pasting real usernames/emails into code or commit messages.
3. Always backup original exports before running transformations.
4. Inspect the diff output and review changes before re-importing.

### Pre-commit Protection

Install tooling:
```
pip install pre-commit
pre-commit install
```

The included hook will reject commits that stage:
- Files matching `bitwarden_export*.json` or residing in `vault_data/`.
- Potential private keys, AWS-style access keys, or lines containing JSON password fields.

You can run it manually:
```
pre-commit run --all-files
```

If you truly need to force add a file (not recommended for secrets), you can bypass with `--no-verify`, but consider redacting instead.

### Disclaimer

Always keep a secure, offline backup of your original export before modifying or re-importing it. Review the merged output for correctness, especially for services where multiple accounts intentionally share credentials.
