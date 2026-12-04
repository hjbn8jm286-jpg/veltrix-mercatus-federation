# Phase 3 verification evidence (development edition)

This is lab evidence, not an independent audit report.

- Freeze commit: `9bbe21b670784c69bac9fbc2f38571077501d95a`
- Tag: `phase3-vault-dev-complete`
- Unittest: `python3 -m unittest discover -s tests -v` → **43/43 PASS** (2026-11-29)
- Genesis + Identity included in that discovery run
- OpenMLS `0.10.0-rc.1` crates.io checksum `dea5fe78df3a1fcfaa733896dffa9e16d2f3efb9d9d58ce4fff2e179b010d6fe`
- hpke-rs `0.8.1` checksum `cb3d62c3ce304a6ac89d584cdc8c619416bced26230a294df2ae7de1dc163a48`
- Python `cryptography` **50.0.2**
- `cargo-audit` / `pip-audit` **not installed** on this workstation; versions pinned in `vault-sidecar/Cargo.lock`
- HPKE smoke: 20 seal+open, p95 must be &lt; 2.0s (`test_hpke_latency_smoke`)
- `hardware_hsm`: false (no PKCS#11 module; env cannot force true)
- `independent_audit`: not_performed
- `production_clearance`: false

Generate a hashed pack (no private keys):

```
python3 scripts/vault_audit_pack.py --out /tmp/vf-vault-evidence.json
```

Do not commit `/tmp` packs or sidecar state JSON.
