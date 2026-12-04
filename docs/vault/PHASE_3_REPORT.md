# PHASE_3_REPORT — Vault 0.1.0

**Phase 3: Development Complete** (pending user accept)  
**Hardware HSM: Pending Hardware Validation** (`hardware_hsm=false`)  
**Independent Audit: Not Performed** (`audit_status=not_performed`)  
**Production Clearance: False**

Not a production-grade release. Not independently audited. Phase 4 Pulse is not authorized.

## Baseline

- Repository: `veltrix-federation` only (MedCore / Bridge untouched)
- Branch: `phase3-vault`
- Phase 3 start rollback: `da2d0d77c3be85ceb5af4831e622894c08126f4d`
- Phase 3 freeze commit: `9bbe21b670784c69bac9fbc2f38571077501d95a`
- Rollback tag: `phase3-vault-dev-complete`

## Core verification (must not be “42/42” only)

| Item | Evidence |
|------|----------|
| HPKE 1:1 E2E | `TestVaultSidecarE2E.test_hpke_roundtrip_control_plane_cannot_decrypt` — hpke-rs X25519/HKDF-SHA256/ChaCha20-Poly1305; control plane has ciphertext only |
| RFC 9420 MLS | OpenMLS 0.10.0-rc.1 suite `MLS_128_DHKEMX25519_CHACHA20POLY1305_SHA256_Ed25519`; `test_mls_create_add_encrypt_decrypt` |
| Join / leave / epoch | create + add + welcome join; `mls.remove`; epoch in sidecar responses; group metadata `vault_groups.epoch` |
| Revoked member cannot decrypt new messages | `test_mls_remove_denies_future_decrypt` |
| Independent endpoint sidecar | `vault-sidecar` UDS listen; HMAC+ts+replay; same-euid peercred |
| Control plane cannot decrypt | `POST /v1/vault/envelopes/{id}/decrypt` → 403; sidecar refuses `vault.server_decrypt` |
| Domain key isolation | `test_domain_key_isolation` |
| Malicious public-key replace | unconfirmed encryption key change blocked |
| MLS rollback / replay | reusing a spent Welcome fails (`test_mls_create_add_encrypt_decrypt`) |
| Key rotate / revoke | `test_bootstrap_policy_and_register_rotate_revoke_key` |
| Encrypted backup / restore | `veltrix_vault.backup` ChaCha20-Poly1305 + HKDF-SHA256; sidecar file export remains endpoint-local |
| Dual instance | two Vault DBs + two sidecars HPKE; two sidecars MLS via DS ciphertext |
| Sidecar restart | `test_mls_survives_sidecar_restart` |
| Genesis + Identity regression | `unittest discover` includes `test_genesis` and `test_identity` |
| Dependency scan | recorded in evidence pack / this report (cargo/pip) |
| Performance | HPKE 20× seal+open p95 < 2.0s smoke (`test_hpke_latency_smoke`) — not a product SLO |

## HSM

PKCS#11 provider retained. `hardware_hsm` is **never** set true from `VF_HSM_KIND`. SoftHSM is software. Personal/Sovereign cannot use `server-hsm:` or server wrap. No god-mode decrypt.

## Independent audit

Program: `docs/vault/INDEPENDENT_AUDIT.md`. Evidence: `scripts/vault_audit_pack.py`. Attestation cannot self-pass. Status **not_performed**.

## Production blockers

See `docs/vault/PRODUCTION_BLOCKERS.md`. Development vs experimental vs production are distinct.

## Honesty

Development edition only. Do not ship as production security.
