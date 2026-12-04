# IDENTITY_ARCHITECTURE

Phase 2 Identity 0.1.0 uses:
- stdlib HTTP server in `core/`
- SQLite WAL for independent identity state
- `cryptography` Ed25519 for signatures
- encrypted PEM private keys, with platform secret backend (`security` Keychain on macOS, file fallback in tests)
- session tokens issued only after challenge-response verification

Current integration:
- `/v1/identity/*` endpoints served by `veltrix_identity.api.IdentityAPI`
- Genesis bearer auth upgraded to accept identity-backed session tokens
- Genesis domain owner/admin still stored on domain rows; when authenticated through Identity, those IDs are real `identity_id` values
- Domain membership records are independent in Identity DB; optional admin binding mirrors into Genesis admin list
- Admin UI is a real self-service client over the same HTTP API; browser signing is intentionally not used, so session bootstrap remains CLI-first in Phase 2

Not implemented in Phase 2:
- Vault-grade custody and backup
- cross-server private key migration
- end-to-end message encryption
- Treaty federation wire protocol

## Metadata and legacy bridge

AGENT/DEVICE metadata is stored on the identity row and validated at create/update time.
Phase 1 bearer principals can be linked through `legacy_principal_links` without inheriting operator roles.
Genesis owner/admin ID remapping is an explicit post-activation step.
