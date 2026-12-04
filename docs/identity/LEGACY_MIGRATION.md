# LEGACY_MIGRATION

Maps Phase 1 development bearer principals (`prin-*`) onto cryptographic identities.

Flow:
1. `POST /v1/identity/legacy/migrate` creates a pending identity + `legacy_principal_links` row (`elevated=0`)
2. Challenge-response activates the identity and flips the link to `active`
3. Optional `POST /v1/identity/{id}/legacy/remap-genesis` rewrites matching Genesis `owner_id` / `administrator_ids` strings

Hard guarantees for 0.1.0:
- no automatic privilege elevation
- identity sessions still have `roles=[]`
- `federation.operator` is **not** inherited from the old bearer token
- remap only changes ID bindings; it does not grant operator capability

CLI:
- `veltrix identity legacy migrate --principal-id prin-... --name ...`
- `veltrix identity legacy links`
- `veltrix identity legacy remap-genesis <identity_id>`
