# Genesis 0.1.0 Design (Phase 1)

**Status:** Approved by user mandate 2026-11-29 («现在正式执行»).  
**Stack binding:** Extend Phase 0 Python stdlib HTTP core; add SQLite persistence; localhost-only.

## Approaches considered

| Approach | Pros | Cons |
|----------|------|------|
| A. FastAPI + Postgres | Rich OpenAPI | New deps; diverges Phase 0 |
| **B. stdlib HTTP + SQLite (chosen)** | Zero install; matches Phase 0; portable dual-instance | Manual routing |
| C. Embed in Bridge | Convenient | Violates isolation / Bridge freeze |

## Design summary

- **domain_id** = UUID4 (immutable); DNS names are mutable labels.
- **Store:** per-instance SQLite (`VF_DATA_DIR`), WAL; unique `(parent_id, label)`.
- **Auth:** bearer tokens → principal_id (Phase 1 local; Identity Phase 2 reserved — not claimed complete).
- **AuthZ:** server-side capability checks on every mutating API; UI/CLI cannot bypass.
- **Charter:** JSON document with version + audit; cannot exceed parent resource bounds.
- **Fork vs migrate:** fork = new IDs; migration plan retains ID (config-level only).
- **DNS:** logical `.test` namespace only; no public DNS/mail claims.
- **Vault/E2E/Identity crypto:** interfaces + `unimplemented` flags only.

## Out of scope

Phase 2 Identity crypto, Phase 3 Vault, Phase 6 Treaty federation wire, Bridge edits.
