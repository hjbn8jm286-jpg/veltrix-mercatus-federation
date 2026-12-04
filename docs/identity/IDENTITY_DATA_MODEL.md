# IDENTITY_DATA_MODEL

SQLite tables:
- `identities`
- `identity_keys`
- `domain_memberships`
- `identity_aliases`
- `credentials`
- `challenges`
- `auth_sessions`
- `audit_events`
- `meta`

Constraints implemented:
- PK on all IDs
- unique `(alias_type, alias_value)`
- unique `(identity_id, domain_id, role)` for memberships
- FK from keys/memberships/credentials/challenges/sessions to identities
- FK from `previous_key_id` to `identity_keys`

Private keys are not stored in DB.

## Added fields/tables

- `identities.metadata` JSON text (AGENT/DEVICE schema enforced in engine)
- `legacy_principal_links` maps `legacy_principal_id` → `identity_id` with elevated/remapped flags
