# DOMAIN_DATA_MODEL

Permanent identity: `domain_id` (UUID). Labels (`domain_label`, `full_domain_name`) are naming projections.

## Fields (schema_version 1.0.0)

See mandate §3. Stored in SQLite `domains` table as JSON text for policy/quota objects.

## Relationships

- `parent_domain_id` nullable (roots)
- `root_domain_id` always set (self for roots)
- depth integer; child_count maintained on parent

## Related tables

charters, charter_revisions, delegations, audit_events
