# MIGRATION_SPEC

Identity Migration 0.1 provides:
- planning (`migration plan`)
- same-instance execution (`migration execute`)

Guarantees:
- permanent `identity_id` retained
- memberships enumerated independently from target domain
- migration does not auto-inherit target admin rights
- executed target membership is created as `member` with empty permissions by default
- target-side authorization is still required; migration does not bypass Genesis permissions

Deferred:
- encrypted private key export/import across servers
- encrypted message corpus migration
- cross-server trusted transfer and federation protocols
