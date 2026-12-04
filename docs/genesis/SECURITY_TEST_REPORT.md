# SECURITY_TEST_REPORT

Executed via `tests/test_genesis.py` (real engine, not mocks):

- Unauth/outsider cannot create roots (HTTP 403)
- Root A cannot create under Root B
- Delegation required for non-admin create; revoke stops further create
- Cannot redelegate without allow_redelegate; cannot grant missing perms
- Duplicate sibling labels → conflict; reserved/illegal labels rejected
- Depth/quota exceeded → forbidden
- Concurrent same-label → exactly one success
- Dual SQLite instances cannot see each other's domain_ids
- Cascade delete refused

Bridge/MedCore not modified.
