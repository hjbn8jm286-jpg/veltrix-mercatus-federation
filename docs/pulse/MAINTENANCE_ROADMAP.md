# Pulse Maintenance Roadmap

## Priority lanes

| Priority | Meaning | Items |
|----------|---------|-------|
| P0 | Security / unexplained durable loss / cross-domain authz | none open at Phase 4.1 seal |
| P1 | Long soak stability, revoke timing, queue recovery | PULSE-SOAK-001 |
| P2 | Scale, LAN, harness hygiene | PULSE-SCALE-004, PULSE-LAN-005, PULSE-TEST-002 |

## During Phase 5

- Do not break Phase 4 stable HTTP/NATS contracts without a dedicated Pulse fix commit.
- Re-run before Phase 5 final accept: full Pulse tests, E2E, broker restart, WS revoke (if exercised), **≥30m soak**.
- Short clean soaks do not close PULSE-SOAK-001.
