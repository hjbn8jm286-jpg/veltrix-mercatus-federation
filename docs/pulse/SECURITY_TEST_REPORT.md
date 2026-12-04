# Pulse Security Test Report

Date: 2026-11-29  
Branch: `phase4-pulse`  
Environment: macOS 26.7.3 arm64, Python 3.9.6, nats-server 2.10.24, localhost only

## Results (executed)

| Test | Result |
|------|--------|
| Unauthenticated publish | PASS (401 invalid token when tokens missing / bad token) |
| Cross-domain publish | PASS (403 Phase 6 refused) |
| Global wildcard subscribe `>` | PASS (403) |
| Residual wildcard subscribe `vf.v1.dom.>` | PASS (unit AuthzError) |
| Ciphertext required | PASS |
| Plaintext field rejected | PASS |
| Broker holds_user_private_keys | PASS (`false` in health) |
| Status API omits raw misuse as plaintext | PASS (ciphertext opaque; no plaintext field) |
| Rate limit overflow | PASS |
| Dedupe / idempotent publish | PASS |
| Phase 0–3 regression | PASS **43/43** |
| Pulse automated suite | PASS **12/12** |

## Not yet fully automated in this pass

- Full HPKE seal → Pulse → open round-trip with live Sidecar (opaque ciphertext routing verified; Sidecar path inherits Phase 3 tests)
- MLS member-remove decrypt denial over Pulse subjects (inherits Vault suite; Pulse transports opaque frames)
- WebSocket auth entry (path reserved; HTTP + NATS Core proven)
- Hardware HSM / independent audit (still open from Phase 3)

## Honest posture

`hardware_hsm=false`, `audit_status=not_performed`, `production_clearance=false`.
