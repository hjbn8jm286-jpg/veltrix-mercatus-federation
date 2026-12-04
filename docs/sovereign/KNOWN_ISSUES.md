# Pulse Known Issues

Status vocabulary: `open` | `mitigated` | `closed` | `wontfix` | `pending_investigation`

## PULSE-SOAK-001

| Field | Value |
|-------|-------|
| severity | P1 |
| status | pending_investigation |
| affected_module | Pulse soak / JetStream publish path |
| reproduction_steps | 1) Run 100k Fast stress on shared localhost NATS. 2) Immediately run `scripts/pulse_soak.py --seconds 1800 --rate 15`. |
| evidence_reference | `docs/pulse/evidence/pulse-soak-30m.json` (sent=17522, fail=7523, ok=false); contrast `docs/pulse/evidence/pulse-soak-quick.json` (fail=0 after broker restart) |
| root_cause | **Pending investigation.** Historical soak harness swallowed exceptions (no fail_classes). Leading hypotheses: JetStream publish errors / reconnect gaps / store contention after prior 100k load. Not classified as unexplained loss of already-persisted messages. |
| workaround | Restart broker between heavy stress and soak; use improved soak harness with `fail_classes`. |
| target_fix_phase | Pulse maintenance (during/after Phase 5) |
| acceptance_criteria | Fresh 30m+ soak with fail_classes; either fail=0 or root cause proven and fixed; short soak must not substitute. |

## PULSE-TEST-002

| Field | Value |
|-------|-------|
| severity | P2 |
| status | mitigated |
| affected_module | Test harness / NATS readiness |
| reproduction_steps | Start unittest/E2E while nats-server not listening; observe ConnectionRefused, skipped live tests, or brittle JSON parse wrappers. |
| evidence_reference | Terminal logs during Phase 4.1 (NATS refused; 55 OK skipped=3; later 57/57 with NATS up) |
| root_cause | Tests depended on ambient broker without hard readiness gate; one-off shell parse scripts failed independently of product. |
| workaround | Start `scripts/pulse_broker.sh a` first; treat skips explicitly. |
| target_fix_phase | Pulse maintenance |
| acceptance_criteria | Broker readiness check before live suites; skip counts reported; no silent all-green via skips. |

## PULSE-WS-003

| Field | Value |
|-------|-------|
| severity | P2 |
| status | closed |
| affected_module | Pulse WebSocket |
| reproduction_steps | `tests/test_pulse_websocket.py` with live NATS |
| evidence_reference | WS welcome/subscribe/publish/push/plaintext-reject/ping; `docs/pulse/WEBSOCKET_SPEC.md` |
| root_cause | n/a — implemented in 4.1 (`websocket.py`, `ws_hub.py`, `/v1/pulse/ws`) |
| workaround | n/a |
| target_fix_phase | n/a |
| acceptance_criteria | Real RFC6455 path with auth + ciphertext push — **met** |

## PULSE-SCALE-004

| Field | Value |
|-------|-------|
| severity | P2 |
| status | open |
| affected_module | Stress coverage |
| reproduction_steps | Review `docs/pulse/evidence/pulse-stress*.json` |
| evidence_reference | Logical nodes 10/100/250/500/1000 × 1k msgs; 10×100k Fast fail=0. Group/WS full matrix and physical devices not covered. |
| root_cause | Laptop resource caps; harness uses logical thread workers. |
| workaround | Document node_model honestly. |
| target_fix_phase | Pulse maintenance / later perf |
| acceptance_criteria | Multi-process clients + Group/WS scale; never claim logical==physical. |

## PULSE-LAN-005

| Field | Value |
|-------|-------|
| severity | P2 |
| status | open |
| affected_module | LAN / cross-OS |
| reproduction_steps | See `docs/pulse/LAN_TEST_REPORT.md` |
| evidence_reference | Gateway ping only; no authorized guest Pulse peer this session |
| root_cause | Test environment lacking second authorized OS node |
| workaround | Keep marked 未验证 |
| target_fix_phase | When authorized VM available |
| acceptance_criteria | Host↔guest encrypted Pulse latency reported separately from localhost |

## PULSE-E2E-006

| Field | Value |
|-------|-------|
| severity | P1 (acceptance) |
| status | closed |
| affected_module | HPKE/MLS over Pulse |
| reproduction_steps | `scripts/pulse_e2e_crypto.py` with vault-sidecar + NATS |
| evidence_reference | `docs/pulse/evidence/pulse-e2e.json`; `docs/pulse/E2E_TRANSPORT_REPORT.md` — HPKE seal/open, Eve deny, tamper, server decrypt deny, MLS member decrypt, MLS remove deny, no plaintext fallback |
| root_cause | n/a |
| workaround | n/a |
| target_fix_phase | n/a |
| acceptance_criteria | Real sidecar crypto over Pulse/NATS — **met** |

## Critical-defect gate (seal)

No open critical findings for: cross-domain authz bypass, ciphertext plaintext leak to control plane/broker, or unexplained loss of messages after `persisted` ack in durable path. Soak failures are publish-attempt exceptions under load, not proven silent durable loss.
