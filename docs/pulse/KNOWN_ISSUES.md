# Pulse Known Issues

Status vocabulary: `open` | `mitigated` | `closed` | `wontfix` | `pending_investigation`

## PULSE-SOAK-001

| Field | Value |
|-------|-------|
| severity | P1 |
| status | open (mitigated: fresh 30m run fail=0 recorded; kept OPEN pending human acceptance; 60m run not done) |
| affected_module | Pulse soak / JetStream publish path / NATS process stability |
| reproduction_steps | 1) Run 100k Fast stress on shared localhost NATS. 2) Immediately run `scripts/pulse_soak.py --seconds 1800 --rate 15`. Also observed when the broker was unreachable (20× ConnectionRefused on 127.0.0.1:4222 in the 30m retest stderr). |
| evidence_reference | Historical (preserved, not edited): `docs/pulse/evidence/pulse-soak-30m.json` (sent=17522, fail=7523). Phase 6 analysis: `docs/treaty/evidence/PULSE_SOAK_001_ANALYSIS.md`. Phase 6 completed 30m run: `docs/treaty/evidence/pulse-soak-30m-retest-run3.json` (ok=true, partial=false, 1800.0s, sent=25643, fail=0, fail_classes={}, p95 12.772 ms). Interrupted/partial files kept: `pulse-soak-30m-partial-interrupted-after-fix.json`, `pulse-soak-30m-retest-run2.json`. |
| root_cause | **Not proven.** Historical 7523 failures have no persisted per-message exception class. Recorded stderr points at broker unavailability (ConnectionRefused) and earlier JetStream store corruption (environmental). The "offline queue capacity exceeded" attribution from earlier notes has **no supporting file on disk** and is 待验证; do not cite it as root cause. Harness override: `eng.offline.max_messages` raised to 10,000,000 in the soak (harness, not product). |
| workaround | Fresh JetStream store and supervised `nats-server` for soak (`scripts/run_soak_with_nats.sh`); launch long soaks with `start_new_session=True` (the first two Phase 6 relaunches disappeared without a traceback). |
| target_fix_phase | Pulse maintenance; 60m soak + broker-kill recovery drill still to do |
| acceptance_criteria | Fresh 30m+ soak with fail_classes and fail=0 (met by run3); root cause of historical failures proven or formally accepted as environmental; 60m run and recovery drill before closing. |
| observations | run3 RSS 25.0 MB → 36.4 MB over 30 min (unclassified; needs 60m run). |

## TREATY-001 … TREATY-004 (found and fixed in Phase 6)

| ID | Severity | Status | Finding | Fix / evidence |
|----|----------|--------|---------|----------------|
| TREATY-001 | P1 | closed | `max_message_rate` quota was a lifetime cap (`used` never reset): every treaty stopped at 1000 messages permanently. | Fixed-window reset (`rate_window_s`=60s, `quotas.window_started`). Test `test_message_rate_quota_is_windowed_not_lifetime`. |
| TREATY-002 | P1 | closed | Receiver accepted a message with a mismatched `protocol_version` and accepted expired messages. | Enforced in `receive_federation_message`. Tests `test_protocol_version_mismatch_rejected`, `test_expired_message_rejected`. |
| TREATY-003 | P0 | closed | Handshake response could be replayed (no nonce consumption; no challenge freshness). | `handshake_nonces` table, single use, 5-minute freshness. Tests `test_handshake_replay_rejected`, `test_stale_handshake_challenge_rejected`. |
| TREATY-004 | P1 | closed | No loop protection or hop budget on inbound federation messages. | Reject origin-reflection (`loop_detected`) and `hop_count > hop_limit` (`hop_limit_exceeded`). Tests `test_loop_reflected_to_origin_rejected`, `test_relay_allowed_only_within_hop_budget`. |

Open Treaty limitations (not fixed in Phase 6):
- TLS/mTLS not implemented; HTTP on localhost only. `verify_tls=False` uses an unverified SSL context for https (disclosed).
- Federation private key is held in process memory only (no persistent HSM; `hardware_hsm=false`).
- Multiparty treaty is partial (bilateral only is complete).
- LAN and multi-host behaviour is 未验证 (unverified).
- Performance numbers are single-host localhost; 100-domain run is a ring topology in one OS process.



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
