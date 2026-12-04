# PULSE-SOAK-001 — Historical defect analysis and Phase 6 retest

Scope: single-host localhost NATS JetStream, logical single-process soak. LAN unverified.
Status after this phase: **OPEN (mitigated, pending human acceptance)**. Not closed.

## 1. Historical evidence (do not modify; recorded as found)

| File | Facts on disk | Notes |
|------|---------------|-------|
| `docs/pulse/evidence/pulse-soak-30m.json` | ok=false, duration 1800.0s, sent=17522, **fail=7523**, p95 19.863 ms | Original 30m failure record. Preserved. |
| `docs/pulse/evidence/pulse-soak-30m.err` | single line: `setsid: command not found` | Launcher failure on macOS; no per-message failure class recorded. |
| `docs/treaty/evidence/pulse-soak-30m-retest.err` | 460 lines, 20× `ConnectionRefusedError 127.0.0.1:4222`, `nats: encountered error` | Broker was down during that retest. |
| `docs/treaty/evidence/pulse-soak-30m-classified-before-fix.json` | partial, 480.6s, sent 6815, fail 0 | **Earlier summary claimed fail=7822 "offline queue capacity exceeded". No file on disk supports that figure or that class. Attribution is 待验证 (unverified).** |
| `docs/treaty/evidence/pulse-soak-30m-partial-interrupted-after-fix.json` | partial, 750.8s, sent 10696, fail 0 | Interrupted by shell abort; not a completed run. |
| `docs/treaty/evidence/pulse-soak-30m-retest.json` | byte-identical copy of the 750.8s partial | Not a completed 30m result. |

**Conclusion on root cause (historical):** the 7523 failures are real and recorded, but their per-message exception class was never captured in a
persisted file. The two evidence sources that exist point to broker unavailability (`ConnectionRefused` on 4222, JetStream store errors seen earlier)
rather than to a proven offline-queue cause. The "offline queue capacity" hypothesis from earlier notes is **待验证** and must not be cited as root cause.

## 2. Phase 6 runs (this session)

| Run | Output | Result |
|-----|--------|--------|
| run1 (launched by earlier session) | — | No progress written; not used as evidence. |
| run2 | `pulse-soak-30m-retest-run2.json` | Process disappeared at ~30s of the run with empty stdout/stderr; treated as aborted, **not** evidence of a soak failure. Cause not established (most likely tool-session process-group termination; relaunch used `start_new_session=True`). |
| **run3 (accepted as the Phase 6 30m retest)** | `pulse-soak-30m-retest-run3.json` | **ok=true, partial=false, duration 1800.0s, sent 25643, fail 0, fail_classes {}, p50 2.348 ms, p95 12.772 ms, p99 15.593 ms.** Broker healthy throughout (`holds_user_private_keys=false`). |

Observed memory: RSS max 25.0 MB at start, 36.4 MB at end (+11.4 MB over 30 min, single run). Not analysed for leak; a 60-min run would be needed to classify it.

## 3. Test-harness overrides (disclosed)

- `scripts/pulse_soak.py`: the earlier session raised `eng.offline.max_messages` to 10,000,000 for the soak. This is a **harness** override, not a product fix. Products keep the default capacity gate.
- `scripts/run_soak_with_nats.sh` supervises a dedicated `nats-server` on `data/nats-soak-run`. Verified in `data/nats-soak-run/nats.log` for run3: one server start, zero `NATS died` restart events, one `[WRN]` (plaintext passwords in the dev config, not a runtime error).

## 4. What is and is not closed

- Closed: a fresh completed 30-minute run with `fail=0` and `fail_classes={}` exists (run3).
- Not closed: root cause of historical fail=7523 is not proven; only one clean 30m run; no 60m run; no broker-kill recovery drill within the soak; RSS growth not classified.
- Therefore PULSE-SOAK-001 stays **OPEN (mitigated)**, pending human acceptance, consistent with the instruction not to close it on a single run.

## 5. Retest commands

```
bash scripts/pulse_broker.sh a            # clean JetStream store, 127.0.0.1:4222
python3 scripts/pulse_soak.py --seconds 1800 --rate 15 --progress <out>.json
python3 scripts/pulse_e2e_crypto.py        # 13 checks, real HPKE + MLS via sidecar over NATS
```

Results of the Phase 6 E2E re-run: `docs/treaty/evidence/phase6-final-pulse-e2e.json` (13/13 true).
