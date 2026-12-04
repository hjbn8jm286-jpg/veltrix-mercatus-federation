# Soak Test Report (Phase 4.1)

Date: 2026-11-29  
Harness: `scripts/pulse_soak.py --seconds 1800 --rate 15`

## Result (honest)

| Field | Value |
|-------|-------|
| Duration | **1800.0 s** (30 minutes) |
| Target rate | 15 msg/s |
| Successful publishes | 17522 |
| Failed attempts | 7523 |
| `ok` flag | **false** (fail > 0) |
| P50 / P95 / P99 (attempt latency incl. failures timing) | 4.0 / 19.9 / 49.6 ms |
| Successful path broker_publish P95 | 2.7 ms |
| Successful path control publish P95 | 9.1 ms |
| RSS maxrss start → end | 24.99 MB → 25.79 MB (stable; no runaway growth) |
| Broker after soak kill+restart | `{"status":"ok"}` |

## Observations

- Memory did **not** show a leak pattern over 30 minutes.
- Broker restart recovery after soak: monitor health OK; JetStream previously restored streams on restart in earlier drills.
- Failure share is material (~30% of attempts). Failures are counted when `publish()` raises (likely JetStream/backpressure/SQLite lock under sustained load after a preceding 100k stress on the same broker). Exact exception taxonomy was not persisted in this harness revision — follow-up should log error classes.
- This is a **single-process logical soak**, not multi-host LAN.

## Follow-up clean soak (2 minutes)

After broker restart, `scripts/pulse_soak.py --quick --rate 20`:

- duration 120 s, sent 2133, **fail 0**, ok true
- publish P95 ~6.8 ms; RSS stable

This suggests the 30-minute failure share was load/state related after the preceding 100k stress on the same JetStream instance, not a permanent functional break.

## WebSocket reconnect / MLS consistency during soak

Not continuously exercised inside this 30-minute publisher loop. Covered separately by WebSocket unit tests and `pulse_e2e_crypto.py`.
