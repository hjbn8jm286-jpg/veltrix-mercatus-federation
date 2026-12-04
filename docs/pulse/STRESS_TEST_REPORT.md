# Stress Test Report (Phase 4.1)

Date: 2026-11-29  
Host: macOS arm64 single machine  
NATS: 2.10.24 localhost  
Node model: **logical thread workers** (NOT physical devices / NOT independent OS processes unless noted)

Harness: `scripts/pulse_stress.py`

## Executed matrix

### Logical nodes 10 / 100 / 250 × messages 1k / 10k × fast+reliable

| nodes | msgs | channel | P50 ms | P95 ms | thr msg/s | fail | loss |
|------:|-----:|---------|-------:|-------:|----------:|-----:|-----:|
| 10 | 1000 | fast | 18.3 | 39.1 | 488 | 0 | 0 |
| 10 | 1000 | reliable | 28.6 | 63.6 | 311 | 0 | 0 |
| 10 | 10000 | fast | 20.0 | 47.5 | 426 | 0 | 0 |
| 10 | 10000 | reliable | 95.2 | 201.1 | 99 | 0 | 0 |
| 100 | 1000 | fast | 15.3 | 47.6 | 1612 | 0 | 0 |
| 100 | 1000 | reliable | 13.1 | 214.0 | 683 | 0 | 0 |
| 100 | 10000 | fast | 13.5 | 52.2 | 1630 | 0 | 0 |
| 100 | 10000 | reliable | 12.6 | 38.7 | 2014 | 0 | 0 |
| 250 | 1000 | fast | 14.6 | 45.7 | 1735 | 0 | 0 |
| 250 | 1000 | reliable | 17.9 | 115.3 | 828 | 0 | 0 |
| 250 | 10000 | fast | 12.4 | 41.4 | 1941 | 0 | 0 |
| 250 | 10000 | reliable | 12.4 | 44.1 | 1826 | 0 | 0 |

### Logical nodes 500 / 1000 × 1000 messages

| nodes | channel | P50 | P95 | thr | fail |
|------:|---------|----:|----:|----:|-----:|
| 500 | fast | 38.6 | 95.5 | 721 | 0 |
| 500 | reliable | 49.7 | 112.5 | 556 | 0 |
| 1000 | fast | 11.6 | 42.3 | 2003 | 0 |
| 1000 | reliable | 11.9 | 55.5 | 1677 | 0 |

### 100,000 messages (fast, 10 logical nodes)

| nodes | msgs | channel | P50 | P95 | P99 | thr | fail | rss_mb |
|------:|-----:|---------|----:|----:|----:|----:|-----:|-------:|
| 10 | 100000 | fast | 13.9 | 37.5 | 56.6 | 588 | 0 | 266.6 |

## Honest interpretation

- Concurrent P95 is **higher** than the earlier single-connection microbench (~1.5 ms) due to SQLite/control-plane lock + JetStream contention under thread fan-out.
- **Do not** market 1,000 logical workers as 1,000 real devices.
- Group/WebSocket channel stress at full matrix scale was resource-capped; WebSocket correctness is covered by `tests/test_pulse_websocket.py`.
- 500×100k and 1000×10k combinations skipped by harness resource caps.

## Resource note

RSS observed ~29–58 MB for stress harness process (macOS `ru_maxrss` bytes→MiB). Disk JetStream store under `data/nats-a`.
