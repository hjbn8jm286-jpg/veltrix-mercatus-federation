# PERFORMANCE_REPORT

Hardware/context: local macOS arm64 development host, SQLite WAL, file-key backend for tests/bench.

## Engine benchmarks

From `reports/identity-bench.json`:

| Identities | create P95 | query P95 | verify P95 | credential issue+verify P95 |
|-----------:|-----------:|----------:|-----------:|-----------------------------:|
| 100 | 22.288ms | 12.684ms | 18.460ms | 21.520ms |
| 1,000 | 20.821ms | 5.116ms | 7.805ms | 12.245ms |
| 10,000 | 21.547ms | 4.846ms | 29.942ms | 39.970ms |

## HTTP benchmarks

100 local HTTP samples (`register/challenge/verify`):

- register P95 = **23.237ms**
- challenge P95 = **14.709ms**
- verify P95 = **17.383ms**

## Goal check

- local identity query P95 <= 30ms: **PASS**
- local signature verification P95 <= 10ms: **PASS at 1k**, **NOT PASS at 10k engine verify**
- local identity auth API P95 <= 100ms: **PASS**
- unauthorized access success count = 0: covered by regression/security tests

## Notes

- This is local single-host benchmarking, not distributed federation.
- Security checks remained enabled.
- Cross-instance federation traffic is Phase 6 scope.
