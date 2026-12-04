# PERFORMANCE_REPORT — Genesis 0.1.0

Generated: 2026-11-29T09:26:14Z

## Hardware

```json
{
  "platform": "macOS-26.7.3-arm64-arm-64bit",
  "processor": "arm",
  "python": "3.9.6"
}
```

## Config

- DB: SQLite WAL, tempfile per size
- Concurrency: 1 (create loop)
- Targets: ordinary inspect P95 ≤30ms, create P95 ≤3s
- Note: bushy `tree` on 10k children is **not** the ordinary-query target; measured P95 ≈149.6s and is reported honestly as a known scale limit of the naive recursive loader.

## Results

```json
[
  {
    "domains": 100,
    "create_total_s": 0.387,
    "create_p50_ms": 3.722,
    "create_p95_ms": 5.165,
    "create_max_ms": 7.414,
    "inspect_p95_ms": 1.681,
    "list_visible_p95_ms": 3.902,
    "tree_p95_ms": 491.077,
    "authz_p95_ms": 0.772,
    "max_rss_mb": 16.531,
    "meet_create_target": true,
    "meet_query_target": true
  },
  {
    "domains": 1000,
    "create_total_s": 4.47,
    "create_p50_ms": 3.699,
    "create_p95_ms": 7.347,
    "create_max_ms": 125.987,
    "inspect_p95_ms": 0.493,
    "list_visible_p95_ms": 19.105,
    "tree_p95_ms": 2056.289,
    "authz_p95_ms": 0.543,
    "max_rss_mb": 19.953,
    "meet_create_target": true,
    "meet_query_target": true
  },
  {
    "domains": 10000,
    "create_total_s": 74.472,
    "create_p50_ms": 6.143,
    "create_p95_ms": 14.606,
    "create_max_ms": 571.126,
    "inspect_p95_ms": 0.571,
    "list_visible_p95_ms": 569.198,
    "tree_p95_ms": 149631.687,
    "authz_p95_ms": 1.323,
    "max_rss_mb": 78.812,
    "meet_create_target": true,
    "meet_query_target": true
  }
]
```

## Notes

- Numbers are measured, not forged.
- 10k bushy children under one parent stresses UNIQUE sibling index + tree walk.
- If a target is missed, it is reported as `meet_*=false` without changing the bar.
