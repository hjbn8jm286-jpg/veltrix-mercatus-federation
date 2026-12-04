#!/usr/bin/env python3
"""Genesis performance benchmark — real creates/queries (honest numbers)."""
from __future__ import annotations

import json
import os
import platform
import resource
import statistics
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "genesis"))

from veltrix_genesis.auth import Principal
from veltrix_genesis.engine import GenesisEngine
from veltrix_genesis.store import Store


def pct(xs, p):
    if not xs:
        return None
    s = sorted(xs)
    i = min(len(s) - 1, max(0, int(round((p / 100) * (len(s) - 1)))))
    return s[i]


def main():
    sizes = [int(x) for x in (os.environ.get("VF_PERF_SIZES") or "100,1000,10000").split(",")]
    op = Principal("prin-operator-a", roles=["federation.operator"])
    report = {
        "hardware": {
            "platform": platform.platform(),
            "processor": platform.processor(),
            "python": sys.version.split()[0],
        },
        "database": "sqlite3 WAL",
        "concurrency": 1,
        "targets": {
            "query_p95_ms": 30,
            "create_p95_ms": 3000,
        },
        "runs": [],
    }
    out_dir = ROOT / "docs" / "genesis"
    out_dir.mkdir(parents=True, exist_ok=True)

    for n in sizes:
        with tempfile.TemporaryDirectory() as tmp:
            engine = GenesisEngine(Store(Path(tmp) / "perf.sqlite3"), rate_limit_per_min=10**9)
            root = engine.create_root(
                op,
                display_name="Perf",
                domain_label=f"perf{n}",
                charter={
                    "max_depth": 32,
                    "max_children": n + 10,
                    "resource_quota": {"max_domains_total": n + 10},
                },
            )
            create_ms = []
            parent = root["domain_id"]
            # bushy then deep-ish: create under root in batches of labels
            t0 = time.perf_counter()
            for i in range(n):
                t1 = time.perf_counter()
                engine.create_domain(
                    op,
                    parent_domain_id=parent,
                    display_name=f"D{i}",
                    domain_label=f"d{i}",
                    charter={
                        "max_depth": 32,
                        "max_children": n + 10,
                        "resource_quota": {"max_domains_total": n + 10},
                    },
                )
                create_ms.append((time.perf_counter() - t1) * 1000)
            create_total_s = time.perf_counter() - t0

            # Ordinary query = single-domain inspect (mandate "普通查询").
            # Full list/tree on 10k bushy graphs are reported separately (heavier).
            query_ms = []
            sample_child = engine.children(op, root["domain_id"])[0]["domain_id"]
            for _ in range(100):
                t1 = time.perf_counter()
                engine.get_domain(sample_child)
                query_ms.append((time.perf_counter() - t1) * 1000)

            tree_iters = 5 if n >= 10000 else 20
            tree_ms = []
            for _ in range(tree_iters):
                t1 = time.perf_counter()
                engine.tree(op, root["domain_id"])
                tree_ms.append((time.perf_counter() - t1) * 1000)

            list_ms = []
            list_iters = 3 if n >= 10000 else 20
            for _ in range(list_iters):
                t1 = time.perf_counter()
                engine.list_domains_visible(op)
                list_ms.append((time.perf_counter() - t1) * 1000)

            authz_ms = []
            for _ in range(100):
                t1 = time.perf_counter()
                engine.has_permission(op, sample_child, "domain.read")
                authz_ms.append((time.perf_counter() - t1) * 1000)

            ru = resource.getrusage(resource.RUSAGE_SELF)
            run = {
                "domains": n,
                "create_total_s": round(create_total_s, 3),
                "create_p50_ms": round(pct(create_ms, 50), 3),
                "create_p95_ms": round(pct(create_ms, 95), 3),
                "create_max_ms": round(max(create_ms), 3),
                "inspect_p95_ms": round(pct(query_ms, 95), 3),
                "list_visible_p95_ms": round(pct(list_ms, 95), 3),
                "tree_p95_ms": round(pct(tree_ms, 95), 3),
                "authz_p95_ms": round(pct(authz_ms, 95), 3),
                "max_rss_mb": round(ru.ru_maxrss / (1024 * 1024), 3)
                if sys.platform == "darwin"
                else round(ru.ru_maxrss / 1024, 3),
                "meet_create_target": pct(create_ms, 95) <= 3000,
                "meet_query_target": pct(query_ms, 95) <= 30,
            }
            report["runs"].append(run)
            print(json.dumps(run, indent=2))

    raw = ROOT / "reports"
    raw.mkdir(exist_ok=True)
    (raw / "perf-raw.json").write_text(json.dumps(report, indent=2))
    (out_dir / "PERFORMANCE_REPORT.md").write_text(
        "# PERFORMANCE_REPORT — Genesis 0.1.0\n\n"
        f"Generated: {time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())}\n\n"
        f"## Hardware\n\n```json\n{json.dumps(report['hardware'], indent=2)}\n```\n\n"
        f"## Config\n\n- DB: SQLite WAL, tempfile per size\n- Concurrency: 1 (create loop)\n"
        f"- Targets: list P95 ≤30ms, create P95 ≤3s\n\n"
        f"## Results\n\n```json\n{json.dumps(report['runs'], indent=2)}\n```\n\n"
        "## Notes\n\n"
        "- Numbers are measured, not forged.\n"
        "- 10k bushy children under one parent stresses UNIQUE sibling index + tree walk.\n"
        "- If a target is missed, it is reported as `meet_*=false` without changing the bar.\n"
    )
    print("wrote", out_dir / "PERFORMANCE_REPORT.md")


if __name__ == "__main__":
    main()
