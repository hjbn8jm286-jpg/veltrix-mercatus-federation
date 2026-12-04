from __future__ import annotations

import statistics
import time
from collections import defaultdict
from typing import Any

from .store import Store, utc_now


class PulseMetrics:
    def __init__(self, store: Store):
        self.store = store
        self._latencies: dict[str, list[float]] = defaultdict(list)
        self._counters: dict[str, int] = defaultdict(int)
        self._lock_ts = time.time()

    def observe(self, metric: str, value_ms: float, **labels) -> None:
        self._latencies[metric].append(value_ms)
        self._counters[metric + ".count"] += 1
        with self.store.tx() as conn:
            conn.execute(
                "INSERT INTO pulse_metrics(metric, ts, value, labels) VALUES (?,?,?,?)",
                (metric, utc_now(), value_ms, Store.dumps(labels)),
            )

    def incr(self, metric: str, n: int = 1) -> None:
        self._counters[metric] += n

    def snapshot(self) -> dict[str, Any]:
        out: dict[str, Any] = {"counters": dict(self._counters), "latency_ms": {}}
        for name, samples in self._latencies.items():
            if not samples:
                continue
            s = sorted(samples)
            out["latency_ms"][name] = {
                "n": len(s),
                "p50": _pct(s, 0.50),
                "p95": _pct(s, 0.95),
                "p99": _pct(s, 0.99),
            }
        return out


def _pct(sorted_samples: list[float], q: float) -> float:
    if not sorted_samples:
        return 0.0
    idx = min(len(sorted_samples) - 1, max(0, int(len(sorted_samples) * q) - 1))
    return round(sorted_samples[idx], 3)
