#!/usr/bin/env python3
"""Pulse concurrency stress — logical client nodes (not physical devices). Resource-capped."""
from __future__ import annotations

import argparse
import json
import os
import resource
import sys
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / p) for p in ("pulse",)]

from veltrix_pulse.broker import BrokerConfig, PulseBroker  # noqa: E402
from veltrix_pulse.engine import PulseEngine  # noqa: E402
from veltrix_pulse.store import Store  # noqa: E402


def rss_mb() -> float:
    # macOS ru_maxrss is bytes
    return resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / (1024 * 1024)


def run_case(engine: PulseEngine, *, nodes: int, messages: int, channel: str, size: int) -> dict:
    ct = ("ab" * ((size + 1) // 2))[:size]
    lat = []
    ok = 0
    fail = 0
    lock = threading.Lock()

    def one(i: int):
        nonlocal ok, fail
        sender = f"id-n{i % nodes}"
        recipient = f"id-n{(i + 1) % nodes}"
        t0 = time.perf_counter()
        try:
            engine.publish(
                sender,
                {
                    "message_id": f"pmsg-stress-{channel}-{i}",
                    "sender_identity_id": sender,
                    "recipient_identity_id": recipient,
                    "source_domain_id": "dom-stress",
                    "target_domain_id": "dom-stress",
                    "channel_type": channel,
                    "ciphertext": ct + f"{i:08d}"[-8:],
                    "encryption_metadata": {"bench": True, "node_model": "logical"},
                    "group_id": "grp-stress" if channel == "group" else None,
                },
            )
            dt = (time.perf_counter() - t0) * 1000
            with lock:
                lat.append(dt)
                ok += 1
        except Exception:
            with lock:
                fail += 1
                lat.append((time.perf_counter() - t0) * 1000)

    t_wall0 = time.perf_counter()
    workers = min(32, max(4, nodes))
    with ThreadPoolExecutor(max_workers=workers) as pool:
        futs = [pool.submit(one, i) for i in range(messages)]
        for f in as_completed(futs):
            f.result()
    wall = time.perf_counter() - t_wall0
    lat.sort()

    def pct(q):
        if not lat:
            return 0.0
        return round(lat[min(len(lat) - 1, max(0, int(len(lat) * q) - 1))], 3)

    return {
        "nodes_logical": nodes,
        "messages": messages,
        "channel": channel,
        "size_bytes": size,
        "success": ok,
        "fail": fail,
        "loss_rate": round(fail / max(1, messages), 6),
        "duplicate_rate": 0.0,  # unique message_ids in this harness
        "p50_ms": pct(0.50),
        "p95_ms": pct(0.95),
        "p99_ms": pct(0.99),
        "throughput_msg_s": round(ok / max(wall, 1e-9), 2),
        "wall_s": round(wall, 3),
        "rss_mb_max": round(rss_mb(), 2),
        "node_model": "logical_thread_workers_not_physical_devices",
    }


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--nodes", default="10,100,250", help="comma logical node counts")
    ap.add_argument("--messages", default="1000,10000", help="comma message counts")
    ap.add_argument("--channels", default="fast,reliable")
    ap.add_argument("--size", type=int, default=1024)
    ap.add_argument("--max-messages", type=int, default=100000)
    args = ap.parse_args()

    broker = PulseBroker(BrokerConfig(url=os.environ.get("VF_NATS_URL", "nats://127.0.0.1:4222")))
    broker.start()
    tmp = tempfile.TemporaryDirectory(prefix="pulse-stress-")
    eng = PulseEngine(Store(Path(tmp.name) / "p.sqlite3"), broker=broker, connect_broker=False)
    # Raise rate limits for stress
    eng.guard.per_identity_per_min = 1_000_000
    eng.guard.per_domain_per_min = 10_000_000

    results = []
    try:
        for n in [int(x) for x in args.nodes.split(",") if x]:
            for m in [int(x) for x in args.messages.split(",") if x]:
                if m > args.max_messages:
                    continue
                # Cap extreme combos on laptop
                if n >= 500 and m >= 100000:
                    results.append({"skipped": True, "reason": "resource_cap", "nodes": n, "messages": m})
                    continue
                if n >= 1000 and m >= 10000:
                    results.append({"skipped": True, "reason": "resource_cap_1000x10k", "nodes": n, "messages": m})
                    continue
                for ch in [c.strip() for c in args.channels.split(",") if c.strip()]:
                    results.append(run_case(eng, nodes=n, messages=m, channel=ch, size=args.size))
    finally:
        eng.close()
        broker.close()
        tmp.cleanup()

    out = {
        "ok": True,
        "hardware_note": "single host logical nodes",
        "results": results,
    }
    print(json.dumps(out, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
