#!/usr/bin/env python3
"""Pulse soak test — default 30 minutes, resource-capped steady traffic."""
from __future__ import annotations

import argparse
import json
import os
import resource
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / p) for p in ("pulse",)]

from veltrix_pulse.broker import BrokerConfig, PulseBroker  # noqa: E402
from veltrix_pulse.engine import PulseEngine  # noqa: E402
from veltrix_pulse.store import Store  # noqa: E402


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--seconds", type=int, default=1800, help="soak duration (default 1800=30m)")
    ap.add_argument("--rate", type=float, default=20.0, help="messages per second target")
    ap.add_argument("--quick", action="store_true", help="2-minute smoke soak for CI")
    ap.add_argument("--progress", type=str, default="", help="optional path to write progress JSON every ~30s")
    args = ap.parse_args()
    seconds = 120 if args.quick else args.seconds
    progress_path = Path(args.progress) if args.progress else None

    broker = PulseBroker(BrokerConfig(url=os.environ.get("VF_NATS_URL", "nats://127.0.0.1:4222")))
    # Wait for broker readiness (NATS may be restarting)
    for attempt in range(30):
        try:
            broker.start()
            break
        except Exception:
            time.sleep(1)
    else:
        broker.start()
    tmp = tempfile.TemporaryDirectory(prefix="pulse-soak-")
    eng = PulseEngine(Store(Path(tmp.name) / "p.sqlite3"), broker=broker, connect_broker=False)
    eng.guard.per_identity_per_min = 1_000_000
    eng.guard.per_domain_per_min = 10_000_000
    # Soak has no consumer draining offline backlog; raise cap so capacity is not a false broker failure.
    eng.offline.max_messages = 10_000_000

    start = time.time()
    end = start + seconds
    sent = 0
    fail = 0
    fail_classes: dict[str, int] = {}
    samples = []
    rss0 = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    interval = 1.0 / max(args.rate, 0.1)
    i = 0
    last_progress = start
    snap = {}
    rss1 = rss0

    def pct(q, arr):
        if not arr:
            return 0.0
        s = sorted(arr)
        return round(s[min(len(s) - 1, max(0, int(len(s) * q) - 1))], 3)

    def write_progress(final: bool = False) -> dict:
        out = {
            "ok": fail == 0 and (final and (time.time() - start) >= seconds * 0.95),
            "partial": not final,
            "duration_s": round(time.time() - start, 1),
            "target_s": seconds,
            "sent": sent,
            "fail": fail,
            "fail_classes": dict(fail_classes),
            "p50_ms": pct(0.5, samples),
            "p95_ms": pct(0.95, samples),
            "p99_ms": pct(0.99, samples),
            "rss_maxrss_start": rss0,
            "rss_maxrss_end": rss1,
            "metrics": snap,
            "classification_note": {
                "publish_exception": "counted in fail; not proven durable loss after accepted/persisted",
                "successful_publishes": sent,
                "broker_holds_user_private_keys": False,
            },
            "note": "logical single-process soak; not multi-host LAN",
        }
        if progress_path is not None:
            progress_path.write_text(json.dumps(out, indent=2))
        return out

    try:
        while time.time() < end:
            t0 = time.perf_counter()
            try:
                eng.publish(
                    "id-soak-a",
                    {
                        "message_id": f"pmsg-soak-{i}",
                        "sender_identity_id": "id-soak-a",
                        "recipient_identity_id": "id-soak-b",
                        "source_domain_id": "dom-soak",
                        "target_domain_id": "dom-soak",
                        "channel_type": "reliable" if i % 2 == 0 else "fast",
                        "ciphertext": ("cd" * 64) + f"{i:08d}",
                        "encryption_metadata": {"soak": True},
                    },
                )
                sent += 1
            except Exception as e:
                fail += 1
                name = type(e).__name__
                msg = str(e)[:120]
                low = msg.lower()
                if "no servers" in low or "connect" in low or "eof" in low or "unavailable" in low:
                    key = "broker_unavailable"
                elif "timeout" in low:
                    key = "timeout"
                elif "rate" in low or "quota" in low:
                    key = "resource_guard"
                elif "duplicate" in low:
                    key = "duplicate"
                else:
                    key = f"{name}:{msg}"
                fail_classes[key] = fail_classes.get(key, 0) + 1
            samples.append((time.perf_counter() - t0) * 1000)
            i += 1
            sleep_for = interval - (time.perf_counter() - t0)
            if sleep_for > 0:
                time.sleep(sleep_for)
            if time.time() - last_progress >= 30:
                last_progress = time.time()
                write_progress(final=False)
    finally:
        try:
            snap = eng.metrics_snapshot()
        except Exception:
            snap = {"error": "metrics_unavailable"}
        try:
            eng.close()
        except Exception:
            pass
        try:
            broker.close()
        except Exception:
            pass
        rss1 = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
        tmp.cleanup()

    out = write_progress(final=True)
    out["ok"] = fail == 0
    out["partial"] = False
    if progress_path is not None:
        progress_path.write_text(json.dumps(out, indent=2))
    print(json.dumps(out, indent=2))
    return 0 if out["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
