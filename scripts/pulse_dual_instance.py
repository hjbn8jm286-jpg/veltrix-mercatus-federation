#!/usr/bin/env python3
"""Two independent Pulse instances (separate DB + NATS). Local-only."""
from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / p) for p in ("core", "genesis", "identity", "vault", "pulse")]


def req(base: str, method: str, path: str, body=None, token="dev-operator-a-token"):
    data = None if body is None else json.dumps(body).encode()
    r = urllib.request.Request(
        base.rstrip("/") + path,
        data=data,
        method=method,
        headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"},
    )
    try:
        with urllib.request.urlopen(r, timeout=15) as resp:
            return resp.status, json.loads(resp.read().decode())
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read().decode())


def start_nats(name: str, conf: Path, log: Path) -> subprocess.Popen:
    bin_path = ROOT / "tools" / "bin" / "nats-server"
    return subprocess.Popen(
        [str(bin_path), "-c", str(conf)],
        stdout=log.open("w"),
        stderr=subprocess.STDOUT,
        start_new_session=True,
    )


def main() -> int:
    os.environ.pop("VF_CONFIG", None)
    from veltrix_federation_core.config import load_config
    from veltrix_federation_core.server import create_server

    # Ensure broker B config exists
    data_b = ROOT / "data" / "nats-b"
    data_b.mkdir(parents=True, exist_ok=True)
    runtime_b = data_b / "nats.conf"
    runtime_b.write_text(
        (ROOT / "config" / "nats" / "pulse-b.conf")
        .read_text()
        .replace('store_dir: "./data/nats-b"', f'store_dir: "{data_b}"')
    )

    # Assume A already may be running on 4222; start B on 4223.
    nb = start_nats("b", runtime_b, Path("/tmp/pulse-nats-b.log"))
    time.sleep(1)

    with tempfile.TemporaryDirectory(prefix="vf-pulse-dual-") as td:
        root = Path(td)
        servers = []
        bases = []
        for i, (port, nats_url, name) in enumerate(
            (
                (8811, "nats://127.0.0.1:4222", "a"),
                (8812, "nats://127.0.0.1:4223", "b"),
            )
        ):
            cfg = load_config()
            cfg["server"] = {"host": "127.0.0.1", "port": port, "bind_public": False}
            cfg["genesis"] = {"data_dir": str(root / name)}
            cfg["pulse"] = {"connect_broker": True, "broker_url": nats_url}
            httpd = create_server(cfg)
            threading.Thread(target=httpd.serve_forever, daemon=True).start()
            servers.append(httpd)
            bases.append(f"http://127.0.0.1:{port}")
            time.sleep(0.3)

        results = {}
        for name, base in zip(("a", "b"), bases):
            st, h = req(base, "GET", "/v1/pulse/health")
            results[f"{name}_health"] = {"status": st, "broker_ok": h.get("broker", {}).get("ok")}
            st, pub = req(
                base,
                "POST",
                "/v1/pulse/messages",
                {
                    "sender_identity_id": "prin-operator-a",
                    "recipient_identity_id": f"id-{name}-recv",
                    "source_domain_id": f"dom-{name}",
                    "target_domain_id": f"dom-{name}",
                    "channel_type": "reliable",
                    "ciphertext": f"cipher-{name}-" + ("ab" * 16),
                    "encryption_metadata": {"instance": name},
                },
            )
            results[f"{name}_publish"] = {
                "status": st,
                "ok": pub.get("ok"),
                "state": (pub.get("message") or {}).get("delivery_state"),
            }

        # Stop A; B must keep working.
        servers[0].shutdown()
        time.sleep(0.2)
        st, pub = req(
            bases[1],
            "POST",
            "/v1/pulse/messages",
            {
                "sender_identity_id": "prin-operator-a",
                "recipient_identity_id": "id-b-recv",
                "source_domain_id": "dom-b",
                "target_domain_id": "dom-b",
                "channel_type": "fast",
                "ciphertext": "cipher-b-after-a-down" + ("cd" * 8),
            },
        )
        results["b_after_a_down"] = {
            "status": st,
            "ok": pub.get("ok"),
            "state": (pub.get("message") or {}).get("delivery_state"),
        }
        servers[1].shutdown()
        nb.terminate()
        print(json.dumps({"ok": True, "results": results}, indent=2))
        ok = all(
            [
                results["a_health"]["broker_ok"],
                results["b_health"]["broker_ok"],
                results["a_publish"]["ok"],
                results["b_publish"]["ok"],
                results["b_after_a_down"]["ok"],
            ]
        )
        return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
