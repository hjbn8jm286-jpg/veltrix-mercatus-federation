#!/usr/bin/env python3
"""Treaty 0.1.0 performance matrix (localhost only; LAN not verified).

Measures separately:
  1. crypto        — real HPKE seal/open via Endpoint Crypto Sidecar (per-domain process)
  2. gateway       — HTTP round trip to peer boundary (GET /federation/v1/descriptor)
  3. e2e           — send_message: capability+circuit+quota+outbox persist+HTTP+receiver inbox persist
  4. scale         — domain topologies: full mesh 2/3/10 and ring 100 (logical domains, one process)

Usage: python3 scripts/treaty_perf_matrix.py [--out docs/treaty/evidence/performance_matrix.json] [--quick]
"""
from __future__ import annotations

import argparse
import base64
import json
import os
import platform
import statistics
import sys
import tempfile
import time
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / p) for p in ("treaty", "sovereign", "vault", ".")]

from tests.test_treaty import _serve  # noqa: E402
from veltrix_treaty.engine import TreatyEngine  # noqa: E402
from veltrix_treaty.store import Store  # noqa: E402
from veltrix_vault.sidecar_client import EndpointSidecar, spawn_endpoint_sidecar  # noqa: E402


def pct(samples: list[float], p: float) -> float:
    if not samples:
        return float("nan")
    s = sorted(samples)
    k = max(0, min(len(s) - 1, int(round(p / 100.0 * len(s))) - 1))
    return s[k]


def stats(samples: list[float], wall_s: float | None = None) -> dict:
    out = {
        "n": len(samples),
        "p50_ms": round(pct(samples, 50), 3),
        "p95_ms": round(pct(samples, 95), 3),
        "p99_ms": round(pct(samples, 99), 3),
        "mean_ms": round(statistics.fmean(samples), 3) if samples else None,
    }
    if wall_s:
        out["throughput_per_s"] = round(len(samples) / wall_s, 1)
    return out


QUOTA_OVERRIDE = 1e9  # benchmark harness override; product default max_message_rate=1000 per 60s window
OVERRIDE_NOTE = "harness overrides max_message_rate hard_limit to 1e9 for benchmark throughput; product default is 1000 per 60s window (verified by tests)"


def lift_quota(engine: TreatyEngine, tid: str) -> None:
    engine.store.execute(
        "UPDATE quotas SET hard_limit=? WHERE treaty_id=? AND resource_type='max_message_rate'", (QUOTA_OVERRIDE, tid)
    )


def bootstrap(tmp: Path, tag: str, domain: str, identity: str, endpoint: str) -> TreatyEngine:
    eng = TreatyEngine(Store(tmp / f"{tag}.sqlite3"))
    eng.bootstrap_node(domain_id=domain, domain_name=domain, identity_id=identity, gateway_endpoint=endpoint)
    return eng


def pair(x: TreatyEngine, xd: str, xi: str, y: TreatyEngine, yd: str, yi: str) -> str:
    x.import_peer(y.descriptor(), actor=xi, auto_trust=True)
    y.import_peer(x.descriptor(), actor=yi, auto_trust=True)
    prop = x.propose(xi, yd)
    x.push_proposal_to_peer(prop["proposal_id"])
    row = y.store.fetchone(
        "SELECT proposal_id FROM proposals WHERE from_domain_id=? AND treaty_id=?", (xd, prop["treaty_id"])
    )
    y.accept_proposal(yi, row["proposal_id"])
    x.sign_proposal(xi, prop["proposal_id"])
    y.sign_proposal(yi, row["proposal_id"])
    assert x.negotiation.get_treaty(prop["treaty_id"])["status"] == "active"
    return prop["treaty_id"]


def bench_crypto(quick: bool) -> dict:
    tmp = tempfile.TemporaryDirectory(prefix="vf-perf-c-")
    procs, sidecars = [], []
    try:
        for tag, tok in (("a", "tok-a"), ("b", "tok-b")):
            root = Path(tmp.name) / tag
            root.mkdir(parents=True)
            sock = Path(tmp.name) / f"{tag}.sock"
            procs.append(spawn_endpoint_sidecar(socket_path=sock, token=tok, state_dir=root / "state"))
            sidecars.append(EndpointSidecar(sock, tok))
        sa, sb = sidecars
        pub = sb.call("hpke.generate", {"identity_id": "id-b"})["public_key"]
        result = {}
        sizes = [128, 1024, 10240, 102400]
        for size in sizes:
            n = (30 if quick else 200) if size < 102400 else (10 if quick else 60)
            pt = base64.b64encode(os.urandom(size)).decode()
            seal_t, open_t = [], []
            for _ in range(n):
                t0 = time.perf_counter()
                sealed = sa.call("hpke.seal", {"recipient_public_key": pub, "aad": "", "plaintext": pt})
                seal_t.append((time.perf_counter() - t0) * 1000)
                t0 = time.perf_counter()
                sb.call("hpke.open", {"identity_id": "id-b", "encapsulated_key": sealed["encapsulated_key"], "ciphertext": sealed["ciphertext"], "aad": ""})
                open_t.append((time.perf_counter() - t0) * 1000)
            result[f"{size}B"] = {"seal": stats(seal_t), "open": stats(open_t)}
        return result
    finally:
        for p in procs:
            p.terminate()
        tmp.cleanup()


def bench_gateway_and_e2e(quick: bool) -> dict:
    tmp = Path(tempfile.mkdtemp(prefix="vf-perf-e-"))
    a = bootstrap(tmp, "a", "dom-a", "id-a", "http://127.0.0.1:0")
    b = bootstrap(tmp, "b", "dom-b", "id-b", "http://127.0.0.1:0")
    ha, hb = _serve(a), _serve(b)
    pa, pb = ha.server_address[1], hb.server_address[1]
    a.store.execute("UPDATE local_node SET gateway_endpoint=?", (f"http://127.0.0.1:{pa}",))
    b.store.execute("UPDATE local_node SET gateway_endpoint=?", (f"http://127.0.0.1:{pb}",))
    try:
        # gateway RTT: GET descriptor over real HTTP
        url = f"http://127.0.0.1:{pb}/federation/v1/descriptor"
        n = 100 if quick else 1000
        rtt = []
        for _ in range(n):
            t0 = time.perf_counter()
            with urllib.request.urlopen(url, timeout=10) as r:
                r.read()
            rtt.append((time.perf_counter() - t0) * 1000)
        gateway = stats(rtt)

        # pair with discovered endpoints
        tid = pair(a, "dom-a", "id-a", b, "dom-b", "id-b")
        lift_quota(a, tid)
        e2e = {}
        plan = [(128, 200 if quick else 2000), (1024, 200 if quick else 2000), (10240, 50 if quick else 500), (102400, 10 if quick else 100)]
        for size, count in plan:
            payload = os.urandom(size).hex()
            times, ok, fail, reasons = [], 0, 0, {}
            t_wall = time.perf_counter()
            for _ in range(count):
                t0 = time.perf_counter()
                try:
                    r = a.send_message("id-a", treaty_id=tid, recipient_identity_id="id-b", encrypted_payload=payload)
                    if r.get("delivery", {}).get("ok"):
                        ok += 1
                    else:
                        fail += 1
                        reasons["delivery_not_ok"] = reasons.get("delivery_not_ok", 0) + 1
                except Exception as e:
                    fail += 1
                    key = str(getattr(e, "message", e))[:60]
                    reasons[key] = reasons.get(key, 0) + 1
                times.append((time.perf_counter() - t0) * 1000)
            wall = time.perf_counter() - t_wall
            e2e[f"{size}B"] = {**stats(times, wall), "delivered_ok": ok, "failed": fail, "failure_reasons": reasons, "payload_bytes": size}
        return {"gateway_rtt": gateway, "e2e_send_message": e2e, "e2e_quota_override": OVERRIDE_NOTE}
    finally:
        for h in (ha, hb):
            h.shutdown()
        a.store.close()
        b.store.close()


def bench_scale(topology: str, n: int, msgs_per_edge: int, size: int = 1024) -> dict:
    tmp = Path(tempfile.mkdtemp(prefix=f"vf-perf-s{n}-"))
    engines, servers, ids = [], [], []
    t_setup = time.perf_counter()
    for i in range(n):
        d, ident = f"dom-{i:03d}", f"id-{i:03d}"
        e = bootstrap(tmp, f"d{i:03d}", d, ident, "http://127.0.0.1:0")
        h = _serve(e)
        e.store.execute("UPDATE local_node SET gateway_endpoint=?", (f"http://127.0.0.1:{h.server_address[1]}",))
        engines.append(e)
        servers.append(h)
        ids.append((d, ident))
    edges = []
    if topology == "mesh":
        for i in range(n):
            for j in range(i + 1, n):
                edges.append((i, j))
    else:  # ring
        for i in range(n):
            edges.append((i, (i + 1) % n))
    treaties = {}
    try:
        for i, j in edges:
            treaties[(i, j)] = pair(engines[i], ids[i][0], ids[i][1], engines[j], ids[j][0], ids[j][1])
        setup_s = time.perf_counter() - t_setup
        payload = os.urandom(size).hex()
        times, ok, fail = [], 0, 0
        t_wall = time.perf_counter()
        reasons = {}
        for (i, j), tid in treaties.items():
            lift_quota(engines[i], tid)
            for _ in range(msgs_per_edge):
                t0 = time.perf_counter()
                try:
                    r = engines[i].send_message(ids[i][1], treaty_id=tid, recipient_identity_id=ids[j][1], encrypted_payload=payload)
                    ok += 1 if r.get("delivery", {}).get("ok") else 0
                    if not r.get("delivery", {}).get("ok"):
                        fail += 1
                        reasons["delivery_not_ok"] = reasons.get("delivery_not_ok", 0) + 1
                except Exception as e:
                    fail += 1
                    key = str(getattr(e, "message", e))[:60]
                    reasons[key] = reasons.get(key, 0) + 1
                times.append((time.perf_counter() - t0) * 1000)
        wall = time.perf_counter() - t_wall
        return {
            "topology": topology, "logical_domains": n, "treaties": len(treaties),
            "setup_s": round(setup_s, 2), "message_bytes": size,
            "messages": len(times), "delivered_ok": ok, "failed": fail, "failure_reasons": reasons,
            "quota_override": OVERRIDE_NOTE,
            **stats(times, wall),
        }
    finally:
        for h in servers:
            h.shutdown()
        for e in engines:
            e.store.close()


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default=str(ROOT / "docs/treaty/evidence/performance_matrix.json"))
    ap.add_argument("--quick", action="store_true")
    args = ap.parse_args()
    report = {
        "scope": "localhost single host; LAN 未验证; logical domains are separate engines/SQLite/HTTP gateways in one OS process unless noted",
        "machine": {"platform": platform.platform(), "python": platform.python_version(), "cpu_count": os.cpu_count()},
        "quick": args.quick,
        "crypto_hpke": bench_crypto(args.quick),
    }
    report.update(bench_gateway_and_e2e(args.quick))
    scale = []
    scale.append(bench_scale("mesh", 2, 200 if args.quick else 1000))
    scale.append(bench_scale("mesh", 3, 100 if args.quick else 500))
    scale.append(bench_scale("mesh", 10, 10 if args.quick else 50))
    scale.append(bench_scale("ring", 100, 2 if args.quick else 5))
    report["scale"] = scale
    Path(args.out).parent.mkdir(parents=True, exist_ok=True)
    Path(args.out).write_text(json.dumps(report, indent=2))
    print(json.dumps({k: v for k, v in report.items() if k != "crypto_hpke"}, indent=2)[:4000])
    print("written", args.out)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
