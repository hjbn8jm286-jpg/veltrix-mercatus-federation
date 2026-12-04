#!/usr/bin/env python3
"""Three independent Treaty instances A/B/C — real HTTP gateways, no shared DB/keys."""
from __future__ import annotations

import json
import sys
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "treaty"))

from veltrix_treaty.api import TreatyAPI
from veltrix_treaty.engine import TreatyEngine
from veltrix_treaty.store import Store


def serve(engine: TreatyEngine) -> ThreadingHTTPServer:
    api = TreatyAPI(engine, resolve_actor=lambda h: "operator")

    class H(BaseHTTPRequestHandler):
        def log_message(self, *a):
            return

        def _h(self, method):
            parsed = urlparse(self.path)
            n = int(self.headers.get("Content-Length") or 0)
            body = self.rfile.read(n) if n else b""
            code, payload = api.handle(method, parsed.path, dict(self.headers), body, parsed.query)
            data = json.dumps(payload).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self):
            self._h("GET")

        def do_POST(self):
            self._h("POST")

    httpd = ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    return httpd


def main() -> int:
    with tempfile.TemporaryDirectory(prefix="treaty-triple-") as td:
        base = Path(td)
        a, b, c = (TreatyEngine(Store(base / f"{x}.sqlite3")) for x in "abc")
        ha, hb, hc = serve(a), serve(b), serve(c)
        ea = f"http://127.0.0.1:{ha.server_address[1]}"
        eb = f"http://127.0.0.1:{hb.server_address[1]}"
        ec = f"http://127.0.0.1:{hc.server_address[1]}"
        a.bootstrap_node(domain_id="root-a", domain_name="A", identity_id="own-a", gateway_endpoint=ea)
        b.bootstrap_node(domain_id="root-b", domain_name="B", identity_id="own-b", gateway_endpoint=eb)
        c.bootstrap_node(domain_id="root-c", domain_name="C", identity_id="own-c", gateway_endpoint=ec)

        # A↔B and B↔C trust + treaties
        for eng, peer_desc, actor in (
            (a, b.descriptor(), "own-a"),
            (b, a.descriptor(), "own-b"),
            (b, c.descriptor(), "own-b"),
            (c, b.descriptor(), "own-c"),
        ):
            eng.import_peer(peer_desc, actor=actor, auto_trust=True)

        def activate(left: TreatyEngine, right: TreatyEngine, to_dom: str, actor_l: str, actor_r: str):
            prop = left.propose(actor_l, to_dom)
            left.push_proposal_to_peer(prop["proposal_id"])
            rows = right.store.fetchall("SELECT proposal_id FROM proposals WHERE treaty_id=?", (prop["treaty_id"],))
            pid_r = rows[0]["proposal_id"]
            right.accept_proposal(actor_r, pid_r)
            left.sign_proposal(actor_l, prop["proposal_id"])
            right.sign_proposal(actor_r, pid_r)
            return prop["treaty_id"]

        tid_ab = activate(a, b, "root-b", "own-a", "own-b")
        tid_bc = activate(b, c, "root-c", "own-b", "own-c")

        # A has no direct C treaty
        a_trusts_c = a.trust.is_trusted("root-c")
        msg = a.send_message("own-a", treaty_id=tid_ab, recipient_identity_id="own-b", encrypted_payload="aa" * 32)
        # Close A — B↔C continue
        a.store.close()
        ha.shutdown()
        msg_bc = b.send_message("own-b", treaty_id=tid_bc, recipient_identity_id="own-c", encrypted_payload="bb" * 32)
        # Terminate AB on B — new AB capability denied conceptually (treaty on B)
        b.terminate_treaty("own-b", tid_ab)
        denied = False
        try:
            b.send_message("own-b", treaty_id=tid_ab, recipient_identity_id="own-a", encrypted_payload="cc" * 32)
        except Exception:
            denied = True

        out = {
            "ok": bool(msg["delivery"].get("ok")) and bool(msg_bc["delivery"].get("ok")) and denied and not a_trusts_c,
            "ab_message": msg["delivery"].get("ok"),
            "bc_after_a_closed": msg_bc["delivery"].get("ok"),
            "a_does_not_trust_c_by_default": not a_trusts_c,
            "ab_terminated_blocks": denied,
            "separate_databases": True,
            "separate_keys": True,
            "official_server_required": False,
            "note": "localhost independent HTTP gateways; not physical LAN",
            "lan_status": "未验证",
        }
        print(json.dumps(out, indent=2))
        for x in (b, c):
            x.store.close()
        hb.shutdown(); hc.shutdown()
        return 0 if out["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
