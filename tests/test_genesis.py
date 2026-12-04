"""Genesis 0.1.0 real engine + HTTP tests (no mocks for domain data)."""
from __future__ import annotations

import json
import sys
import tempfile
import threading
import time
import unittest
from concurrent.futures import ThreadPoolExecutor, as_completed
from http.client import HTTPConnection
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "core"))
sys.path.insert(0, str(ROOT / "genesis"))

from veltrix_federation_core.config import load_config  # noqa: E402
from veltrix_federation_core.server import create_server  # noqa: E402
from veltrix_genesis.auth import AuthRegistry, Principal  # noqa: E402
from veltrix_genesis.engine import GenesisEngine  # noqa: E402
from veltrix_genesis.errors import Conflict, Forbidden, ValidationError  # noqa: E402
from veltrix_genesis.store import Store  # noqa: E402


def _cfg(tmpdir: str, port: int) -> dict:
    cfg = load_config(ROOT / "config" / "default.json")
    cfg = json.loads(json.dumps(cfg))  # deep copy
    cfg["server"]["port"] = port
    cfg["genesis"]["data_dir"] = tmpdir
    return cfg


class TestGenesisEngine(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.store = Store(Path(self.tmp.name) / "g.sqlite3")
        self.engine = GenesisEngine(self.store, rate_limit_per_min=10_000)
        self.op_a = Principal("prin-operator-a", roles=["federation.operator"])
        self.op_b = Principal("prin-operator-b", roles=["federation.operator"])
        self.delegate = Principal("prin-delegate-a1", roles=[])
        self.outsider = Principal("prin-outsider", roles=[])

    def tearDown(self):
        self.tmp.cleanup()

    def test_two_roots_isolation_and_tree(self):
        a = self.engine.create_root(
            self.op_a, display_name="A", domain_label="veltrix", sovereignty_level="independent"
        )
        b = self.engine.create_root(
            self.op_b, display_name="B", domain_label="enterprise-root", sovereignty_level="independent"
        )
        self.assertNotEqual(a["domain_id"], b["domain_id"])
        owner = self.engine.create_domain(
            self.op_a,
            parent_domain_id=a["domain_id"],
            display_name="Owner",
            domain_label="owner",
        )
        ai = self.engine.create_domain(
            self.op_a,
            parent_domain_id=owner["domain_id"],
            display_name="AI",
            domain_label="ai",
        )
        self.engine.create_domain(
            self.op_a,
            parent_domain_id=ai["domain_id"],
            display_name="Codex",
            domain_label="codex",
        )
        self.engine.create_domain(
            self.op_a,
            parent_domain_id=ai["domain_id"],
            display_name="Cursor",
            domain_label="cursor",
        )
        self.engine.create_domain(
            self.op_a,
            parent_domain_id=owner["domain_id"],
            display_name="Devices",
            domain_label="devices",
        )
        ent = self.engine.create_domain(
            self.op_b,
            parent_domain_id=b["domain_id"],
            display_name="Enterprise",
            domain_label="enterprise",
        )
        research = self.engine.create_domain(
            self.op_b,
            parent_domain_id=ent["domain_id"],
            display_name="Research",
            domain_label="research",
        )
        self.engine.create_domain(
            self.op_b,
            parent_domain_id=research["domain_id"],
            display_name="Lab",
            domain_label="lab",
        )
        self.engine.create_domain(
            self.op_b,
            parent_domain_id=ent["domain_id"],
            display_name="Security",
            domain_label="security",
        )

        # Cross-root deny
        with self.assertRaises(Forbidden):
            self.engine.require_permission(self.op_a, b["domain_id"], "domain.update")
        with self.assertRaises(Forbidden):
            self.engine.create_domain(
                self.op_a,
                parent_domain_id=b["domain_id"],
                display_name="X",
                domain_label="x",
            )

        tree = self.engine.tree(self.op_a, a["domain_id"])
        self.assertEqual(tree["full_domain_name"], "veltrix")
        self.assertEqual(tree["children"][0]["domain_label"], "owner")

    def test_delegation_and_revoke(self):
        root = self.engine.create_root(
            self.op_a, display_name="A", domain_label="root-a"
        )
        owner = self.engine.create_domain(
            self.op_a,
            parent_domain_id=root["domain_id"],
            display_name="Owner",
            domain_label="owner",
        )
        with self.assertRaises(Forbidden):
            self.engine.create_domain(
                self.delegate,
                parent_domain_id=owner["domain_id"],
                display_name="No",
                domain_label="nope",
            )
        grant = self.engine.delegate(
            self.op_a,
            owner["domain_id"],
            grantee_id=self.delegate.principal_id,
            permissions=["domain.create", "domain.read"],
            max_depth=10,
            max_children=5,
            allow_redelegate=False,
        )
        child = self.engine.create_domain(
            self.delegate,
            parent_domain_id=owner["domain_id"],
            display_name="AI",
            domain_label="ai",
        )
        self.assertTrue(child["full_domain_name"].endswith("ai.owner.root-a"))
        # cannot redelegate
        with self.assertRaises(Forbidden):
            self.engine.delegate(
                self.delegate,
                owner["domain_id"],
                grantee_id=self.outsider.principal_id,
                permissions=["domain.create"],
            )
        # cannot grant beyond own perms
        with self.assertRaises(Forbidden):
            self.engine.delegate(
                self.delegate,
                owner["domain_id"],
                grantee_id=self.outsider.principal_id,
                permissions=["domain.delete"],
                allow_redelegate=True,
            )
        self.engine.revoke(self.op_a, owner["domain_id"], grant["delegation_id"])
        with self.assertRaises(Forbidden):
            self.engine.create_domain(
                self.delegate,
                parent_domain_id=owner["domain_id"],
                display_name="After",
                domain_label="after",
            )

    def test_duplicate_label_illegal_depth_quota(self):
        root = self.engine.create_root(
            self.op_a,
            display_name="A",
            domain_label="r1",
            charter={"max_depth": 2, "max_children": 2, "resource_quota": {"max_domains_total": 3}},
        )
        c1 = self.engine.create_domain(
            self.op_a, parent_domain_id=root["domain_id"], display_name="C1", domain_label="c1",
            charter={"max_depth": 2, "max_children": 2},
        )
        with self.assertRaises(Conflict):
            self.engine.create_domain(
                self.op_a, parent_domain_id=root["domain_id"], display_name="C1b", domain_label="c1"
            )
        with self.assertRaises(ValidationError):
            self.engine.create_domain(
                self.op_a, parent_domain_id=root["domain_id"], display_name="Bad", domain_label="WWW"
            )
        self.engine.create_domain(
            self.op_a, parent_domain_id=root["domain_id"], display_name="C2", domain_label="c2",
            charter={"max_depth": 2, "max_children": 2},
        )
        with self.assertRaises(Forbidden):
            self.engine.create_domain(
                self.op_a, parent_domain_id=root["domain_id"], display_name="C3", domain_label="c3"
            )
        # depth: c1 is depth 1; child depth 2 ok; grandchild depth 3 rejected by max_depth=2
        d2 = self.engine.create_domain(
            self.op_a, parent_domain_id=c1["domain_id"], display_name="D2", domain_label="d2",
            charter={"max_depth": 2, "max_children": 2},
        )
        with self.assertRaises(Forbidden):
            self.engine.create_domain(
                self.op_a, parent_domain_id=d2["domain_id"], display_name="D3", domain_label="d3"
            )

    def test_idempotency_and_concurrency(self):
        root = self.engine.create_root(
            self.op_a, display_name="A", domain_label="conc", idempotency_key="root-1"
        )
        again = self.engine.create_root(
            self.op_a, display_name="A", domain_label="conc", idempotency_key="root-1"
        )
        self.assertEqual(root["domain_id"], again["domain_id"])

        errors = []
        ok = []

        def worker(i):
            try:
                d = self.engine.create_domain(
                    self.op_a,
                    parent_domain_id=root["domain_id"],
                    display_name="Same",
                    domain_label="same",
                )
                ok.append(d["domain_id"])
            except Conflict:
                errors.append("conflict")
            except Exception as e:  # noqa: BLE001
                errors.append(str(e))

        with ThreadPoolExecutor(max_workers=8) as ex:
            futs = [ex.submit(worker, i) for i in range(8)]
            for f in as_completed(futs):
                f.result()
        self.assertEqual(len(ok), 1)
        self.assertGreaterEqual(len(errors), 7)

    def test_lifecycle_export_fork_migration(self):
        root = self.engine.create_root(self.op_a, display_name="A", domain_label="life")
        child = self.engine.create_domain(
            self.op_a, parent_domain_id=root["domain_id"], display_name="C", domain_label="c"
        )
        self.engine.suspend(self.op_a, child["domain_id"])
        with self.assertRaises(Forbidden):
            self.engine.create_domain(
                self.op_a, parent_domain_id=child["domain_id"], display_name="X", domain_label="x"
            )
        self.engine.reactivate(self.op_a, child["domain_id"])
        exp = self.engine.export_domain(self.op_a, root["domain_id"])
        self.assertEqual(exp["domain"]["domain_id"], root["domain_id"])
        plan = self.engine.migration_plan(self.op_a, root["domain_id"])
        self.assertTrue(plan["retains_domain_id"])
        forked = self.engine.fork(self.op_a, root["domain_id"], new_label="life-fork")
        self.assertNotEqual(forked["fork_domain_id"], root["domain_id"])
        self.engine.archive(self.op_a, child["domain_id"])
        # delete with children refused on root
        with self.assertRaises(Forbidden):
            self.engine.delete(self.op_a, root["domain_id"], confirm=True)

    def test_persistence_restart(self):
        root = self.engine.create_root(self.op_a, display_name="A", domain_label="persist")
        did = root["domain_id"]
        path = self.store.db_path
        engine2 = GenesisEngine(Store(path))
        d = engine2.get_domain(did)
        self.assertEqual(d["full_domain_name"], "persist")


class TestGenesisHTTP(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.port = 18901 + (int(time.time() * 1000) % 100)
        cfg = _cfg(self.tmp.name, self.port)
        self.httpd = create_server(cfg)
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()
        time.sleep(0.15)

    def tearDown(self):
        self.httpd.shutdown()
        self.httpd.server_close()
        self.tmp.cleanup()

    def _req(self, method, path, body=None, token="dev-operator-a-token"):
        conn = HTTPConnection("127.0.0.1", self.port, timeout=10)
        raw = None if body is None else json.dumps(body).encode()
        headers = {"Authorization": f"Bearer {token}", "Content-Type": "application/json"}
        conn.request(method, path, body=raw, headers=headers)
        resp = conn.getresponse()
        data = json.loads(resp.read().decode())
        conn.close()
        return resp.status, data

    def test_http_auth_and_roots(self):
        st, health = self._req("GET", "/health", token="")
        # health open
        self.assertEqual(st, 200)
        self.assertEqual(health["phase"], 6)
        st, data = self._req("POST", "/v1/genesis/roots", {"display_name": "A", "domain_label": "httpa"}, token="dev-outsider-token")
        self.assertEqual(st, 403)
        st, data = self._req("POST", "/v1/genesis/roots", {"display_name": "A", "domain_label": "httpa"})
        self.assertEqual(st, 200)
        self.assertTrue(data["ok"])
        st, listed = self._req("GET", "/v1/genesis/domains")
        self.assertEqual(st, 200)
        self.assertGreaterEqual(listed["count"], 1)
        st, oa = self._req("GET", "/v1/genesis/openapi.json")
        self.assertEqual(st, 200)
        self.assertEqual(oa["info"]["version"], "0.1.0")


class TestDualInstance(unittest.TestCase):
    def test_separate_databases(self):
        with tempfile.TemporaryDirectory() as d1, tempfile.TemporaryDirectory() as d2:
            e1 = GenesisEngine(Store(Path(d1) / "a.sqlite3"), rate_limit_per_min=10000)
            e2 = GenesisEngine(Store(Path(d2) / "b.sqlite3"), rate_limit_per_min=10000)
            op = Principal("prin-operator-a", roles=["federation.operator"])
            r1 = e1.create_root(op, display_name="I1", domain_label="inst1")
            r2 = e2.create_root(op, display_name="I2", domain_label="inst2")
            self.assertNotEqual(r1["domain_id"], r2["domain_id"])
            with self.assertRaises(Exception):
                e1.get_domain(r2["domain_id"])
            with self.assertRaises(Exception):
                e2.get_domain(r1["domain_id"])


if __name__ == "__main__":
    unittest.main()
