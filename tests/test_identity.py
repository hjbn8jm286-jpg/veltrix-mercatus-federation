from __future__ import annotations

import json
import os
import sys
import tempfile
import threading
import time
import unittest
from http.client import HTTPConnection
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "core"))
sys.path.insert(0, str(ROOT / "genesis"))
sys.path.insert(0, str(ROOT / "identity"))

os.environ["VF_IDENTITY_KEY_BACKEND"] = "file"

from veltrix_federation_core.config import load_config  # noqa: E402
from veltrix_federation_core.server import create_server  # noqa: E402
from veltrix_genesis.engine import GenesisEngine  # noqa: E402
from veltrix_genesis.auth import Principal  # noqa: E402
from veltrix_genesis.store import Store as GenesisStore  # noqa: E402
from veltrix_identity.engine import Forbidden, IdentityEngine  # noqa: E402
from veltrix_identity.store import Store as IdentityStore  # noqa: E402


def _cfg(tmpdir: str, port: int) -> dict:
    cfg = load_config(ROOT / "config" / "default.json")
    cfg = json.loads(json.dumps(cfg))
    cfg["server"]["port"] = port
    cfg["genesis"]["data_dir"] = tmpdir
    return cfg


class TestIdentityEngine(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        gstore = GenesisStore(Path(self.tmp.name) / "g.sqlite3")
        self.genesis = GenesisEngine(gstore, rate_limit_per_min=10000)
        self.store = IdentityStore(Path(self.tmp.name) / "i.sqlite3")
        self.engine = IdentityEngine(self.store, key_dir=Path(self.tmp.name) / "keys", genesis_engine=self.genesis)
        self.operator = Principal("prin-operator-a", roles=["federation.operator"])
        self.root = self.genesis.create_root(self.operator, display_name="A", domain_label="roota")

    def tearDown(self):
        self.tmp.cleanup()

    def _activate(self, ident: dict) -> dict:
        key_id = ident["keys"][0]["key_id"]
        ch = self.engine.challenge(identity_id=ident["identity_id"], key_id=key_id, service="test", purpose="authentication")
        sig = self.engine.sign_registered_challenge(ident["identity_id"], key_id, ch["challenge_id"])
        return self.engine.verify(
            identity_id=ident["identity_id"], key_id=key_id, challenge_id=ch["challenge_id"], signature=sig["signature"]
        )

    def _agent_meta(self):
        return {
            "capabilities": ["chat", "code"],
            "allowed_operations": ["read", "summarize"],
            "allowed_resources": ["domain:local"],
            "budget_limits": {"tokens": 1000, "actions_per_day": 50},
            "allow_redelegation": False,
            "credential_ttl_s": 3600,
            "platform_adapters": ["codex", "cursor"],
        }

    def _device_meta(self):
        return {
            "platform": "macos",
            "device_label": "mac-dev-1",
            "attestation_status": "unverified",
            "hardware_fingerprint_hint": "board-serial-hash",
        }

    def test_create_five_types_and_verify(self):
        ids = []
        for t in ("HUMAN", "AGENT", "DEVICE", "ORGANIZATION", "SERVICE"):
            kwargs = {"identity_type": t, "display_name": t, "actor_id": "bootstrap"}
            if t == "AGENT":
                kwargs["controller_id"] = "id-controller"
                kwargs["metadata"] = self._agent_meta()
            elif t == "DEVICE":
                kwargs["controller_id"] = "id-controller"
                kwargs["metadata"] = self._device_meta()
            ident = self.engine.create_identity(**kwargs)
            ids.append(ident["identity_id"])
            auth = self._activate(ident)
            self.assertTrue(auth["session_token"].startswith("idsess_"))
        self.assertEqual(len(set(ids)), 5)

    def test_agent_and_device_metadata_enforced(self):
        with self.assertRaises(Exception):
            self.engine.create_identity(identity_type="AGENT", display_name="Bot", actor_id="bootstrap")
        with self.assertRaises(Exception):
            self.engine.create_identity(
                identity_type="AGENT",
                display_name="Bot",
                actor_id="bootstrap",
                controller_id="id-controller",
                metadata={"capabilities": []},
            )
        agent = self.engine.create_identity(
            identity_type="AGENT",
            display_name="Bot",
            actor_id="bootstrap",
            controller_id="id-controller",
            metadata=self._agent_meta(),
        )
        self.assertEqual(agent["metadata"]["budget_limits"]["tokens"], 1000.0)
        self.assertFalse(agent["metadata"]["live_platform_federation"])
        with self.assertRaises(Exception):
            self.engine.create_identity(identity_type="DEVICE", display_name="Phone", actor_id="bootstrap")
        device = self.engine.create_identity(
            identity_type="DEVICE",
            display_name="Phone",
            actor_id="bootstrap",
            controller_id="id-controller",
            metadata=self._device_meta(),
        )
        self.assertEqual(device["metadata"]["attestation_status"], "unverified")
        auth = self._activate(agent)
        actor = self.engine.resolve_session(auth["session_token"])
        updated = self.engine.update_metadata(
            actor,
            agent["identity_id"],
            {
                **self._agent_meta(),
                "budget_limits": {"tokens": 200, "actions_per_day": 10},
                "allow_redelegation": True,
            },
        )
        self.assertEqual(updated["metadata"]["budget_limits"]["tokens"], 200.0)
        self.assertTrue(updated["metadata"]["allow_redelegation"])

    def test_legacy_principal_migrate_without_elevation(self):
        result = self.engine.migrate_legacy_principal(
            actor_id="bootstrap",
            legacy_principal_id="prin-operator-a",
            display_name="Operator A Real",
            note="dev bearer replacement",
        )
        self.assertTrue(result["ok"])
        self.assertFalse(result["elevated"])
        identity = result["identity"]
        link = result["link"]
        self.assertEqual(link["status"], "linked_pending")
        self.assertFalse(link["elevated"])
        # Genesis still owned by legacy principal until remap after activation
        self.genesis.store.execute(
            "UPDATE domains SET owner_id=?, administrator_ids=? WHERE domain_id=?",
            (
                "prin-operator-a",
                self.genesis.store.dumps(["prin-operator-a"]),
                self.root["domain_id"],
            ),
        )
        auth = self._activate(identity)
        actor = self.engine.resolve_session(auth["session_token"])
        self.assertEqual(actor["roles"], [])
        remapped = self.engine.remap_legacy_genesis(actor, identity["identity_id"])
        self.assertTrue(remapped["ok"])
        self.assertFalse(remapped["elevated"])
        domain = self.genesis.get_domain(self.root["domain_id"])
        self.assertEqual(domain["owner_id"], identity["identity_id"])
        self.assertIn(identity["identity_id"], domain["administrator_ids"])
        self.assertNotIn("prin-operator-a", domain["administrator_ids"])
        # identity session still has no federation.operator role
        sess = self.engine.resolve_session(auth["session_token"])
        self.assertEqual(sess["roles"], [])
        with self.assertRaises(Exception):
            self.engine.migrate_legacy_principal(
                actor_id="bootstrap",
                legacy_principal_id="prin-operator-a",
                display_name="dup",
            )

    def test_replay_and_wrong_signature_rejected(self):
        ident = self.engine.create_identity(identity_type="HUMAN", display_name="Alice", actor_id="bootstrap")
        key_id = ident["keys"][0]["key_id"]
        ch = self.engine.challenge(identity_id=ident["identity_id"], key_id=key_id, service="svc", purpose="authentication")
        sig = self.engine.sign_registered_challenge(ident["identity_id"], key_id, ch["challenge_id"])
        self.engine.verify(identity_id=ident["identity_id"], key_id=key_id, challenge_id=ch["challenge_id"], signature=sig["signature"])
        with self.assertRaises(Forbidden):
            self.engine.verify(identity_id=ident["identity_id"], key_id=key_id, challenge_id=ch["challenge_id"], signature=sig["signature"])
        ident2 = self.engine.create_identity(identity_type="HUMAN", display_name="Bob", actor_id="bootstrap")
        key2 = ident2["keys"][0]["key_id"]
        ch2 = self.engine.challenge(identity_id=ident2["identity_id"], key_id=key2, service="svc", purpose="authentication")
        bad = self.engine.sign_registered_challenge(ident["identity_id"], key_id, ch["challenge_id"])
        with self.assertRaises(Forbidden):
            self.engine.verify(identity_id=ident2["identity_id"], key_id=key2, challenge_id=ch2["challenge_id"], signature=bad["signature"])

    def test_key_rotate_preserves_identity_and_credential_revoke(self):
        ident = self.engine.create_identity(identity_type="HUMAN", display_name="Alice", actor_id="bootstrap")
        auth = self._activate(ident)
        actor = self.engine.resolve_session(auth["session_token"])
        rot = self.engine.rotate_key(actor, ident["identity_id"])
        self.assertEqual(rot["identity_id"], ident["identity_id"])
        cred = self.engine.issue_credential(
            actor,
            issuer_id=ident["identity_id"],
            subject_id=ident["identity_id"],
            audience="self",
            credential_type="temporary_access",
            claims={"scope": "test"},
            expires_at=None,
        )
        self.assertTrue(cred["ok"])
        self.engine.revoke_credential(actor, cred["credential"]["credential_id"])
        with self.assertRaises(Forbidden):
            self.engine.verify_credential(credential_id=cred["credential"]["credential_id"])

    def test_join_domain_admin_binds_genesis(self):
        ident = self.engine.create_identity(identity_type="HUMAN", display_name="Owner", actor_id="bootstrap")
        auth = self._activate(ident)
        # bootstrap existing root admin by operator mutating Genesis owner/admin directly for test
        self.genesis.store.execute(
            "UPDATE domains SET administrator_ids=? WHERE domain_id=?",
            (self.genesis.store.dumps([self.operator.principal_id]), self.root["domain_id"]),
        )
        mem = self.engine.join_domain(
            {"identity_id": self.operator.principal_id},
            identity_id=ident["identity_id"],
            domain_id=self.root["domain_id"],
            role="admin",
            permissions=["domain.read"],
        )
        domain = self.genesis.get_domain(self.root["domain_id"])
        self.assertIn(ident["identity_id"], domain["administrator_ids"])
        self.assertEqual(mem["role"], "admin")

    def test_leave_domain_revokes_membership_and_unbinds_genesis_admin(self):
        ident = self.engine.create_identity(identity_type="HUMAN", display_name="Owner", actor_id="bootstrap")
        auth = self._activate(ident)
        actor = self.engine.resolve_session(auth["session_token"])
        self.genesis.store.execute(
            "UPDATE domains SET administrator_ids=? WHERE domain_id=?",
            (self.genesis.store.dumps([self.operator.principal_id]), self.root["domain_id"]),
        )
        mem = self.engine.join_domain(
            {"identity_id": self.operator.principal_id},
            identity_id=ident["identity_id"],
            domain_id=self.root["domain_id"],
            role="admin",
            permissions=["domain.read"],
        )
        left = self.engine.leave_domain(actor, identity_id=ident["identity_id"], membership_id=mem["membership_id"])
        self.assertEqual(left["membership_status"], "revoked")
        domain = self.genesis.get_domain(self.root["domain_id"])
        self.assertNotIn(ident["identity_id"], domain["administrator_ids"])

    def test_execute_migration_moves_membership_without_inheriting_role(self):
        ident = self.engine.create_identity(identity_type="HUMAN", display_name="Mover", actor_id="bootstrap")
        auth = self._activate(ident)
        actor = self.engine.resolve_session(auth["session_token"])
        self.genesis.store.execute(
            "UPDATE domains SET administrator_ids=? WHERE domain_id=?",
            (self.genesis.store.dumps([self.operator.principal_id]), self.root["domain_id"]),
        )
        source = self.engine.join_domain(
            {"identity_id": self.operator.principal_id},
            identity_id=ident["identity_id"],
            domain_id=self.root["domain_id"],
            role="admin",
            permissions=["domain.read"],
        )
        target = self.genesis.create_domain(
            self.operator,
            parent_domain_id=self.root["domain_id"],
            display_name="Target",
            domain_label="target",
        )
        self.genesis.delegate(
            self.operator,
            target["domain_id"],
            grantee_id=ident["identity_id"],
            permissions=["administrator.manage"],
        )
        result = self.engine.execute_migration(
            actor,
            identity_id=ident["identity_id"],
            target_domain_id=target["domain_id"],
            source_membership_id=source["membership_id"],
        )
        self.assertTrue(result["ok"])
        self.assertEqual(result["target_membership"]["role"], "member")
        self.assertIn(source["membership_id"], result["revoked_source_membership_ids"])
        current = self.engine.get_identity(ident["identity_id"])
        by_id = {m["membership_id"]: m for m in current["memberships"]}
        self.assertEqual(by_id[source["membership_id"]]["membership_status"], "revoked")
        migrated = [m for m in current["memberships"] if m["domain_id"] == target["domain_id"]]
        self.assertEqual(len(migrated), 1)
        self.assertEqual(migrated[0]["role"], "member")
        self.assertEqual(migrated[0]["permissions"], [])


class TestIdentityHTTP(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.port = 19001 + (int(time.time() * 1000) % 100)
        cfg = _cfg(self.tmp.name, self.port)
        self.httpd = create_server(cfg)
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()
        time.sleep(0.15)

    def tearDown(self):
        self.httpd.shutdown()
        self.httpd.server_close()
        self.tmp.cleanup()

    def _req(self, method, path, body=None, token=None):
        conn = HTTPConnection("127.0.0.1", self.port, timeout=15)
        raw = None if body is None else json.dumps(body).encode()
        headers = {"Content-Type": "application/json"}
        if token is not None:
            headers["Authorization"] = f"Bearer {token}"
        conn.request(method, path, body=raw, headers=headers)
        resp = conn.getresponse()
        data = json.loads(resp.read().decode())
        conn.close()
        return resp.status, data

    def test_register_verify_and_health(self):
        st, health = self._req("GET", "/health")
        self.assertEqual(st, 200)
        self.assertEqual(health["identity"]["version"], "0.1.0")
        st, reg = self._req("POST", "/v1/identity/register", {"identity_type": "HUMAN", "display_name": "Alice"})
        self.assertEqual(st, 200)
        identity = reg["identity"]
        key_id = identity["keys"][0]["key_id"]
        st, ch = self._req("POST", "/v1/identity/challenge", {
            "identity_id": identity["identity_id"], "key_id": key_id, "service": "http", "purpose": "authentication"
        })
        self.assertEqual(st, 200)
        # internal signing helper for local end-to-end proof
        api = self.httpd.RequestHandlerClass.identity_api
        sig = api.engine.sign_registered_challenge(identity["identity_id"], key_id, ch["challenge"]["challenge_id"])
        st, vr = self._req("POST", "/v1/identity/verify", {
            "identity_id": identity["identity_id"], "key_id": key_id, "challenge_id": ch["challenge"]["challenge_id"], "signature": sig["signature"]
        })
        self.assertEqual(st, 200)
        token = vr["session_token"]
        st, me = self._req("GET", f"/v1/identity/{identity['identity_id']}", token=token)
        self.assertEqual(st, 200)
        self.assertEqual(me["identity"]["identity_id"], identity["identity_id"])

    def test_membership_leave_and_migration_execute_routes(self):
        api = self.httpd.RequestHandlerClass.identity_api
        genesis = api.engine.genesis
        operator = Principal("prin-operator-a", roles=["federation.operator"])
        root = genesis.create_root(operator, display_name="HTTP Root", domain_label="httproot")
        genesis.store.execute(
            "UPDATE domains SET administrator_ids=? WHERE domain_id=?",
            (genesis.store.dumps([operator.principal_id]), root["domain_id"]),
        )
        st, reg = self._req("POST", "/v1/identity/register", {"identity_type": "HUMAN", "display_name": "Alice"})
        self.assertEqual(st, 200)
        identity = reg["identity"]
        key_id = identity["keys"][0]["key_id"]
        st, ch = self._req("POST", "/v1/identity/challenge", {
            "identity_id": identity["identity_id"], "key_id": key_id, "service": "http", "purpose": "authentication"
        })
        sig = api.engine.sign_registered_challenge(identity["identity_id"], key_id, ch["challenge"]["challenge_id"])
        st, vr = self._req("POST", "/v1/identity/verify", {
            "identity_id": identity["identity_id"], "key_id": key_id, "challenge_id": ch["challenge"]["challenge_id"], "signature": sig["signature"]
        })
        token = vr["session_token"]
        joined = api.engine.join_domain(
            {"identity_id": operator.principal_id},
            identity_id=identity["identity_id"],
            domain_id=root["domain_id"],
            role="admin",
            permissions=["domain.read"],
        )
        st, left = self._req("POST", f"/v1/identity/{identity['identity_id']}/memberships/leave", {
            "membership_id": joined["membership_id"],
        }, token=token)
        self.assertEqual(st, 200)
        self.assertEqual(left["membership"]["membership_status"], "revoked")
        target = genesis.create_domain(
            operator,
            parent_domain_id=root["domain_id"],
            display_name="Target",
            domain_label="target-http",
        )
        genesis.delegate(
            operator,
            target["domain_id"],
            grantee_id=identity["identity_id"],
            permissions=["administrator.manage"],
        )
        rejoined = api.engine.join_domain(
            {"identity_id": operator.principal_id},
            identity_id=identity["identity_id"],
            domain_id=root["domain_id"],
            role="member",
            permissions=["domain.read"],
        )
        st, migrated = self._req("POST", f"/v1/identity/{identity['identity_id']}/migration/execute", {
            "target_domain_id": target["domain_id"],
            "source_membership_id": rejoined["membership_id"],
        }, token=token)
        self.assertEqual(st, 200)
        self.assertTrue(migrated["ok"])
        self.assertEqual(migrated["target_membership"]["role"], "member")

    def test_agent_register_and_legacy_migrate_routes(self):
        st, bad = self._req("POST", "/v1/identity/register", {
            "identity_type": "AGENT",
            "display_name": "Bot",
        })
        self.assertEqual(st, 400)
        st, reg = self._req("POST", "/v1/identity/register", {
            "identity_type": "AGENT",
            "display_name": "Bot",
            "controller_id": "id-controller",
            "metadata": {
                "capabilities": ["chat"],
                "allowed_operations": ["read"],
                "allowed_resources": ["domain:local"],
                "budget_limits": {"tokens": 10},
            },
        })
        self.assertEqual(st, 200)
        self.assertEqual(reg["identity"]["metadata"]["budget_limits"]["tokens"], 10.0)
        st, mig = self._req("POST", "/v1/identity/legacy/migrate", {
            "legacy_principal_id": "prin-delegate-a1",
            "display_name": "Delegate Real",
        })
        self.assertEqual(st, 200)
        self.assertFalse(mig["elevated"])
        identity = mig["identity"]
        key_id = identity["keys"][0]["key_id"]
        api = self.httpd.RequestHandlerClass.identity_api
        st, ch = self._req("POST", "/v1/identity/challenge", {
            "identity_id": identity["identity_id"], "key_id": key_id, "service": "http", "purpose": "authentication"
        })
        sig = api.engine.sign_registered_challenge(identity["identity_id"], key_id, ch["challenge"]["challenge_id"])
        st, vr = self._req("POST", "/v1/identity/verify", {
            "identity_id": identity["identity_id"], "key_id": key_id,
            "challenge_id": ch["challenge"]["challenge_id"], "signature": sig["signature"],
        })
        self.assertEqual(st, 200)
        st, links = self._req("GET", "/v1/identity/legacy/links", token=vr["session_token"])
        self.assertEqual(st, 200)
        self.assertTrue(any(x["legacy_principal_id"] == "prin-delegate-a1" for x in links["links"]))


if __name__ == "__main__":
    unittest.main()
