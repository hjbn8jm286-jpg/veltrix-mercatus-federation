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
sys.path.insert(0, str(ROOT / "vault"))

os.environ["VF_IDENTITY_KEY_BACKEND"] = "file"

from veltrix_federation_core.config import load_config  # noqa: E402
from veltrix_federation_core.server import create_server  # noqa: E402
from veltrix_vault.engine import Forbidden, ValidationError, VaultEngine  # noqa: E402
from veltrix_vault.sidecar_client import EndpointSidecar, spawn_endpoint_sidecar  # noqa: E402
from veltrix_vault.store import Store as VaultStore  # noqa: E402


def _cfg(tmpdir: str, port: int) -> dict:
    cfg = load_config(ROOT / "config" / "default.json")
    cfg = json.loads(json.dumps(cfg))
    cfg["server"]["port"] = port
    cfg["genesis"]["data_dir"] = tmpdir
    return cfg


class TestVaultEngine(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.store = VaultStore(Path(self.tmp.name) / "vault.sqlite3")
        self.engine = VaultEngine(self.store, secure_dir=Path(self.tmp.name) / "secure")

    def tearDown(self):
        self.tmp.cleanup()

    def test_bootstrap_policy_and_register_rotate_revoke_key(self):
        policy = self.engine.bootstrap_domain_vault(
            "actor-bootstrap",
            domain_id="dom-root",
            governance_mode="sovereign",
        )
        self.assertEqual(policy["governance_mode"], "sovereign")
        self.assertFalse(policy["recovery_policy"]["server_group_state_allowed"])

        key = self.engine.register_key(
            "actor-bootstrap",
            owner_identity_id="id-alice",
            domain_id="dom-root",
            group_id=None,
            key_type="identity_encryption",
            algorithm="X25519",
            key_purpose="e2e",
            public_key="pub_alice_x25519",
            secure_storage_reference="sec-alice-v1",
            trust_binding={"fingerprint": "abc123", "confirmed": True},
        )
        self.assertEqual(key["key_status"], "active")
        rotated = self.engine.rotate_key("actor-bootstrap", key["key_id"], new_public_key="pub_alice_x25519_v2")
        self.assertEqual(rotated["key_version"], 2)
        self.assertEqual(rotated["previous_key_id"], key["key_id"])
        revoked = self.engine.revoke_key("actor-bootstrap", rotated["key_id"])
        self.assertEqual(revoked["key_status"], "revoked")

    def test_personal_mode_rejects_server_decrypt_policy(self):
        self.engine.bootstrap_domain_vault("actor-bootstrap", domain_id="dom-personal", governance_mode="personal")
        with self.assertRaises(ValueError):
            self.engine.update_domain_policy(
                "actor-bootstrap",
                "dom-personal",
                {"central_server_can_decrypt": True},
            )

    def test_personal_mode_rejects_server_mls_group_state(self):
        self.engine.bootstrap_domain_vault("actor-bootstrap", domain_id="dom-personal", governance_mode="personal")
        with self.assertRaises(Forbidden):
            self.engine.upsert_group(
                "actor-bootstrap",
                group_id="g-secret",
                domain_id="dom-personal",
                epoch=1,
                state_ref="control-plane-secrets",
            )
        meta = self.engine.upsert_group(
            "actor-bootstrap",
            group_id="g-meta",
            domain_id="dom-personal",
            epoch=1,
            state_ref="sidecar-local",
        )
        self.assertEqual(meta["state_ref"], "sidecar-local")

    def test_invalid_key_type_rejected(self):
        self.engine.bootstrap_domain_vault("actor-bootstrap", domain_id="dom-root", governance_mode="sovereign")
        with self.assertRaises(ValidationError):
            self.engine.register_key(
                "actor-bootstrap",
                owner_identity_id="id-alice",
                domain_id="dom-root",
                group_id=None,
                key_type="all_in_one",
                algorithm="X25519",
                key_purpose="e2e",
                public_key="pub",
                secure_storage_reference="sec",
                trust_binding={},
            )


class TestVaultHTTP(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.port = 19101 + (int(time.time() * 1000) % 100)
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
        conn = HTTPConnection("127.0.0.1", self.port, timeout=15)
        raw = None if body is None else json.dumps(body).encode()
        headers = {"Content-Type": "application/json", "Authorization": f"Bearer {token}"}
        conn.request(method, path, body=raw, headers=headers)
        resp = conn.getresponse()
        data = json.loads(resp.read().decode())
        conn.close()
        return resp.status, data

    def test_vault_health_and_key_routes(self):
        st, health = self._req("GET", "/health", token="dev-operator-a-token")
        self.assertEqual(st, 200)
        self.assertEqual(health["vault"]["version"], "0.1.0")

        st, boot = self._req(
            "POST",
            "/v1/vault/domains/dom-root/policy",
            {"governance_mode": "sovereign"},
        )
        self.assertEqual(st, 200)
        self.assertEqual(boot["policy"]["governance_mode"], "sovereign")

        st, reg = self._req(
            "POST",
            "/v1/vault/keys/register",
            {
                "owner_identity_id": "id-alice",
                "domain_id": "dom-root",
                "key_type": "identity_encryption",
                "algorithm": "X25519",
                "key_purpose": "e2e",
                "public_key": "pub_alice",
                "secure_storage_reference": "sec-alice-v1",
                "trust_binding": {"fingerprint": "abc123", "confirmed": True},
            },
        )
        self.assertEqual(st, 200)
        key_id = reg["key"]["key_id"]

        st, got = self._req("GET", f"/v1/vault/keys/{key_id}")
        self.assertEqual(st, 200)
        self.assertEqual(got["key"]["key_id"], key_id)

        st, listed = self._req("GET", "/v1/vault/keys")
        self.assertEqual(st, 200)
        self.assertTrue(any(k["key_id"] == key_id for k in listed["keys"]))

        st, rotated = self._req("POST", f"/v1/vault/keys/{key_id}/rotate", {"public_key": "pub_alice_v2"})
        self.assertEqual(st, 200)
        self.assertEqual(rotated["key"]["key_version"], 2)

        st, policy = self._req("GET", "/v1/vault/domains/dom-root/policy")
        self.assertEqual(st, 200)
        self.assertEqual(policy["policy"]["governance_mode"], "sovereign")

        st, denied = self._req("POST", "/v1/vault/envelopes/missing/decrypt", {})
        self.assertEqual(st, 403)
        self.assertEqual(denied["error"], "forbidden")


class TestVaultSidecarE2E(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        root = Path(self.tmp.name)
        self.token = "sidecar-test-token"
        self.sock = root / "sidecar.sock"
        self.proc = spawn_endpoint_sidecar(socket_path=self.sock, token=self.token, state_dir=root / "state")
        self.client = EndpointSidecar(self.sock, self.token)
        self.store = VaultStore(root / "vault.sqlite3")
        self.engine = VaultEngine(self.store, secure_dir=root / "secure")

    def tearDown(self):
        self.proc.terminate()
        self.proc.wait(timeout=5)
        self.tmp.cleanup()

    def test_hpke_roundtrip_control_plane_cannot_decrypt(self):
        import base64

        ping = self.client.call("ping")
        self.assertTrue(ping["ok"])
        alice = self.client.call("hpke.generate", {"identity_id": "id-alice"})
        bob = self.client.call("hpke.generate", {"identity_id": "id-bob"})
        self.engine.bootstrap_domain_vault("actor", domain_id="dom-root", governance_mode="personal")
        alice_key = self.engine.register_key(
            "actor",
            owner_identity_id="id-alice",
            domain_id="dom-root",
            group_id=None,
            key_type="identity_encryption",
            algorithm="X25519",
            key_purpose="e2e",
            public_key=alice["public_key"],
            secure_storage_reference="sidecar://id-alice",
            trust_binding={"confirmed": True},
        )
        bob_key = self.engine.register_key(
            "actor",
            owner_identity_id="id-bob",
            domain_id="dom-root",
            group_id=None,
            key_type="identity_encryption",
            algorithm="X25519",
            key_purpose="e2e",
            public_key=bob["public_key"],
            trust_binding={"confirmed": True},
            secure_storage_reference="sidecar://id-bob",
        )
        with self.assertRaises(Forbidden):
            self.engine.register_key(
                "actor",
                owner_identity_id="id-bob",
                domain_id="dom-root",
                group_id=None,
                key_type="identity_encryption",
                algorithm="X25519",
                key_purpose="e2e",
                public_key="forged-public-key",
                secure_storage_reference="sidecar://id-bob-forged",
                trust_binding={"confirmed": False},
            )
        plaintext = base64.b64encode(b"hello-e2e").decode("ascii")
        sealed = self.client.call(
            "hpke.seal",
            {
                "recipient_public_key": bob["public_key"],
                "aad": "",
                "plaintext": plaintext,
            },
        )
        stored = self.engine.store_envelope(
            "actor",
            {
                "sender_identity_id": "id-alice",
                "recipient_identity_id": "id-bob",
                "source_domain_id": "dom-root",
                "target_domain_id": "dom-root",
                "ciphertext": sealed["ciphertext"],
                "encapsulated_key": sealed["encapsulated_key"],
                "sender_key_id": alice_key["key_id"],
                "recipient_key_id": bob_key["key_id"],
                "nonce": sealed["nonce"],
            },
        )
        self.assertNotIn("plaintext", stored)
        with self.assertRaises(Forbidden):
            self.engine.server_decrypt_forbidden()
        opened = self.client.call(
            "hpke.open",
            {
                "identity_id": "id-bob",
                "encapsulated_key": stored["encapsulated_key"],
                "ciphertext": stored["ciphertext"],
                "aad": "",
            },
        )
        self.assertEqual(base64.b64decode(opened["plaintext"]), b"hello-e2e")
        with self.assertRaises(Exception):
            self.client.call("vault.server_decrypt", {})
        import hmac as hmaclib
        import json as jsonlib
        import socket as socklib
        payload_s = jsonlib.dumps({}, separators=(",", ":"), sort_keys=True)
        ts = str(int(time.time()))
        body = jsonlib.dumps({"id": "sid-replay", "op": "ping", "nonce": "fixed-nonce", "ts": ts, "payload": payload_s, "mac": hmaclib.new(self.token.encode(), f"sid-replay\nping\nfixed-nonce\n{ts}\n".encode() + payload_s.encode(), "sha256").hexdigest()})
        def _send(raw: str) -> dict:
            s = socklib.socket(socklib.AF_UNIX, socklib.SOCK_STREAM)
            s.connect(str(self.sock))
            s.sendall((raw + "\n").encode())
            data = s.recv(65536)
            s.close()
            return jsonlib.loads(data.decode())
        first = _send(body)
        self.assertTrue(first.get("ok"))
        replay = _send(body)
        self.assertFalse(replay.get("ok"))
        self.assertIn("replay", str(replay.get("error")))
        payload_s = jsonlib.dumps({}, separators=(",", ":"), sort_keys=True)
        bad_id = "sid-badmac"
        bad_nonce = "other-nonce"
        bad = {
            "id": bad_id,
            "op": "ping",
            "nonce": bad_nonce,
            "ts": str(int(time.time())),
            "payload": payload_s,
            "mac": "00" * 32,
        }
        rejected = _send(jsonlib.dumps(bad))
        self.assertFalse(rejected.get("ok"))
        self.assertIn("mac", str(rejected.get("error")))
        stale = {
            "id": "sid-stale",
            "op": "ping",
            "nonce": "stale-nonce",
            "ts": str(int(time.time()) - 3600),
            "payload": payload_s,
            "mac": hmaclib.new(self.token.encode(), f"sid-stale\nping\nstale-nonce\n{int(time.time()) - 3600}\n".encode() + payload_s.encode(), "sha256").hexdigest(),
        }
        stale["mac"] = hmaclib.new(
            self.token.encode(),
            f"sid-stale\nping\nstale-nonce\n{stale['ts']}\n{payload_s}".encode(),
            "sha256",
        ).hexdigest()
        aged = _send(jsonlib.dumps(stale))
        self.assertFalse(aged.get("ok"))
        self.assertIn("stale", str(aged.get("error")))

    def test_mls_create_add_encrypt_decrypt(self):
        import base64

        created = self.client.call("mls.create", {"identity_id": "alice"})
        kp = self.client.call("mls.key_package", {"identity_id": "bob"})
        added = self.client.call(
            "mls.add",
            {"identity_id": "alice", "group_id": created["group_id"], "key_package": kp["key_package"]},
        )
        joined = self.client.call("mls.join", {"identity_id": "bob", "welcome": added["welcome"]})
        self.assertEqual(joined["group_id"], created["group_id"])
        enc = self.client.call(
            "mls.encrypt",
            {
                "identity_id": "alice",
                "group_id": created["group_id"],
                "plaintext": base64.b64encode(b"group-hello").decode("ascii"),
            },
        )
        dec = self.client.call(
            "mls.decrypt",
            {
                "identity_id": "bob",
                "group_id": joined["group_id"],
                "ciphertext": enc["ciphertext"],
            },
        )
        self.assertEqual(base64.b64decode(dec["plaintext"]), b"group-hello")
        with self.assertRaises(Exception):
            self.client.call("mls.join", {"identity_id": "bob-replay", "welcome": added["welcome"]})

    def test_mls_survives_sidecar_restart(self):
        import base64

        created = self.client.call("mls.create", {"identity_id": "alice"})
        kp = self.client.call("mls.key_package", {"identity_id": "bob"})
        added = self.client.call(
            "mls.add",
            {"identity_id": "alice", "group_id": created["group_id"], "key_package": kp["key_package"]},
        )
        self.client.call("mls.join", {"identity_id": "bob", "welcome": added["welcome"]})
        self.proc.terminate()
        self.proc.wait(timeout=5)
        self.proc = spawn_endpoint_sidecar(socket_path=self.sock, token=self.token, state_dir=Path(self.tmp.name) / "state")
        self.client = EndpointSidecar(self.sock, self.token)
        enc = self.client.call(
            "mls.encrypt",
            {
                "identity_id": "alice",
                "group_id": created["group_id"],
                "plaintext": base64.b64encode(b"after-restart").decode("ascii"),
            },
        )
        dec = self.client.call(
            "mls.decrypt",
            {
                "identity_id": "bob",
                "group_id": created["group_id"],
                "ciphertext": enc["ciphertext"],
            },
        )
        self.assertEqual(base64.b64decode(dec["plaintext"]), b"after-restart")

    def test_backup_export_import_and_dual_instance_hpke(self):
        import base64

        root = Path(self.tmp.name)
        alice = self.client.call("hpke.generate", {"identity_id": "id-alice"})
        bob_dir = root / "bob-state"
        bob_sock = root / "bob.sock"
        bob_proc = spawn_endpoint_sidecar(socket_path=bob_sock, token=self.token, state_dir=bob_dir)
        try:
            bob_client = EndpointSidecar(bob_sock, self.token)
            bob = bob_client.call("hpke.generate", {"identity_id": "id-bob"})
            vault_a = VaultEngine(VaultStore(root / "a.sqlite3"), secure_dir=root / "a-secure")
            vault_b = VaultEngine(VaultStore(root / "b.sqlite3"), secure_dir=root / "b-secure")
            vault_a.bootstrap_domain_vault("actor", domain_id="dom-a", governance_mode="sovereign")
            vault_b.bootstrap_domain_vault("actor", domain_id="dom-b", governance_mode="sovereign")
            ak = vault_a.register_key(
                "actor",
                owner_identity_id="id-alice",
                domain_id="dom-a",
                group_id=None,
                key_type="identity_encryption",
                algorithm="X25519",
                key_purpose="e2e",
                public_key=alice["public_key"],
                secure_storage_reference="sidecar://id-alice",
                trust_binding={"confirmed": True},
            )
            bk_a = vault_a.register_key(
                "actor",
                owner_identity_id="id-bob",
                domain_id="dom-a",
                group_id=None,
                key_type="identity_encryption",
                algorithm="X25519",
                key_purpose="e2e",
                public_key=bob["public_key"],
                secure_storage_reference="sidecar://id-bob",
                trust_binding={"confirmed": True},
            )
            ak_b = vault_b.register_key(
                "actor",
                owner_identity_id="id-alice",
                domain_id="dom-b",
                group_id=None,
                key_type="identity_encryption",
                algorithm="X25519",
                key_purpose="e2e",
                public_key=alice["public_key"],
                secure_storage_reference="sidecar://id-alice",
                trust_binding={"confirmed": True},
            )
            bk = vault_b.register_key(
                "actor",
                owner_identity_id="id-bob",
                domain_id="dom-b",
                group_id=None,
                key_type="identity_encryption",
                algorithm="X25519",
                key_purpose="e2e",
                public_key=bob["public_key"],
                secure_storage_reference="sidecar://id-bob",
                trust_binding={"confirmed": True},
            )
            sealed = self.client.call(
                "hpke.seal",
                {
                    "recipient_public_key": bob["public_key"],
                    "aad": "",
                    "plaintext": base64.b64encode(b"cross-instance").decode("ascii"),
                },
            )
            stored_a = vault_a.store_envelope(
                "actor",
                {
                    "sender_identity_id": "id-alice",
                    "recipient_identity_id": "id-bob",
                    "source_domain_id": "dom-a",
                    "target_domain_id": "dom-b",
                    "ciphertext": sealed["ciphertext"],
                    "encapsulated_key": sealed["encapsulated_key"],
                    "sender_key_id": ak["key_id"],
                    "recipient_key_id": bk_a["key_id"],
                    "nonce": sealed["nonce"],
                },
            )
            # Control plane A cannot decrypt; instance B stores ciphertext only and Bob opens locally.
            with self.assertRaises(Forbidden):
                vault_a.server_decrypt_forbidden()
            stored_b = vault_b.store_envelope(
                "actor",
                {
                    "message_id": stored_a["message_id"] + "-b",
                    "sender_identity_id": "id-alice",
                    "recipient_identity_id": "id-bob",
                    "source_domain_id": "dom-a",
                    "target_domain_id": "dom-b",
                    "ciphertext": stored_a["ciphertext"],
                    "encapsulated_key": stored_a["encapsulated_key"],
                    "sender_key_id": ak_b["key_id"],
                    "recipient_key_id": bk["key_id"],
                    "nonce": stored_a["nonce"] + "-b",
                },
            )
            opened = bob_client.call(
                "hpke.open",
                {
                    "identity_id": "id-bob",
                    "encapsulated_key": stored_b["encapsulated_key"],
                    "ciphertext": stored_b["ciphertext"],
                    "aad": "",
                },
            )
            self.assertEqual(base64.b64decode(opened["plaintext"]), b"cross-instance")
            backup = root / "backup"
            exported = self.client.call("backup.export", {"dest_dir": str(backup)})
            self.assertTrue(exported["ok"])
            restored = self.client.call("backup.import", {"src_dir": str(backup)})
            self.assertTrue(restored["ok"])
            from veltrix_vault.backup import export_encrypted_dir, import_encrypted_dir

            wrapped = root / "sidecar.backup.json"
            export_encrypted_dir(root / "state", wrapped, b"lab-passphrase-not-production")
            blob = json.loads(wrapped.read_text())
            self.assertFalse(blob["private_keys_in_plaintext"])
            restored_dir = root / "restored-state"
            import_encrypted_dir(wrapped, restored_dir, b"lab-passphrase-not-production")
            self.assertTrue(any(restored_dir.glob("*.json")))
        finally:
            bob_proc.terminate()
            bob_proc.wait(timeout=5)

    def test_identity_register_provisions_hpke_public_key_only(self):
        sys.path.insert(0, str(ROOT / "identity"))
        sys.path.insert(0, str(ROOT / "genesis"))
        from veltrix_genesis.auth import Principal
        from veltrix_genesis.engine import GenesisEngine
        from veltrix_genesis.store import Store as GenesisStore
        from veltrix_identity.engine import IdentityEngine
        from veltrix_identity.store import Store as IdentityStore

        g = GenesisEngine(GenesisStore(Path(self.tmp.name) / "g.sqlite3"), rate_limit_per_min=10000)
        ident_engine = IdentityEngine(
            IdentityStore(Path(self.tmp.name) / "i.sqlite3"),
            key_dir=Path(self.tmp.name) / "ikeys",
            genesis_engine=g,
        )
        ident_engine.vault_engine = self.engine
        ident_engine.sidecar = self.client
        created = ident_engine.create_identity(identity_type="HUMAN", display_name="Alice", actor_id="bootstrap")
        self.assertIn("encryption_key", created)
        self.assertEqual(created["encryption_key"]["algorithm"], "X25519")
        self.assertNotIn("private_key", created["encryption_key"])
        keys = self.engine.public_keys_for_identity(created["identity_id"])
        self.assertEqual(keys[0]["public_key"], created["encryption_key"]["public_key"])
        signing = [k for k in created["keys"] if k["key_purpose"] == "authentication"]
        self.assertEqual(signing[0]["algorithm"], "Ed25519")

    def test_mls_remove_denies_future_decrypt(self):
        import base64

        created = self.client.call("mls.create", {"identity_id": "alice"})
        kp = self.client.call("mls.key_package", {"identity_id": "bob"})
        added = self.client.call(
            "mls.add",
            {"identity_id": "alice", "group_id": created["group_id"], "key_package": kp["key_package"]},
        )
        self.client.call("mls.join", {"identity_id": "bob", "welcome": added["welcome"]})
        self.client.call("mls.remove", {"identity_id": "alice", "group_id": created["group_id"], "target_identity_id": "bob"})
        enc = self.client.call(
            "mls.encrypt",
            {
                "identity_id": "alice",
                "group_id": created["group_id"],
                "plaintext": base64.b64encode(b"after-remove").decode("ascii"),
            },
        )
        with self.assertRaises(Exception):
            self.client.call(
                "mls.decrypt",
                {
                    "identity_id": "bob",
                    "group_id": created["group_id"],
                    "ciphertext": enc["ciphertext"],
                },
            )

    def test_dual_sidecar_mls_via_control_plane_ciphertext(self):
        import base64

        root = Path(self.tmp.name)
        bob_sock = root / "bob-mls.sock"
        bob_proc = spawn_endpoint_sidecar(socket_path=bob_sock, token=self.token, state_dir=root / "bob-mls-state")
        try:
            bob = EndpointSidecar(bob_sock, self.token)
            created = self.client.call("mls.create", {"identity_id": "alice"})
            self.engine.bootstrap_domain_vault("actor", domain_id="dom-mls", governance_mode="sovereign")
            self.engine.upsert_group(
                "actor",
                group_id=created["group_id"],
                domain_id="dom-mls",
                epoch=0,
                member_identity_ids=["alice"],
            )
            kp = bob.call("mls.key_package", {"identity_id": "bob"})
            added = self.client.call(
                "mls.add",
                {"identity_id": "alice", "group_id": created["group_id"], "key_package": kp["key_package"]},
            )
            welcome_env = self.engine.store_envelope(
                "actor",
                {
                    "sender_identity_id": "alice",
                    "recipient_identity_id": "bob",
                    "source_domain_id": "dom-mls",
                    "target_domain_id": "dom-mls",
                    "group_id": created["group_id"],
                    "message_type": "mls.welcome",
                    "ciphertext": added["welcome"],
                    "group_epoch": added["epoch"],
                },
            )
            with self.assertRaises(Forbidden):
                self.engine.server_decrypt_forbidden()
            joined = bob.call("mls.join", {"identity_id": "bob", "welcome": welcome_env["ciphertext"]})
            self.engine.upsert_group(
                "actor",
                group_id=joined["group_id"],
                domain_id="dom-mls",
                epoch=int(added["epoch"]),
                member_identity_ids=["alice", "bob"],
                last_commit_message_id=welcome_env["message_id"],
            )
            enc = self.client.call(
                "mls.encrypt",
                {
                    "identity_id": "alice",
                    "group_id": created["group_id"],
                    "plaintext": base64.b64encode(b"via-ds").decode("ascii"),
                },
            )
            app_env = self.engine.store_envelope(
                "actor",
                {
                    "sender_identity_id": "alice",
                    "source_domain_id": "dom-mls",
                    "target_domain_id": "dom-mls",
                    "group_id": created["group_id"],
                    "message_type": "mls.application",
                    "ciphertext": enc["ciphertext"],
                    "group_epoch": enc["epoch"],
                },
            )
            fetched = self.engine.list_group_envelopes(created["group_id"])
            self.assertTrue(any(e["envelope_id"] == app_env["envelope_id"] for e in fetched))
            dec = bob.call(
                "mls.decrypt",
                {
                    "identity_id": "bob",
                    "group_id": joined["group_id"],
                    "ciphertext": app_env["ciphertext"],
                },
            )
            self.assertEqual(base64.b64decode(dec["plaintext"]), b"via-ds")
            self.assertEqual(self.engine.get_group(created["group_id"])["state_ref"], "sidecar-local")
        finally:
            bob_proc.terminate()
            bob_proc.wait(timeout=5)

    def test_hpke_latency_smoke(self):
        import base64

        self.client.call("hpke.generate", {"identity_id": "perf-alice"})
        bob = self.client.call("hpke.generate", {"identity_id": "perf-bob"})
        samples = []
        for i in range(20):
            pt = base64.b64encode(f"m{i}".encode()).decode("ascii")
            t0 = time.perf_counter()
            sealed = self.client.call(
                "hpke.seal",
                {"recipient_public_key": bob["public_key"], "aad": "", "plaintext": pt},
            )
            opened = self.client.call(
                "hpke.open",
                {
                    "identity_id": "perf-bob",
                    "encapsulated_key": sealed["encapsulated_key"],
                    "ciphertext": sealed["ciphertext"],
                    "aad": "",
                },
            )
            samples.append(time.perf_counter() - t0)
            self.assertEqual(base64.b64decode(opened["plaintext"]).decode(), f"m{i}")
        samples.sort()
        p95 = samples[int(len(samples) * 0.95) - 1]
        self.assertLess(p95, 2.0)
        Path(self.tmp.name).joinpath("hpke_p95.txt").write_text(f"{p95:.6f}\n", encoding="utf-8")


class TestVaultRecovery(unittest.TestCase):
    def test_public_recovery_excludes_private_keys(self):
        tmp = tempfile.TemporaryDirectory()
        engine = VaultEngine(VaultStore(Path(tmp.name) / "vault.sqlite3"), secure_dir=Path(tmp.name) / "secure")
        engine.bootstrap_domain_vault("actor", domain_id="dom-root", governance_mode="sovereign")
        engine.register_key(
            "actor",
            owner_identity_id="id-alice",
            domain_id="dom-root",
            group_id=None,
            key_type="identity_encryption",
            algorithm="X25519",
            key_purpose="e2e",
            public_key="pub",
            secure_storage_reference="sidecar://id-alice",
            trust_binding={"confirmed": True},
        )
        bundle = engine.export_public_recovery("actor", "dom-root")
        self.assertFalse(bundle["private_keys_included"])
        self.assertEqual(bundle["keys"][0]["public_key"], "pub")
        tmp.cleanup()


class TestHsmAndIndependentAudit(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.engine = VaultEngine(VaultStore(Path(self.tmp.name) / "vault.sqlite3"), secure_dir=Path(self.tmp.name) / "secure")

    def tearDown(self):
        self.tmp.cleanup()

    def test_hsm_absent_is_not_hardware(self):
        status = self.engine.security_status()
        self.assertFalse(status["hsm"]["hardware_hsm"])
        self.assertFalse(status["hsm"]["module_present"])
        self.assertFalse(status["production_clearance"])
        self.assertEqual(status["independent_audit"]["status"], "not_performed")
        self.assertTrue(status["independent_audit"]["self_certify_forbidden"])
        os.environ["VF_HSM_KIND"] = "hardware"
        try:
            from veltrix_vault.providers.pkcs11_provider import Pkcs11HsmProvider

            claimed = Pkcs11HsmProvider(module_path="/tmp/does-not-exist.so", kind="hardware").describe()
            self.assertFalse(claimed["hardware_hsm"])
        finally:
            os.environ.pop("VF_HSM_KIND", None)

    def test_domain_key_isolation(self):
        self.engine.bootstrap_domain_vault("actor", domain_id="dom-a", governance_mode="sovereign")
        self.engine.bootstrap_domain_vault("actor", domain_id="dom-b", governance_mode="sovereign")
        ka = self.engine.register_key(
            "actor",
            owner_identity_id="id-a",
            domain_id="dom-a",
            group_id=None,
            key_type="identity_encryption",
            algorithm="X25519",
            key_purpose="e2e",
            public_key="pub-a",
            secure_storage_reference="sidecar://a",
            trust_binding={"confirmed": True},
        )
        kb = self.engine.register_key(
            "actor",
            owner_identity_id="id-b",
            domain_id="dom-b",
            group_id=None,
            key_type="identity_encryption",
            algorithm="X25519",
            key_purpose="e2e",
            public_key="pub-b",
            secure_storage_reference="sidecar://b",
            trust_binding={"confirmed": True},
        )
        ids_a = {k["key_id"] for k in self.engine.list_keys(domain_id="dom-a")}
        ids_b = {k["key_id"] for k in self.engine.list_keys(domain_id="dom-b")}
        self.assertIn(ka["key_id"], ids_a)
        self.assertNotIn(kb["key_id"], ids_a)
        self.assertIn(kb["key_id"], ids_b)
        self.assertNotIn(ka["key_id"], ids_b)

    def test_personal_rejects_server_hsm_and_private_binding(self):
        self.engine.bootstrap_domain_vault("actor", domain_id="dom-p", governance_mode="personal")
        with self.assertRaises(Forbidden):
            self.engine.register_key(
                "actor",
                owner_identity_id="id-alice",
                domain_id="dom-p",
                group_id=None,
                key_type="identity_encryption",
                algorithm="X25519",
                key_purpose="e2e",
                public_key="pub",
                secure_storage_reference="server-hsm:slot0",
                trust_binding={"confirmed": True},
            )
        with self.assertRaises(Forbidden):
            self.engine.register_key(
                "actor",
                owner_identity_id="id-alice",
                domain_id="dom-p",
                group_id=None,
                key_type="identity_encryption",
                algorithm="X25519",
                key_purpose="e2e",
                public_key="pub",
                secure_storage_reference="sidecar://id-alice",
                trust_binding={"private_key": "leak"},
            )
        with self.assertRaises(Forbidden):
            self.engine.wrap_managed_secret("actor", domain_id="dom-p", reference="k1", secret=b"x")

    def test_attestation_cannot_self_pass(self):
        with self.assertRaises(ValidationError):
            self.engine.attach_independent_audit(
                "actor",
                {
                    "auditor_org": "Self",
                    "report_sha256": "a" * 64,
                    "verdict": "pass",
                },
            )
        attached = self.engine.attach_independent_audit(
            "actor",
            {
                "auditor_org": "External Lab",
                "report_sha256": "ab" * 32,
                "report_uri": "https://example.test/report.pdf",
            },
        )
        self.assertEqual(attached["verdict"], "attached_pending_review")
        status = self.engine.security_status()
        self.assertEqual(status["independent_audit"]["status"], "attestation_attached_pending_review")
        self.assertFalse(status["production_clearance"])
        pack = self.engine.evidence_pack(ROOT)
        self.assertEqual(pack["kind"], "vault-audit-evidence")
        self.assertTrue(any(f.get("sha256") for f in pack["files"] if not f.get("missing")))


if __name__ == "__main__":
    unittest.main()
