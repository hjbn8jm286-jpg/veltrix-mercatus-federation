"""Real cross-domain HPKE and MLS over Treaty.

Each domain runs its own Endpoint Crypto Sidecar process (separate private-key
state). Ciphertext is carried through the Treaty federation path. No NATS needed.
"""
from __future__ import annotations

import base64
import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "vault")]

from veltrix_vault.sidecar_client import (  # noqa: E402
    EndpointSidecar,
    SidecarError,
    spawn_endpoint_sidecar,
)
from tests.test_treaty import _TreatyFixture  # noqa: E402


class CrossDomainCryptoTests(_TreatyFixture):
    def setUp(self):
        super().setUp()
        self._procs = []
        self._dirs = []
        self.sa = self._start_sidecar("a", "token-a")
        self.sb = self._start_sidecar("b", "token-b")

    def tearDown(self):
        for p in self._procs:
            p.terminate()
            try:
                p.wait(timeout=5)
            except Exception:
                p.kill()
        for d in self._dirs:
            d.cleanup()
        super().tearDown()

    def _start_sidecar(self, tag: str, token: str) -> EndpointSidecar:
        # short path: macOS unix-socket path limit is ~104 bytes
        d = tempfile.TemporaryDirectory(prefix=f"vf-{tag}-")
        self._dirs.append(d)
        root = Path(d.name)
        sock = root / "s.sock"
        proc = spawn_endpoint_sidecar(socket_path=sock, token=token, state_dir=root / "state")
        self._procs.append(proc)
        return EndpointSidecar(sock, token)

    def test_hpke_cross_domain_roundtrip_over_treaty(self):
        tid = self._pair_ab()
        secret = b"cross-domain-hpke-secret"
        bob_pub = self.sb.call("hpke.generate", {"identity_id": "id-b"})["public_key"]
        sealed = self.sa.call(
            "hpke.seal",
            {"recipient_public_key": bob_pub, "aad": "", "plaintext": base64.b64encode(secret).decode()},
        )
        payload = json.dumps({"encapsulated_key": sealed["encapsulated_key"], "ciphertext": sealed["ciphertext"]})
        r = self.a.send_message("id-a", treaty_id=tid, recipient_identity_id="id-b", encrypted_payload=payload)
        self.assertTrue(r["delivery"]["ok"])
        env = r["queued"]["envelope"]
        # gateway/transport view: ciphertext only
        self.assertNotIn(base64.b64encode(secret).decode(), json.dumps(env))
        self.assertNotIn(secret.decode(), json.dumps(env))
        # recipient domain B holds the stored inbox record
        st = self.b.outbox.message_status(env["federation_message_id"])
        self.assertIsNotNone(st["inbox"])
        # B's sidecar decrypts
        body = json.loads(env["encrypted_payload"])
        opened = self.sb.call(
            "hpke.open",
            {"identity_id": "id-b", "encapsulated_key": body["encapsulated_key"], "ciphertext": body["ciphertext"], "aad": ""},
        )
        self.assertEqual(base64.b64decode(opened["plaintext"]), secret)
        # sender domain A cannot open its own message (it lacks B's private key)
        with self.assertRaises(SidecarError):
            self.sa.call(
                "hpke.open",
                {"identity_id": "id-b", "encapsulated_key": body["encapsulated_key"], "ciphertext": body["ciphertext"], "aad": ""},
            )

    def test_hpke_tampered_ciphertext_rejected_across_domains(self):
        tid = self._pair_ab()
        bob_pub = self.sb.call("hpke.generate", {"identity_id": "id-b"})["public_key"]
        sealed = self.sa.call(
            "hpke.seal",
            {"recipient_public_key": bob_pub, "aad": "", "plaintext": base64.b64encode(b"x").decode()},
        )
        ct = sealed["ciphertext"]
        tampered = ("00" + ct[2:]) if len(ct) > 2 else "deadbeef"
        with self.assertRaises(SidecarError):
            self.sb.call(
                "hpke.open",
                {"identity_id": "id-b", "encapsulated_key": sealed["encapsulated_key"], "ciphertext": tampered, "aad": ""},
            )

    def test_mls_cross_domain_add_encrypt_remove_epoch(self):
        tid = self._pair_ab()
        created = self.sa.call("mls.create", {"identity_id": "id-a"})
        gid = created["group_id"]
        kp = self.sb.call("mls.key_package", {"identity_id": "id-b"})
        added = self.sa.call("mls.add", {"identity_id": "id-a", "group_id": gid, "key_package": kp["key_package"]})
        # welcome travels through the Treaty path
        r = self.a.send_message(
            "id-a",
            treaty_id=tid,
            recipient_identity_id="id-b",
            encrypted_payload=json.dumps({"welcome": added["welcome"], "group_id": gid}),
            message_type="mls.welcome",
        )
        self.assertTrue(r["delivery"]["ok"])
        welcome = json.loads(r["queued"]["envelope"]["encrypted_payload"])["welcome"]
        self.sb.call("mls.join", {"identity_id": "id-b", "welcome": welcome})

        # epoch 1: member B can decrypt A's application message
        enc1 = self.sa.call("mls.encrypt", {"identity_id": "id-a", "group_id": gid, "plaintext": base64.b64encode(b"epoch1-secret").decode()})
        r1 = self.a.send_message(
            "id-a", treaty_id=tid, recipient_identity_id="id-b",
            encrypted_payload=json.dumps({"ciphertext": enc1["ciphertext"], "group_id": gid}), message_type="mls.application",
        )
        self.assertTrue(r1["delivery"]["ok"])
        ct1 = json.loads(r1["queued"]["envelope"]["encrypted_payload"])["ciphertext"]
        dec1 = self.sb.call("mls.decrypt", {"identity_id": "id-b", "group_id": gid, "ciphertext": ct1})
        self.assertEqual(base64.b64decode(dec1["plaintext"]), b"epoch1-secret")

        # remove B: A advances the epoch; B must not decrypt new traffic
        self.sa.call("mls.remove", {"identity_id": "id-a", "group_id": gid, "target_identity_id": "id-b"})
        enc2 = self.sa.call("mls.encrypt", {"identity_id": "id-a", "group_id": gid, "plaintext": base64.b64encode(b"epoch2-secret").decode()})
        r2 = self.a.send_message(
            "id-a", treaty_id=tid, recipient_identity_id="id-b",
            encrypted_payload=json.dumps({"ciphertext": enc2["ciphertext"], "group_id": gid}), message_type="mls.application",
        )
        ct2 = json.loads(r2["queued"]["envelope"]["encrypted_payload"])["ciphertext"]
        with self.assertRaises(SidecarError):
            self.sb.call("mls.decrypt", {"identity_id": "id-b", "group_id": gid, "ciphertext": ct2})


if __name__ == "__main__":
    unittest.main()
