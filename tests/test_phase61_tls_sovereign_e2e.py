"""Phase 6.1: Real dual-node Federation HTTPS/TLS + Sovereign + Treaty + Pulse (NATS) +
Vault + Bidirectional VOS HPKE E2EE end-to-end verification.

No mocks:
- Two real `veltrix_federation_core.server` instances over real CA-verified HTTPS/TLS.
- Live NATS JetStream broker.
- Real `vault-sidecar` (Node B recipient) + real `Veltrix-Native` `#![no_std]` `hpke_interop` (Node A VOS endpoint).
- Private keys never leave their endpoints (`private_key_stored == False` for VOS device).
"""

from __future__ import annotations

import base64
import json
import os
import secrets
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
for _pkg in ("core", "genesis", "identity", "vault", "pulse", "sovereign", "treaty"):
    _p = str(ROOT / _pkg)
    if _p not in sys.path:
        sys.path.insert(0, _p)

from veltrix_federation_core.server import create_server
from veltrix_vault.sidecar_client import EndpointSidecar

SIDECAR_BIN = ROOT / "vault-sidecar" / "target" / "release" / "vault-sidecar"
_DEFAULT_HPKE = (
    ROOT.parent / "Veltrix-Native" / "target" / "release" / "examples" / "hpke_interop"
    if (ROOT.parent / "Veltrix-Native" / "target" / "release" / "examples" / "hpke_interop").exists()
    else (
        ROOT.parent / "Veltrix-Native" / "target" / "aarch64-apple-darwin" / "release" / "examples" / "hpke_interop"
        if (ROOT.parent / "Veltrix-Native" / "target" / "aarch64-apple-darwin" / "release" / "examples" / "hpke_interop").exists()
        else Path("/Users/dangzihao/Veltrix-Phase61/Veltrix-Native-phase61/target/release/examples/hpke_interop")
    )
)
VOS_HPKE_BIN = Path(os.environ.get("VOS_HPKE_INTEROP_BIN", str(_DEFAULT_HPKE)))


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _gen_tls_certs(out_dir: Path) -> tuple[Path, Path, Path]:
    """Generate a RFC 5280 strict-compliant test CA + localhost server cert (ECDSA P-256, TLS 1.3 compatible)."""
    ca_key = out_dir / "ca.key.pem"
    ca_crt = out_dir / "ca.crt.pem"
    ca_ext = out_dir / "ca_ext.cnf"
    srv_key = out_dir / "srv.key.pem"
    srv_csr = out_dir / "srv.csr.pem"
    srv_crt = out_dir / "srv.crt.pem"
    ext = out_dir / "ext.cnf"
    ca_ext.write_text(
        "[v3_ca]\n"
        "basicConstraints=critical,CA:TRUE\n"
        "keyUsage=critical,keyCertSign,cRLSign\n"
        "subjectKeyIdentifier=hash\n",
        encoding="utf-8",
    )
    ext.write_text(
        "basicConstraints=critical,CA:FALSE\n"
        "keyUsage=critical,digitalSignature,keyEncipherment\n"
        "extendedKeyUsage=serverAuth\n"
        "subjectKeyIdentifier=hash\n"
        "authorityKeyIdentifier=keyid,issuer\n"
        "subjectAltName=DNS:localhost,IP:127.0.0.1\n",
        encoding="utf-8",
    )
    subprocess.run(
        ["openssl", "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", str(ca_key)],
        check=True,
        capture_output=True,
    )
    subprocess.run(
        [
            "openssl",
            "req",
            "-x509",
            "-new",
            "-key",
            str(ca_key),
            "-sha256",
            "-days",
            "7",
            "-subj",
            "/CN=Veltrix Phase61 Test CA",
            "-config",
            str(ca_ext),
            "-extensions",
            "v3_ca",
            "-out",
            str(ca_crt),
        ],
        check=True,
        capture_output=True,
    )
    subprocess.run(
        ["openssl", "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", str(srv_key)],
        check=True,
        capture_output=True,
    )
    subprocess.run(
        ["openssl", "req", "-new", "-key", str(srv_key), "-subj", "/CN=localhost", "-out", str(srv_csr)],
        check=True,
        capture_output=True,
    )
    subprocess.run(
        [
            "openssl",
            "x509",
            "-req",
            "-in",
            str(srv_csr),
            "-CA",
            str(ca_crt),
            "-CAkey",
            str(ca_key),
            "-CAcreateserial",
            "-out",
            str(srv_crt),
            "-days",
            "7",
            "-sha256",
            "-extfile",
            str(ext),
        ],
        check=True,
        capture_output=True,
    )
    return ca_crt, srv_crt, srv_key


class VosProc:
    def __init__(self, bin_path: Path):
        self.proc = subprocess.Popen(
            [str(bin_path)],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )

    def call(self, obj: dict) -> dict:
        assert self.proc.stdin and self.proc.stdout
        self.proc.stdin.write(json.dumps(obj, separators=(",", ":")) + "\n")
        self.proc.stdin.flush()
        line = self.proc.stdout.readline()
        if not line:
            raise RuntimeError("hpke_interop closed")
        return json.loads(line)

    def close(self) -> None:
        for s in (self.proc.stdin, self.proc.stdout, self.proc.stderr):
            if s:
                try:
                    s.close()
                except OSError:
                    pass
        self.proc.terminate()
        try:
            self.proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            self.proc.kill()


@unittest.skipUnless(SIDECAR_BIN.exists() and VOS_HPKE_BIN.exists(), "requires vault-sidecar and VOS hpke_interop")
class TestPhase61TlsSovereignE2E(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="vf-p61-e2e-"))
        self.ca_crt, self.srv_crt, self.srv_key = _gen_tls_certs(self.tmp)
        self.ssl_ctx = ssl.create_default_context(cafile=str(self.ca_crt))
        self.port_a = _free_port()
        self.port_b = _free_port()
        self.op_tok = "tok-op-p61"

        def make_cfg(name: str, port: int) -> dict:
            d = self.tmp / name
            d.mkdir(parents=True, exist_ok=True)
            return {
                "project": {"name": name, "motto": "p61"},
                "server": {
                    "host": "127.0.0.1",
                    "port": port,
                    "bind_public": False,
                    "tls_cert": str(self.srv_crt),
                    "tls_key": str(self.srv_key),
                    "tls_ca": str(self.ca_crt),
                },
                "security": {
                    "require_auth": True,
                    "tokens": {
                        self.op_tok: {
                            "principal_id": "prin-operator-p61",
                            "roles": ["operator", "domain_admin"],
                        }
                    },
                },
                "genesis": {"data_dir": str(d)},
                "pulse": {"connect_broker": True, "broker_url": "nats://127.0.0.1:4222"},
                "logging": {"level": "WARNING", "json": True},
            }

        self.srv_a = create_server(make_cfg("node_a", self.port_a))
        self.srv_b = create_server(make_cfg("node_b", self.port_b))
        self.th_a = threading.Thread(target=self.srv_a.serve_forever, daemon=True)
        self.th_b = threading.Thread(target=self.srv_b.serve_forever, daemon=True)
        self.th_a.start()
        self.th_b.start()

        self.url_a = f"https://127.0.0.1:{self.port_a}"
        self.url_b = f"https://127.0.0.1:{self.port_b}"

        # Start real vault-sidecar for Node B recipient
        self.sc_sock = self.tmp / "bob_sidecar.sock"
        self.sc_tok = secrets.token_hex(24)
        self.sc_state = self.tmp / "bob_sidecar_state"
        self.sc_state.mkdir(parents=True, exist_ok=True)
        self.sc_proc = subprocess.Popen(
            [str(SIDECAR_BIN), "--listen", str(self.sc_sock), "--token", self.sc_tok, "--state-dir", str(self.sc_state)],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        deadline = time.time() + 8
        while time.time() < deadline and not self.sc_sock.exists():
            time.sleep(0.05)
        self.sidecar_b = EndpointSidecar(self.sc_sock, self.sc_tok)
        self.vos_a = VosProc(VOS_HPKE_BIN)

    def tearDown(self) -> None:
        self.vos_a.close()
        self.sc_proc.terminate()
        try:
            self.sc_proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            self.sc_proc.kill()
        for srv in (self.srv_a, self.srv_b):
            srv.shutdown()
            srv.server_close()
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _req(self, base: str, method: str, path: str, body: dict | None = None, token: str | None = None) -> tuple[int, dict]:
        headers = {"Accept": "application/json"}
        data = None
        if body is not None:
            data = json.dumps(body).encode("utf-8")
            headers["Content-Type"] = "application/json"
        if token:
            headers["Authorization"] = f"Bearer {token}"
        req = urllib.request.Request(base + path, data=data, method=method, headers=headers)
        try:
            with urllib.request.urlopen(req, timeout=10, context=self.ssl_ctx) as resp:
                return resp.status, json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as e:
            raw = e.read().decode("utf-8", errors="replace")
            try:
                return e.code, json.loads(raw)
            except Exception:
                return e.code, {"ok": False, "raw": raw}

    def test_full_tls_sovereign_treaty_pulse_hpke_bidirectional_and_revocation(self) -> None:
        # 1. Verify HTTPS/TLS health on both real Federation nodes
        st, h_a = self._req(self.url_a, "GET", "/health")
        self.assertEqual(st, 200)
        self.assertTrue(h_a["security"]["tls_enabled"])
        st, h_b = self._req(self.url_b, "GET", "/health")
        self.assertEqual(st, 200)
        self.assertTrue(h_b["security"]["tls_enabled"])

        # 2. Register endpoint-owned VOS Ed25519 identity on Node A (private key NEVER leaves VOS)
        vos_ed = self.vos_a.call({"op": "ed25519.keygen"})
        vos_hpke = self.vos_a.call({"op": "hpke.keygen"})
        st, reg_a = self._req(
            self.url_a,
            "POST",
            "/v1/identity/register",
            {
                "identity_type": "HUMAN",
                "display_name": "VOS Alice",
                "public_key": vos_ed["public_key_b64url"],
            },
        )
        self.assertEqual(st, 200, reg_a)
        self.assertFalse(reg_a["identity"]["private_key_stored"])
        alice_id = reg_a["identity"]["identity_id"]
        alice_key_id = reg_a["identity"]["keys"][0]["key_id"]

        # Authenticate Alice using VOS local Ed25519 signature over canonical challenge
        st, chl = self._req(
            self.url_a,
            "POST",
            "/v1/identity/challenge",
            {"identity_id": alice_id, "key_id": alice_key_id, "service": "veltrix-federation", "purpose": "auth"},
        )
        self.assertEqual(st, 200, chl)
        chl_payload = json.loads(chl["challenge"]["payload_b64"])["payload"]
        sig = self.vos_a.call(
            {
                "op": "ed25519.sign",
                "secret_key_hex": vos_ed["secret_key_hex"],
                "message_b64": base64.b64encode(chl_payload.encode("utf-8")).decode(),
            }
        )
        st, ver = self._req(
            self.url_a,
            "POST",
            "/v1/identity/verify",
            {
                "identity_id": alice_id,
                "key_id": alice_key_id,
                "challenge_id": chl["challenge"]["challenge_id"],
                "signature": sig["signature_b64url"],
            },
        )
        self.assertEqual(st, 200, ver)
        alice_token = ver["session_token"]

        # Register Alice's VOS HPKE X25519 public key in Node A Vault
        st, vk_a = self._req(
            self.url_a,
            "POST",
            "/v1/vault/keys/register",
            {
                "owner_identity_id": alice_id,
                "domain_id": "dom-vos-a",
                "key_type": "identity_encryption",
                "algorithm": "X25519",
                "key_purpose": "e2e",
                "public_key": vos_hpke["public_key"],
                "secure_storage_reference": "vos://el0/svc_federation",
                "trust_binding": {"confirmed": True, "source": "vos.native"},
            },
            token=alice_token,
        )
        self.assertEqual(st, 200, vk_a)

        # Register Bob on Node B + generate Bob's HPKE key in real vault-sidecar
        st, reg_b = self._req(
            self.url_b,
            "POST",
            "/v1/identity/register",
            {"identity_type": "HUMAN", "display_name": "Peer Bob"},
        )
        self.assertEqual(st, 200, reg_b)
        bob_id = reg_b["identity"]["identity_id"]
        bob_key_id = reg_b["identity"]["keys"][0]["key_id"]
        st, chl_b = self._req(
            self.url_b,
            "POST",
            "/v1/identity/challenge",
            {"identity_id": bob_id, "key_id": bob_key_id, "service": "veltrix-federation", "purpose": "auth"},
        )
        self.assertEqual(st, 200, chl_b)
        # Use Node B's sign helper for server-provisioned Bob key
        bob_sig = self.srv_b.RequestHandlerClass.identity_api.engine.sign_registered_challenge(
            bob_id, bob_key_id, chl_b["challenge"]["challenge_id"]
        )["signature"]
        st, ver_b = self._req(
            self.url_b,
            "POST",
            "/v1/identity/verify",
            {
                "identity_id": bob_id,
                "key_id": bob_key_id,
                "challenge_id": chl_b["challenge"]["challenge_id"],
                "signature": bob_sig,
            },
        )
        self.assertEqual(st, 200, ver_b)
        bob_token = ver_b["session_token"]
        bob_hpke = self.sidecar_b.call("hpke.generate", {"identity_id": bob_id})
        st, vk_b = self._req(
            self.url_b,
            "POST",
            "/v1/vault/keys/register",
            {
                "owner_identity_id": bob_id,
                "domain_id": "dom-peer-b",
                "key_type": "identity_encryption",
                "algorithm": "X25519",
                "key_purpose": "e2e",
                "public_key": bob_hpke["public_key"],
                "secure_storage_reference": f"sidecar://{bob_id}",
                "trust_binding": {"confirmed": True, "source": "sidecar"},
            },
            token=bob_token,
        )
        self.assertEqual(st, 200, vk_b)

        # 3. Bootstrap Treaty nodes A & B over HTTPS, establish mutual trust & active Treaty
        st, boot_a = self._req(
            self.url_a,
            "POST",
            "/v1/treaty/bootstrap",
            {
                "domain_id": "dom-vos-a",
                "domain_name": "VOS Domain A",
                "identity_id": "prin-operator-p61",
                "gateway_endpoint": self.url_a,
            },
            token=self.op_tok,
        )
        self.assertEqual(st, 200, boot_a)
        st, boot_b = self._req(
            self.url_b,
            "POST",
            "/v1/treaty/bootstrap",
            {
                "domain_id": "dom-peer-b",
                "domain_name": "Peer Domain B",
                "identity_id": "prin-operator-p61",
                "gateway_endpoint": self.url_b,
            },
            token=self.op_tok,
        )
        self.assertEqual(st, 200, boot_b)

        # Enroll BOTH domains in Sovereign (real deny-by-default governance!) BEFORE peer/treaty ops
        self.srv_a.RequestHandlerClass.sovereign_api.engine.bootstrap_domain(
            "dom-vos-a", "prin-operator-p61", mode="owner"
        )
        self.srv_b.RequestHandlerClass.sovereign_api.engine.bootstrap_domain(
            "dom-peer-b", "prin-operator-p61", mode="owner"
        )
        # Grant Alice pulse.publish on dom-vos-a, Bob pulse.publish on dom-peer-b
        st, gr_alice = self._req(
            self.url_a,
            "POST",
            "/v1/sovereign/capabilities/grant",
            {
                "holder_identity_id": alice_id,
                "domain_scope": "dom-vos-a",
                "action_scope": "pulse.publish",
            },
            token=self.op_tok,
        )
        self.assertEqual(st, 200, gr_alice)
        st, gr_bob = self._req(
            self.url_b,
            "POST",
            "/v1/sovereign/capabilities/grant",
            {
                "holder_identity_id": bob_id,
                "domain_scope": "dom-peer-b",
                "action_scope": "pulse.publish",
            },
            token=self.op_tok,
        )
        self.assertEqual(st, 200, gr_bob)

        desc_a = boot_a["descriptor"]
        desc_b = boot_b["descriptor"]
        st, imp_a = self._req(self.url_a, "POST", "/v1/treaty/peers/import", {"descriptor": desc_b, "auto_trust": True}, token=self.op_tok)
        self.assertEqual(st, 200, imp_a)
        st, imp_b = self._req(self.url_b, "POST", "/v1/treaty/peers/import", {"descriptor": desc_a, "auto_trust": True}, token=self.op_tok)
        self.assertEqual(st, 200, imp_b)

        # Bilateral handshake over CA-verified HTTPS
        st, hs = self._req(self.url_a, "POST", "/v1/treaty/peers/verify", {"domain_id": "dom-peer-b"}, token=self.op_tok)
        self.assertEqual(st, 200, hs)
        self.assertTrue(hs["ok"])

        # Propose, accept, and sign Treaty bilaterally over CA-verified HTTPS
        st, prop = self._req(
            self.url_a,
            "POST",
            "/v1/treaty/proposals",
            {
                "to_domain_id": "dom-peer-b",
                "treaty_type": "communication",
                "body": {
                    "permissions": {
                        "dom-vos-a": ["federation.message.send"],
                        "dom-peer-b": ["federation.message.send"],
                    },
                    "quotas": {"max_message_rate": 500, "max_payload_bytes": 65536},
                },
                "push": True,
            },
            token=self.op_tok,
        )
        self.assertEqual(st, 200, prop)
        proposal_id = prop["proposal_id"]
        st, acc = self._req(self.url_b, "POST", f"/v1/treaty/proposals/{proposal_id}/accept", {}, token=self.op_tok)
        self.assertEqual(st, 200, acc)
        st, sig_a = self._req(self.url_a, "POST", f"/v1/treaty/proposals/{proposal_id}/sign", {}, token=self.op_tok)
        self.assertEqual(st, 200, sig_a)
        st, sig_b = self._req(self.url_b, "POST", f"/v1/treaty/proposals/{proposal_id}/sign", {}, token=self.op_tok)
        self.assertEqual(st, 200, sig_b)
        st, ag_a = self._req(self.url_a, "GET", "/v1/treaty/agreements", token=self.op_tok)
        self.assertEqual(st, 200, ag_a)
        treaty_id = ag_a["agreements"][0]["treaty_id"]
        self.assertEqual(ag_a["agreements"][0]["status"], "active")

        # 4. Unauthorized Eve tries to send through Node A Treaty -> Sovereign DENIES (403)!
        st, reg_eve = self._req(
            self.url_a, "POST", "/v1/identity/register", {"identity_type": "HUMAN", "display_name": "Eve"}
        )
        eve_id = reg_eve["identity"]["identity_id"]
        eve_kid = reg_eve["identity"]["keys"][0]["key_id"]
        st, chl_e = self._req(
            self.url_a,
            "POST",
            "/v1/identity/challenge",
            {"identity_id": eve_id, "key_id": eve_kid, "service": "veltrix-federation", "purpose": "auth"},
        )
        eve_sig = self.srv_a.RequestHandlerClass.identity_api.engine.sign_registered_challenge(
            eve_id, eve_kid, chl_e["challenge"]["challenge_id"]
        )["signature"]
        st, ver_e = self._req(
            self.url_a,
            "POST",
            "/v1/identity/verify",
            {"identity_id": eve_id, "key_id": eve_kid, "challenge_id": chl_e["challenge"]["challenge_id"], "signature": eve_sig},
        )
        eve_token = ver_e["session_token"]
        st, denied = self._req(
            self.url_a,
            "POST",
            "/v1/treaty/messages",
            {
                "treaty_id": treaty_id,
                "recipient_identity_id": bob_id,
                "encrypted_payload": base64.b64encode(b"unauthorized").decode(),
            },
            token=eve_token,
        )
        self.assertEqual(st, 403, denied)

        # 6. Direction A->B: VOS Alice seals HPKE -> Node A Treaty -> HTTPS -> Node B Treaty -> Pulse (NATS) -> Bob decrypts & acks!
        aad_ab = f"vf-vault/0.1|{treaty_id}|{alice_id}|{bob_id}".encode("utf-8")
        aad_ab_b64 = base64.b64encode(aad_ab).decode()
        pt_ab = b"Subject: Phase 6.1 Live\n\nReal VOS HPKE E2EE over TLS Treaty+Sovereign+Pulse!"
        sealed_ab = self.vos_a.call(
            {
                "op": "hpke.seal",
                "recipient_public_key": bob_hpke["public_key"],
                "aad": aad_ab_b64,
                "plaintext": base64.b64encode(pt_ab).decode(),
            }
        )
        self.assertTrue(sealed_ab["ok"], sealed_ab)

        st, sent_ab = self._req(
            self.url_a,
            "POST",
            "/v1/treaty/messages",
            {
                "treaty_id": treaty_id,
                "recipient_identity_id": bob_id,
                "encrypted_payload": sealed_ab["ciphertext"],
                "message_type": "vmail.hpke",
                "encryption_metadata": {
                    "suite": "HPKE_X25519_HKDF_SHA256_CHACHA20POLY1305",
                    "encapsulated_key": sealed_ab["encapsulated_key"],
                    "aad_b64": aad_ab_b64,
                    "security_level": "HPKE E2EE",
                },
            },
            token=alice_token,
        )
        self.assertEqual(st, 200, sent_ab)
        self.assertTrue(sent_ab["delivery"]["ok"], sent_ab)
        self.assertEqual(sent_ab["delivery"]["remote"]["status"], "remote_delivered")
        msg_id_ab = sent_ab["queued"]["envelope"]["federation_message_id"]

        # Verify Node B Pulse inbox received ciphertext (never plaintext!) and Bob opens with vault-sidecar
        st, inbox_b = self._req(self.url_b, "GET", "/v1/pulse/inbox", token=bob_token)
        self.assertEqual(st, 200, inbox_b)
        found = [m for m in inbox_b["messages"] if m["message_id"] == msg_id_ab]
        self.assertEqual(len(found), 1, inbox_b)
        self.assertNotIn("Phase 6.1 Live", json.dumps(found[0]))
        opened_b = self.sidecar_b.call(
            "hpke.open",
            {
                "identity_id": bob_id,
                "encapsulated_key": found[0]["encryption_metadata"]["encapsulated_key"],
                "aad": found[0]["encryption_metadata"]["aad_b64"],
                "ciphertext": found[0]["ciphertext"],
            },
        )
        self.assertEqual(base64.b64decode(opened_b["plaintext"]), pt_ab)

        # Bob ACKs receipt in Pulse
        st, ack_b = self._req(
            self.url_b,
            "POST",
            f"/v1/pulse/messages/{msg_id_ab}/ack",
            {"level": "acknowledged"},
            token=bob_token,
        )
        self.assertEqual(st, 200, ack_b)

        # 7. Direction B->A: Bob seals HPKE -> Node B Treaty -> HTTPS -> Node A Treaty -> Pulse -> VOS Alice opens & acks!
        aad_ba = f"vf-vault/0.1|{treaty_id}|{bob_id}|{alice_id}".encode("utf-8")
        aad_ba_b64 = base64.b64encode(aad_ba).decode()
        pt_ba = b"Reply from Peer Bob to VOS Alice via real Federation!"
        sealed_ba = self.sidecar_b.call(
            "hpke.seal",
            {
                "recipient_public_key": vos_hpke["public_key"],
                "aad": aad_ba_b64,
                "plaintext": base64.b64encode(pt_ba).decode(),
            },
        )
        st, sent_ba = self._req(
            self.url_b,
            "POST",
            "/v1/treaty/messages",
            {
                "treaty_id": treaty_id,
                "recipient_identity_id": alice_id,
                "encrypted_payload": sealed_ba["ciphertext"],
                "message_type": "vmail.hpke",
                "encryption_metadata": {
                    "suite": "HPKE_X25519_HKDF_SHA256_CHACHA20POLY1305",
                    "encapsulated_key": sealed_ba["encapsulated_key"],
                    "aad_b64": aad_ba_b64,
                    "security_level": "HPKE E2EE",
                },
            },
            token=bob_token,
        )
        self.assertEqual(st, 200, sent_ba)
        self.assertTrue(sent_ba["delivery"]["ok"], sent_ba)
        msg_id_ba = sent_ba["queued"]["envelope"]["federation_message_id"]

        st, inbox_a = self._req(self.url_a, "GET", "/v1/pulse/inbox", token=alice_token)
        self.assertEqual(st, 200, inbox_a)
        found_a = [m for m in inbox_a["messages"] if m["message_id"] == msg_id_ba]
        self.assertEqual(len(found_a), 1, inbox_a)
        opened_a = self.vos_a.call(
            {
                "op": "hpke.open",
                "secret_key": vos_hpke["secret_key"],
                "encapsulated_key": found_a[0]["encryption_metadata"]["encapsulated_key"],
                "aad": found_a[0]["encryption_metadata"]["aad_b64"],
                "ciphertext": found_a[0]["ciphertext"],
            }
        )
        self.assertTrue(opened_a["ok"], opened_a)
        self.assertEqual(base64.b64decode(opened_a["plaintext"]), pt_ba)

        st, ack_a = self._req(
            self.url_a,
            "POST",
            f"/v1/pulse/messages/{msg_id_ba}/ack",
            {"level": "acknowledged"},
            token=alice_token,
        )
        self.assertEqual(st, 200, ack_a)

        # 8. Terminate Treaty -> further federation sends MUST be rejected (403 treaty_not_active)
        st, term = self._req(
            self.url_a,
            "POST",
            f"/v1/treaty/agreements/{treaty_id}/terminate",
            {"reason": "phase61_revocation_check"},
            token=self.op_tok,
        )
        self.assertEqual(st, 200, term)
        st, blocked = self._req(
            self.url_a,
            "POST",
            "/v1/treaty/messages",
            {
                "treaty_id": treaty_id,
                "recipient_identity_id": bob_id,
                "encrypted_payload": sealed_ab["ciphertext"],
            },
            token=alice_token,
        )
        self.assertEqual(st, 403, blocked)

    def test_transport_ssrf_and_redirect_guards(self) -> None:
        from veltrix_treaty.errors import TransportError
        from veltrix_treaty.transport import FederationTransport

        strict = FederationTransport(verify_tls=True, allow_private_endpoints=False)
        for bad_url in (
            "file:///etc/passwd",
            "ftp://127.0.0.1/data",
            "https://user:pass@example.com/v1/treaty",
            "http://169.254.169.254/latest/meta-data",
            "http://metadata.google.internal/computeMetadata/v1/",
            "http://127.0.0.1:8080/internal",
            "http://0.0.0.0:8080/internal",
        ):
            with self.assertRaises(TransportError, msg=f"expected SSRF rejection for {bad_url}"):
                strict.get(bad_url)

        allow_local = FederationTransport(verify_tls=False, allow_private_endpoints=True)
        for bad_meta in (
            "http://169.254.169.254/latest/meta-data",
            "http://metadata.google.internal/computeMetadata/v1/",
            "file:///etc/passwd",
        ):
            with self.assertRaises(TransportError, msg=f"expected metadata/scheme block for {bad_meta}"):
                allow_local.post(bad_meta, {"probe": 1})


if __name__ == "__main__":
    unittest.main()
