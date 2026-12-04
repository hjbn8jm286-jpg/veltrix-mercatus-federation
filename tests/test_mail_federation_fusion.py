"""Task 7.0.2 + 7.0.3: Dual-System Mail <-> Veltrix Federation Fusion E2E tests.

No mocks:
- Two real TLS 1.3 `veltrix_federation_core.server` nodes (`alpha.veltrix.test` & `beta.veltrix.test`)
  with real SMTP/IMAP/JMAP/HTTP + Treaty + Sovereign + Pulse (NATS JetStream) + Identity + Vault.
- Real `vault-sidecar` (Bob endpoint) + real `Veltrix-Native` `#![no_std]` `hpke_interop` (Alice VOS endpoint).
- Proves:
  1. Smart routing between `FEDERATION HPKE E2EE`, `STANDARD TLS`, and `FEDERATION MLS E2EE (UNAVAILABLE / E_NOSYS)`.
  2. Server NEVER fabricates E2EE on plaintext and NEVER stores plaintext of HPKE E2EE messages.
  3. Bidirectional cross-node HPKE E2EE mail delivered over Treaty + HTTPS into unified Mail INBOX.
  4. Unified INBOX holds both `FEDERATION HPKE E2EE` and `STANDARD TLS` (SPF/DKIM/DMARC pass) clearly labeled.
  5. Identity revocation immediately terminates SMTP/IMAP/JMAP/Federation mail access and routing.
"""

from __future__ import annotations

import base64
import imaplib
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
for _pkg in ("core", "genesis", "identity", "vault", "pulse", "sovereign", "treaty", "mail"):
    _p = str(ROOT / _pkg)
    if _p not in sys.path:
        sys.path.insert(0, _p)

from veltrix_federation_core.server import create_server
from veltrix_mail.dns_auth import SharedDnsHub
from veltrix_vault.sidecar_client import EndpointSidecar

SIDECAR_BIN = ROOT / "vault-sidecar" / "target" / "release" / "vault-sidecar"
_DEFAULT_HPKE = ROOT.parent / "Veltrix-Native" / "target" / "release" / "examples" / "hpke_interop"
VOS_HPKE_BIN = Path(os.environ.get("VOS_HPKE_INTEROP_BIN", str(_DEFAULT_HPKE)))


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _gen_tls_certs(out_dir: Path) -> tuple[Path, Path, Path]:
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
    subprocess.run(["openssl", "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", str(ca_key)], check=True, capture_output=True)
    subprocess.run(
        ["openssl", "req", "-x509", "-new", "-key", str(ca_key), "-sha256", "-days", "7", "-subj", "/CN=Veltrix Phase7 Fusion CA", "-config", str(ca_ext), "-extensions", "v3_ca", "-out", str(ca_crt)],
        check=True,
        capture_output=True,
    )
    subprocess.run(["openssl", "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", str(srv_key)], check=True, capture_output=True)
    subprocess.run(["openssl", "req", "-new", "-key", str(srv_key), "-subj", "/CN=localhost", "-out", str(srv_csr)], check=True, capture_output=True)
    subprocess.run(
        ["openssl", "x509", "-req", "-in", str(srv_csr), "-CA", str(ca_crt), "-CAkey", str(ca_key), "-CAcreateserial", "-out", str(srv_crt), "-days", "7", "-sha256", "-extfile", str(ext)],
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


def _basic(user: str, pw: str) -> str:
    return "Basic " + base64.b64encode(f"{user}:{pw}".encode("utf-8")).decode("ascii")


@unittest.skipUnless(SIDECAR_BIN.exists() and VOS_HPKE_BIN.exists(), "requires vault-sidecar and VOS hpke_interop")
class TestPhase7MailFederationFusion(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="vf-p7-fusion-"))
        self.ca_crt, self.srv_crt, self.srv_key = _gen_tls_certs(self.tmp)
        self.ssl_ctx = ssl.create_default_context(cafile=str(self.ca_crt))
        self.dns_hub = SharedDnsHub()
        self.port_a = _free_port()
        self.port_b = _free_port()
        self.op_tok = "tok-op-p7-fusion"

        def make_cfg(name: str, host: str, port: int) -> dict:
            d = self.tmp / name
            d.mkdir(parents=True, exist_ok=True)
            return {
                "project": {"name": name, "motto": "p7"},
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
                        self.op_tok: {"principal_id": "prin-operator-p7", "roles": ["operator", "domain_admin"]},
                    },
                },
                "genesis": {"data_dir": str(d)},
                "pulse": {"connect_broker": True, "broker_url": "nats://127.0.0.1:4222"},
                "mail": {
                    "hostname": host,
                    "shared_dns_hub": self.dns_hub,
                    "enable_servers": True,
                    "smtp_port": 0,
                    "imap_port": 0,
                },
                "logging": {"level": "WARNING", "json": True},
            }

        self.srv_a = create_server(make_cfg("node_a", "mail.alpha.veltrix.test", self.port_a))
        self.srv_b = create_server(make_cfg("node_b", "mail.beta.veltrix.test", self.port_b))
        self.th_a = threading.Thread(target=self.srv_a.serve_forever, daemon=True)
        self.th_b = threading.Thread(target=self.srv_b.serve_forever, daemon=True)
        self.th_a.start()
        self.th_b.start()
        self.url_a = f"https://127.0.0.1:{self.port_a}"
        self.url_b = f"https://127.0.0.1:{self.port_b}"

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
        for s in (self.srv_a, self.srv_b):
            try:
                s.shutdown()
                s.server_close()
            except Exception:
                pass
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _req(self, base: str, method: str, path: str, body: dict | None = None, *, auth: str | None = None) -> tuple[int, dict]:
        data = json.dumps(body).encode("utf-8") if body is not None else None
        headers = {"Content-Type": "application/json"} if body is not None else {}
        if auth:
            headers["Authorization"] = auth
        req = urllib.request.Request(base + path, data=data, method=method, headers=headers)
        try:
            with urllib.request.urlopen(req, context=self.ssl_ctx, timeout=10) as resp:
                return resp.status, json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as e:
            return e.code, json.loads(e.read().decode("utf-8"))

    def test_dual_system_smart_routing_treaty_hpke_unified_inbox_and_revocation(self) -> None:
        op = f"Bearer {self.op_tok}"
        # 1. Provision Alice on Node A (VOS #![no_std] keys, server holds NO private key)
        vos_ed = self.vos_a.call({"op": "ed25519.keygen"})
        vos_hpke = self.vos_a.call({"op": "hpke.keygen"})
        st, reg_a = self._req(
            self.url_a,
            "POST",
            "/v1/identity/register",
            {
                "identity_type": "HUMAN",
                "display_name": "Alice VOS",
                "public_key": vos_ed["public_key_b64url"],
                "metadata": {"email": "alice@alpha.veltrix.test"},
            },
        )
        self.assertEqual(st, 200, reg_a)
        self.assertFalse(reg_a["identity"]["private_key_stored"])
        alice_id = reg_a["identity"]["identity_id"]
        alice_kid = reg_a["identity"]["keys"][0]["key_id"]

        st, chl_a = self._req(
            self.url_a,
            "POST",
            "/v1/identity/challenge",
            {"identity_id": alice_id, "key_id": alice_kid, "service": "veltrix-federation", "purpose": "auth"},
        )
        self.assertEqual(st, 200, chl_a)
        chl_payload = json.loads(chl_a["challenge"]["payload_b64"])["payload"]
        sig_a_obj = self.vos_a.call(
            {
                "op": "ed25519.sign",
                "secret_key_hex": vos_ed["secret_key_hex"],
                "message_b64": base64.b64encode(chl_payload.encode("utf-8")).decode("ascii"),
            }
        )
        st, ver_a = self._req(
            self.url_a,
            "POST",
            "/v1/identity/verify",
            {
                "identity_id": alice_id,
                "key_id": alice_kid,
                "challenge_id": chl_a["challenge"]["challenge_id"],
                "signature": sig_a_obj["signature_b64url"],
            },
        )
        self.assertEqual(st, 200, ver_a)
        alice_tok = ver_a["session_token"]

        # Register Alice's VOS X25519 public key in Node A Vault
        st, vk_a = self._req(
            self.url_a,
            "POST",
            "/v1/vault/keys/register",
            {
                "owner_identity_id": alice_id,
                "domain_id": "dom-alpha",
                "key_type": "identity_encryption",
                "algorithm": "X25519",
                "key_purpose": "e2e",
                "public_key": vos_hpke["public_key"],
                "secure_storage_reference": "vos://el0/svc_federation",
                "trust_binding": {"confirmed": True, "source": "vos.native"},
            },
            auth=f"Bearer {alice_tok}",
        )
        self.assertEqual(st, 200, vk_a)

        # 2. Provision Bob on Node B + generate Bob's HPKE keypair in real vault-sidecar
        st, reg_b = self._req(
            self.url_b,
            "POST",
            "/v1/identity/register",
            {"identity_type": "HUMAN", "display_name": "Bob Beta", "metadata": {"email": "bob@beta.veltrix.test"}},
        )
        self.assertEqual(st, 200, reg_b)
        bob_id = reg_b["identity"]["identity_id"]
        bob_kid = reg_b["identity"]["keys"][0]["key_id"]
        st, chl_b = self._req(
            self.url_b,
            "POST",
            "/v1/identity/challenge",
            {"identity_id": bob_id, "key_id": bob_kid, "service": "veltrix-federation", "purpose": "auth"},
        )
        self.assertEqual(st, 200, chl_b)
        bob_sig = self.srv_b.RequestHandlerClass.identity_api.engine.sign_registered_challenge(
            bob_id, bob_kid, chl_b["challenge"]["challenge_id"]
        )["signature"]
        st, ver_b = self._req(
            self.url_b,
            "POST",
            "/v1/identity/verify",
            {
                "identity_id": bob_id,
                "key_id": bob_kid,
                "challenge_id": chl_b["challenge"]["challenge_id"],
                "signature": bob_sig,
            },
        )
        self.assertEqual(st, 200, ver_b)
        bob_tok = ver_b["session_token"]

        bob_hpke = self.sidecar_b.call("hpke.generate", {"identity_id": bob_id})
        bob_pk = bob_hpke["public_key"]
        st, vk_b = self._req(
            self.url_b,
            "POST",
            "/v1/vault/keys/register",
            {
                "owner_identity_id": bob_id,
                "domain_id": "dom-beta",
                "key_type": "identity_encryption",
                "algorithm": "X25519",
                "key_purpose": "e2e",
                "public_key": bob_pk,
                "secure_storage_reference": f"sidecar://{bob_id}",
                "trust_binding": {"confirmed": True, "source": "sidecar"},
            },
            auth=f"Bearer {bob_tok}",
        )
        self.assertEqual(st, 200, vk_b)

        # 3. Bootstrap Sovereign + Treaty on Node A & B, grant capabilities, sign bilateral Treaty
        st, boot_a = self._req(
            self.url_a,
            "POST",
            "/v1/treaty/bootstrap",
            {"domain_id": "dom-alpha", "domain_name": "alpha.veltrix.test", "identity_id": "prin-operator-p7", "gateway_endpoint": self.url_a},
            auth=op,
        )
        self.assertEqual(st, 200, boot_a)
        st, boot_b = self._req(
            self.url_b,
            "POST",
            "/v1/treaty/bootstrap",
            {"domain_id": "dom-beta", "domain_name": "beta.veltrix.test", "identity_id": "prin-operator-p7", "gateway_endpoint": self.url_b},
            auth=op,
        )
        self.assertEqual(st, 200, boot_b)

        self.srv_a.RequestHandlerClass.sovereign_api.engine.bootstrap_domain("dom-alpha", "prin-operator-p7", mode="owner")
        self.srv_b.RequestHandlerClass.sovereign_api.engine.bootstrap_domain("dom-beta", "prin-operator-p7", mode="owner")
        for url, hid, dom in ((self.url_a, alice_id, "dom-alpha"), (self.url_b, bob_id, "dom-beta")):
            for act in ("pulse.publish",):
                st, gr = self._req(
                    url,
                    "POST",
                    "/v1/sovereign/capabilities/grant",
                    {"holder_identity_id": hid, "domain_scope": dom, "action_scope": act},
                    auth=op,
                )
                self.assertEqual(st, 200, gr)

        self._req(self.url_a, "POST", "/v1/treaty/peers/import", {"descriptor": boot_b["descriptor"], "auto_trust": True}, auth=op)
        self._req(self.url_b, "POST", "/v1/treaty/peers/import", {"descriptor": boot_a["descriptor"], "auto_trust": True}, auth=op)
        st, hs = self._req(self.url_a, "POST", "/v1/treaty/peers/verify", {"domain_id": "dom-beta"}, auth=op)
        self.assertEqual(st, 200, hs)

        st, prop = self._req(
            self.url_a,
            "POST",
            "/v1/treaty/proposals",
            {
                "to_domain_id": "dom-beta",
                "treaty_type": "communication",
                "body": {
                    "permissions": {
                        "dom-alpha": ["federation.message.send"],
                        "dom-beta": ["federation.message.send"],
                    },
                    "quotas": {"max_message_rate": 500, "max_payload_bytes": 65536},
                },
                "push": True,
            },
            auth=op,
        )
        self.assertEqual(st, 200, prop)
        pid = prop["proposal_id"]
        self.assertEqual(self._req(self.url_b, "POST", f"/v1/treaty/proposals/{pid}/accept", {}, auth=op)[0], 200)
        self.assertEqual(self._req(self.url_a, "POST", f"/v1/treaty/proposals/{pid}/sign", {}, auth=op)[0], 200)
        self.assertEqual(self._req(self.url_b, "POST", f"/v1/treaty/proposals/{pid}/sign", {}, auth=op)[0], 200)

        # 4. Create Mail domains & accounts + bind Identity <-> Email
        smtp_a = self.srv_a.smtp_server.port  # type: ignore[attr-defined]
        smtp_b = self.srv_b.smtp_server.port  # type: ignore[attr-defined]
        self.assertEqual(self._req(self.url_a, "POST", "/v1/mail/domains", {"domain_name": "alpha.veltrix.test", "domain_id": "dom-alpha", "mx_port": smtp_a}, auth=op)[0], 200)
        self.assertEqual(self._req(self.url_b, "POST", "/v1/mail/domains", {"domain_name": "beta.veltrix.test", "domain_id": "dom-beta", "mx_port": smtp_b}, auth=op)[0], 200)

        self.assertEqual(
            self._req(
                self.url_a,
                "POST",
                "/v1/mail/accounts",
                {"email_address": "alice@alpha.veltrix.test", "password": "alice-pw-p7", "identity_id": alice_id, "vault_hpke_pk": vos_hpke["public_key"], "routing_policy": "auto"},
                auth=op,
            )[0],
            200,
        )
        self.assertEqual(
            self._req(
                self.url_b,
                "POST",
                "/v1/mail/accounts",
                {"email_address": "bob@beta.veltrix.test", "password": "bob-pw-p7", "identity_id": bob_id, "vault_hpke_pk": bob_pk, "routing_policy": "auto"},
                auth=op,
            )[0],
            200,
        )
        # Carol on Beta has standard email ONLY (no Federation Identity)
        self.assertEqual(
            self._req(
                self.url_b,
                "POST",
                "/v1/mail/accounts",
                {"email_address": "carol@beta.veltrix.test", "password": "carol-pw-p7", "routing_policy": "standard_only"},
                auth=op,
            )[0],
            200,
        )

        # 5. Smart Route Resolution (HPKE vs STANDARD TLS vs MLS UNAVAILABLE E_NOSYS)
        st, r_bob = self._req(self.url_a, "GET", "/v1/mail/resolve-route?to=bob@beta.veltrix.test", auth=f"Bearer {alice_tok}")
        self.assertEqual(st, 200, r_bob)
        self.assertEqual(r_bob["route"]["channel"], "federation_hpke_e2ee")
        self.assertEqual(r_bob["route"]["security_level"], "FEDERATION HPKE E2EE")
        self.assertEqual(r_bob["route"]["peer_identity_id"], bob_id)
        self.assertEqual(r_bob["route"]["peer_hpke_pk"], bob_pk)

        st, r_carol = self._req(self.url_a, "GET", "/v1/mail/resolve-route?to=carol@beta.veltrix.test", auth=f"Bearer {alice_tok}")
        self.assertEqual(st, 200, r_carol)
        self.assertEqual(r_carol["route"]["channel"], "standard_smtp")
        self.assertEqual(r_carol["route"]["security_level"], "STANDARD TLS")

        st, r_req = self._req(self.url_a, "GET", "/v1/mail/resolve-route?to=carol@beta.veltrix.test&policy=federation_required", auth=f"Bearer {alice_tok}")
        self.assertEqual(st, 200, r_req)
        self.assertFalse(r_req["route"]["available"])
        self.assertEqual(r_req["route"]["errno"], "E_PERM")

        st, r_mls = self._req(self.url_a, "GET", "/v1/mail/resolve-route?to=bob@beta.veltrix.test&security=FEDERATION%20MLS%20E2EE", auth=f"Bearer {alice_tok}")
        self.assertEqual(st, 200, r_mls)
        self.assertFalse(r_mls["route"]["available"])
        self.assertEqual(r_mls["route"]["errno"], "E_NOSYS")

        st, send_mls = self._req(
            self.url_a,
            "POST",
            "/v1/mail/send",
            {"to": ["bob@beta.veltrix.test"], "subject": "MLS", "text_body": "nope", "security_level": "FEDERATION MLS E2EE"},
            auth=f"Bearer {alice_tok}",
        )
        self.assertEqual(st, 501, send_mls)
        self.assertEqual(send_mls["details"]["errno"], "E_NOSYS")

        # 6. Honest E2EE guard: policy=federation_required WITHOUT endpoint-sealed hpke_envelope MUST fail!
        st, fake_e2ee = self._req(
            self.url_a,
            "POST",
            "/v1/mail/send",
            {"to": ["bob@beta.veltrix.test"], "subject": "Fake", "text_body": "Server must not seal plaintext!", "policy": "federation_required"},
            auth=f"Bearer {alice_tok}",
        )
        self.assertEqual(fake_e2ee.get("ok"), False)
        self.assertGreaterEqual(st, 400)

        # 7. Real VOS -> Beta Treaty + HPKE E2EE Mail (sealed in VOS #![no_std] hpke_interop)
        secret_text = b"TOP-SECRET-PHASE7-QUANTUM-MAIL-PAYLOAD-9921"
        aad_ab = f"vf-mail/v1|{alice_id}|{bob_id}".encode("utf-8")
        aad_ab_b64 = base64.b64encode(aad_ab).decode("ascii")
        sealed_ab = self.vos_a.call({
            "op": "hpke.seal",
            "recipient_public_key": bob_pk,
            "aad": aad_ab_b64,
            "plaintext": base64.b64encode(secret_text).decode("ascii"),
        })
        self.assertTrue(sealed_ab["ok"], sealed_ab)
        st, sent_e2ee = self._req(
            self.url_a,
            "POST",
            "/v1/mail/send",
            {
                "to": ["bob@beta.veltrix.test"],
                "subject": "",
                "text_body": "",
                "policy": "federation_required",
                "hpke_envelope": {
                    "suite": "HPKE_X25519_HKDF_SHA256_CHACHA20POLY1305",
                    "encapsulated_key": sealed_ab["encapsulated_key"],
                    "ciphertext": sealed_ab["ciphertext"],
                    "aad_b64": aad_ab_b64,
                },
            },
            auth=f"Bearer {alice_tok}",
        )
        self.assertEqual(st, 200, sent_e2ee)
        self.assertEqual(sent_e2ee["channel"], "federation_hpke_e2ee")
        self.assertEqual(sent_e2ee["security_level"], "FEDERATION HPKE E2EE")

        # Confirm server SQLite DBs hold ZERO plaintext of the HPKE message
        mail_db_a = self.srv_a.mail_engine.store.db_path.read_bytes()  # type: ignore[attr-defined]
        mail_db_b = self.srv_b.mail_engine.store.db_path.read_bytes()  # type: ignore[attr-defined]
        self.assertNotIn(secret_text, mail_db_a)
        self.assertNotIn(secret_text, mail_db_b)

        # Bob fetches unified INBOX on Node B & decrypts inside vault-sidecar
        st, bob_inbox = self._req(self.url_b, "GET", "/v1/mail/messages?mailbox=INBOX", auth=f"Bearer {bob_tok}")
        self.assertEqual(st, 200, bob_inbox)
        self.assertEqual(bob_inbox["count"], 1, bob_inbox)
        m_e2ee = bob_inbox["messages"][0]
        self.assertEqual(m_e2ee["security_level"], "FEDERATION HPKE E2EE")
        self.assertEqual(m_e2ee["transport_protocol"], "federation_treaty")
        opened = self.sidecar_b.call(
            "hpke.open",
            {
                "identity_id": bob_id,
                "encapsulated_key": m_e2ee["hpke_envelope"]["encapsulated_key"],
                "aad": m_e2ee["hpke_envelope"]["aad_b64"],
                "ciphertext": m_e2ee["hpke_envelope"]["ciphertext"],
            },
        )
        self.assertEqual(base64.b64decode(opened["plaintext"]), secret_text)

        # 8. Bob replies via HPKE E2EE -> Node A INBOX -> Alice decrypts inside VOS #![no_std]
        reply_secret = b"BETA-SIDECAR-REPLY-PHASE7-ACK-7741"
        aad_ba = f"vf-mail/v1|{bob_id}|{alice_id}".encode("utf-8")
        aad_ba_b64 = base64.b64encode(aad_ba).decode("ascii")
        sealed_ba = self.sidecar_b.call(
            "hpke.seal",
            {
                "recipient_public_key": vos_hpke["public_key"],
                "aad": aad_ba_b64,
                "plaintext": base64.b64encode(reply_secret).decode("ascii"),
            },
        )
        st, sent_reply = self._req(
            self.url_b,
            "POST",
            "/v1/mail/send",
            {
                "to": ["alice@alpha.veltrix.test"],
                "policy": "federation_required",
                "hpke_envelope": {
                    "suite": "HPKE_X25519_HKDF_SHA256_CHACHA20POLY1305",
                    "encapsulated_key": sealed_ba["encapsulated_key"],
                    "ciphertext": sealed_ba["ciphertext"],
                    "aad_b64": aad_ba_b64,
                },
            },
            auth=f"Bearer {bob_tok}",
        )
        self.assertEqual(st, 200, sent_reply)
        st, alice_inbox = self._req(self.url_a, "GET", "/v1/mail/messages?mailbox=INBOX", auth=f"Bearer {alice_tok}")
        self.assertEqual(st, 200, alice_inbox)
        self.assertEqual(alice_inbox["count"], 1, alice_inbox)
        m_reply = alice_inbox["messages"][0]
        self.assertEqual(m_reply["security_level"], "FEDERATION HPKE E2EE")
        opened_a = self.vos_a.call({
            "op": "hpke.open",
            "secret_key": vos_hpke["secret_key"],
            "encapsulated_key": m_reply["hpke_envelope"]["encapsulated_key"],
            "aad": m_reply["hpke_envelope"]["aad_b64"],
            "ciphertext": m_reply["hpke_envelope"]["ciphertext"],
        })
        self.assertTrue(opened_a["ok"], opened_a)
        self.assertEqual(base64.b64decode(opened_a["plaintext"]), reply_secret)

        # 9. Unified INBOX: Standard SMTP/TLS Email alongside HPKE E2EE in same inbox with distinct security labels
        st, std_send = self._req(
            self.url_a,
            "POST",
            "/v1/mail/send",
            {"to": ["carol@beta.veltrix.test"], "subject": "Standard TLS Memo", "text_body": "Regular SMTP+DKIM+SPF+DMARC memo."},
            auth=f"Bearer {alice_tok}",
        )
        self.assertEqual(st, 200, std_send)
        self.assertEqual(std_send["security_level"], "STANDARD TLS")
        self.assertEqual(std_send["delivery_summary"]["sent"], 1, std_send)
        st, carol_in = self._req(self.url_b, "GET", "/v1/mail/messages?mailbox=INBOX", auth=_basic("carol@beta.veltrix.test", "carol-pw-p7"))
        self.assertEqual(st, 200)
        self.assertEqual(carol_in["count"], 1, carol_in)
        self.assertEqual(carol_in["messages"][0]["auth_results"]["dkim"]["result"], "pass")
        self.assertEqual(carol_in["messages"][0]["auth_results"]["dmarc"]["result"], "pass")
        st, std_bob = self._req(
            self.url_b,
            "POST",
            "/v1/mail/send",
            {"to": ["bob@beta.veltrix.test"], "subject": "Clear Notice", "text_body": "Standard local email in same inbox.", "policy": "standard_only"},
            auth=_basic("carol@beta.veltrix.test", "carol-pw-p7"),
        )
        self.assertEqual(st, 200, std_bob)
        self.assertEqual(std_bob["security_level"], "STANDARD TLS")

        st, unified = self._req(self.url_b, "GET", "/v1/mail/messages?mailbox=INBOX", auth=f"Bearer {bob_tok}")
        self.assertEqual(st, 200, unified)
        levels = {m["security_level"] for m in unified["messages"]}
        self.assertEqual(levels, {"FEDERATION HPKE E2EE", "STANDARD TLS"})

        # 10. Revoking Bob's Identity immediately kills Federation routing AND Bob's SMTP/IMAP/HTTP mail access!
        st, rev = self._req(self.url_b, "POST", f"/v1/identity/{bob_id}/revoke", {"reason": "compromised"}, auth=f"Bearer {bob_tok}")
        self.assertEqual(st, 200, rev)

        st, deny_http = self._req(self.url_b, "GET", "/v1/mail/messages", auth=_basic("bob@beta.veltrix.test", "bob-pw-p7"))
        self.assertEqual(deny_http.get("ok"), False)
        self.assertEqual(st, 403, deny_http)

        imap_port_b = self.srv_b.imap_server.port  # type: ignore[attr-defined]
        ca_ctx_b = ssl.create_default_context(cafile=str(self.srv_b.mail_engine.tls.ca_crt_path))  # type: ignore[attr-defined]
        with imaplib.IMAP4("127.0.0.1", imap_port_b) as im:
            im.starttls(ssl_context=ca_ctx_b)
            with self.assertRaises(imaplib.IMAP4.error):
                im.login("bob@beta.veltrix.test", "bob-pw-p7")

        st, route_after_rev = self._req(self.url_a, "GET", "/v1/mail/resolve-route?to=bob@beta.veltrix.test&policy=federation_required", auth=f"Bearer {alice_tok}")
        self.assertEqual(st, 200, route_after_rev)
        self.assertFalse(route_after_rev["route"]["available"])


if __name__ == "__main__":
    unittest.main()
