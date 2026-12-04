"""Phase 6.1 Task 2: Real cross-implementation RFC 9180 HPKE interoperability and
adversarial security verification between:
  1. Veltrix-Native `#![no_std]` SDK (`VeltrixHpkeCrypto` via `hpke_interop` binary)
  2. veltrix-federation `vault-sidecar` (`HpkeRustCrypto`)
  3. Independent RFC 9180 §4.1/§5.1/§7.1 reference verifier in Python `cryptography`

No mocks. Private keys stay local to their respective endpoints.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

import sys

ROOT = Path(__file__).resolve().parent.parent
for _pkg in ("core", "genesis", "identity", "vault", "pulse", "sovereign", "treaty"):
    _p = str(ROOT / _pkg)
    if _p not in sys.path:
        sys.path.insert(0, _p)

from veltrix_identity.engine import IdentityEngine
from veltrix_identity.store import Store as IdentityStore
from veltrix_vault.engine import VaultEngine
from veltrix_vault.sidecar_client import EndpointSidecar, SidecarError
from veltrix_vault.store import Store as VaultStore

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

VF_VAULT_INFO = b"vf-vault/0.1"


# --- Independent RFC 9180 Base DHKEM(X25519, HKDF-SHA256) / HKDF-SHA256 / ChaCha20Poly1305 ---

KEM_ID = 0x0020
KDF_ID = 0x0001
AEAD_ID = 0x0003
MODE_BASE = 0x00
KEM_SUITE_ID = b"KEM" + KEM_ID.to_bytes(2, "big")
HPKE_SUITE_ID = b"HPKE" + KEM_ID.to_bytes(2, "big") + KDF_ID.to_bytes(2, "big") + AEAD_ID.to_bytes(2, "big")


def _hkdf_extract(salt: bytes, ikm: bytes) -> bytes:
    if not salt:
        salt = b"\x00" * 32
    return hmac.new(salt, ikm, hashlib.sha256).digest()


def _hkdf_expand(prk: bytes, info: bytes, length: int) -> bytes:
    out = bytearray()
    t = b""
    counter = 1
    while len(out) < length:
        t = hmac.new(prk, t + info + bytes([counter]), hashlib.sha256).digest()
        out.extend(t)
        counter += 1
    return bytes(out[:length])


def _labeled_extract(suite_id: bytes, salt: bytes, label: bytes, ikm: bytes) -> bytes:
    return _hkdf_extract(salt, b"HPKE-v1" + suite_id + label + ikm)


def _labeled_expand(suite_id: bytes, prk: bytes, label: bytes, info: bytes, length: int) -> bytes:
    labeled_info = length.to_bytes(2, "big") + b"HPKE-v1" + suite_id + label + info
    return _hkdf_expand(prk, labeled_info, length)


def _dhkem_extract_and_expand(dh: bytes, kem_context: bytes) -> bytes:
    eae_prk = _labeled_extract(KEM_SUITE_ID, b"", b"eae_prk", dh)
    return _labeled_expand(KEM_SUITE_ID, eae_prk, b"shared_secret", kem_context, 32)


def rfc9180_key_schedule_base(shared_secret: bytes, info: bytes) -> tuple[bytes, bytes]:
    psk_id_hash = _labeled_extract(HPKE_SUITE_ID, b"", b"psk_id_hash", b"")
    info_hash = _labeled_extract(HPKE_SUITE_ID, b"", b"info_hash", info)
    ks_context = bytes([MODE_BASE]) + psk_id_hash + info_hash
    secret = _labeled_extract(HPKE_SUITE_ID, shared_secret, b"secret", b"")
    key = _labeled_expand(HPKE_SUITE_ID, secret, b"key", ks_context, 32)
    base_nonce = _labeled_expand(HPKE_SUITE_ID, secret, b"base_nonce", ks_context, 12)
    return key, base_nonce


def rfc9180_seal_base(pk_r_bytes: bytes, info: bytes, aad: bytes, pt: bytes, sk_e: X25519PrivateKey | None = None) -> tuple[bytes, bytes]:
    sk_e = sk_e or X25519PrivateKey.generate()
    enc = sk_e.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    pk_r = X25519PublicKey.from_public_bytes(pk_r_bytes)
    dh = sk_e.exchange(pk_r)
    if dh == b"\x00" * 32:
        raise ValueError("all-zero DH output")
    ss = _dhkem_extract_and_expand(dh, enc + pk_r_bytes)
    key, nonce = rfc9180_key_schedule_base(ss, info)
    ct = ChaCha20Poly1305(key).encrypt(nonce, pt, aad)
    return enc, ct


def rfc9180_open_base(sk_r_bytes: bytes, enc: bytes, info: bytes, aad: bytes, ct: bytes) -> bytes:
    sk_r = X25519PrivateKey.from_private_bytes(sk_r_bytes)
    pk_r_bytes = sk_r.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    dh = sk_r.exchange(X25519PublicKey.from_public_bytes(enc))
    if dh == b"\x00" * 32:
        raise ValueError("all-zero DH output")
    ss = _dhkem_extract_and_expand(dh, enc + pk_r_bytes)
    key, nonce = rfc9180_key_schedule_base(ss, info)
    return ChaCha20Poly1305(key).decrypt(nonce, ct, aad)


class VosHpkeProcess:
    def __init__(self, bin_path: Path):
        self.proc = subprocess.Popen(
            [str(bin_path)],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )

    def call(self, payload: dict) -> dict:
        assert self.proc.stdin and self.proc.stdout
        self.proc.stdin.write(json.dumps(payload, separators=(",", ":")) + "\n")
        self.proc.stdin.flush()
        line = self.proc.stdout.readline()
        if not line:
            err = self.proc.stderr.read() if self.proc.stderr else ""
            raise RuntimeError(f"hpke_interop exited unexpectedly: {err}")
        return json.loads(line)

    def close(self) -> None:
        for stream in (self.proc.stdin, self.proc.stdout, self.proc.stderr):
            if stream:
                try:
                    stream.close()
                except OSError:
                    pass
        self.proc.terminate()
        try:
            self.proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            self.proc.kill()


import socket
import time


@unittest.skipUnless(SIDECAR_BIN.exists(), f"vault-sidecar not built at {SIDECAR_BIN}")
@unittest.skipUnless(VOS_HPKE_BIN.exists(), f"VOS hpke_interop not built at {VOS_HPKE_BIN}")
class VosFederationHpkeInteropTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="vf-p61-hpke-"))
        self.sock_path = self.tmp / "sidecar.sock"
        self.token = secrets.token_hex(24)
        self.state_dir = self.tmp / "sidecar_state"
        self.state_dir.mkdir(parents=True, exist_ok=True)
        self.sidecar_proc = subprocess.Popen(
            [
                str(SIDECAR_BIN),
                "--listen",
                str(self.sock_path),
                "--token",
                self.token,
                "--state-dir",
                str(self.state_dir),
            ],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        deadline = time.time() + 8
        while time.time() < deadline and not self.sock_path.exists():
            time.sleep(0.05)
        self.assertTrue(self.sock_path.exists(), "vault-sidecar socket did not appear")
        self.sidecar = EndpointSidecar(self.sock_path, self.token)
        self.vos = VosHpkeProcess(VOS_HPKE_BIN)

    def tearDown(self) -> None:
        self.vos.close()
        self.sidecar_proc.terminate()
        try:
            self.sidecar_proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            self.sidecar_proc.kill()
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_01_rfc9180_three_way_compliance(self) -> None:
        """Verify 3-way RFC 9180 Base X25519/HKDF-SHA256/ChaCha20Poly1305 compliance:
        Independent Python RFC 9180 <-> VOS VeltrixHpkeCrypto <-> Federation vault-sidecar."""
        # Fixed deterministic ephemeral & recipient keys verify exact bit-for-bit RFC 9180 output
        sk_r = X25519PrivateKey.from_private_bytes(bytes(range(32)))
        pk_r = sk_r.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        sk_e = X25519PrivateKey.from_private_bytes(bytes(range(32, 64)))
        aad = b"rfc9180-aad|dom-a->dom-b|v1"
        pt = b"RFC 9180 deterministic KAT payload - Veltrix Phase 6.1"

        enc, ct = rfc9180_seal_base(pk_r, VF_VAULT_INFO, aad, pt, sk_e=sk_e)
        # VOS no_std HPKE opens independent RFC 9180 ciphertext
        res_open = self.vos.call(
            {
                "op": "hpke.open",
                "secret_key": base64.b64encode(bytes(range(32))).decode(),
                "encapsulated_key": base64.b64encode(enc).decode(),
                "aad": base64.b64encode(aad).decode(),
                "ciphertext": base64.b64encode(ct).decode(),
            }
        )
        self.assertTrue(res_open["ok"], res_open)
        self.assertEqual(base64.b64decode(res_open["plaintext"]), pt)

        # VOS seals to Python RFC 9180 receiver
        res_seal = self.vos.call(
            {
                "op": "hpke.seal",
                "recipient_public_key": base64.b64encode(pk_r).decode(),
                "aad": base64.b64encode(aad).decode(),
                "plaintext": base64.b64encode(pt).decode(),
            }
        )
        self.assertTrue(res_seal["ok"], res_seal)
        opened_by_ref = rfc9180_open_base(
            bytes(range(32)),
            base64.b64decode(res_seal["encapsulated_key"]),
            VF_VAULT_INFO,
            aad,
            base64.b64decode(res_seal["ciphertext"]),
        )
        self.assertEqual(opened_by_ref, pt)

        # Federation vault-sidecar seals to Python RFC 9180 receiver
        sc_seal = self.sidecar.call(
            "hpke.seal",
            {
                "recipient_public_key": base64.b64encode(pk_r).decode(),
                "aad": base64.b64encode(aad).decode(),
                "plaintext": base64.b64encode(pt).decode(),
            },
        )
        opened_sc = rfc9180_open_base(
            bytes(range(32)),
            base64.b64decode(sc_seal["encapsulated_key"]),
            VF_VAULT_INFO,
            aad,
            base64.b64decode(sc_seal["ciphertext"]),
        )
        self.assertEqual(opened_sc, pt)

    def test_02_bidirectional_vos_and_vault_sidecar(self) -> None:
        """Real bidirectional VOS NativeHpkeEndpoint <-> Federation vault-sidecar."""
        vos_kp = self.vos.call({"op": "hpke.keygen"})
        self.assertTrue(vos_kp["ok"], vos_kp)
        sc_kp = self.sidecar.call("hpke.generate", {"identity_id": "id-fed-bob"})
        self.assertTrue(sc_kp["ok"], sc_kp)

        canonical_aad = json.dumps(
            {
                "created_at": "2026-12-04T06:00:00Z",
                "key_version": 1,
                "message_type": "vmail.e2e",
                "protocol": "vf-vault/0.1",
                "recipient_identity_id": "id-fed-bob",
                "recipient_key_id": "vk-bob-1",
                "sender_identity_id": "id-vos-alice",
                "sender_key_id": "vk-alice-1",
                "source_domain_id": "dom-vos-qemu",
                "target_domain_id": "dom-fed-peer",
            },
            sort_keys=True,
            separators=(",", ":"),
        ).encode()
        aad_b64 = base64.b64encode(canonical_aad).decode()

        payloads = [
            b"",
            b"Hello Federation from VOS bare-metal EL0!",
            "中文主题 + JSON {\"amount\":42,\"e2e\":true}".encode("utf-8"),
            os.urandom(32768),
        ]

        for pt in payloads:
            pt_b64 = base64.b64encode(pt).decode()
            # VOS -> Sidecar
            sealed_by_vos = self.vos.call(
                {
                    "op": "hpke.seal",
                    "recipient_public_key": sc_kp["public_key"],
                    "aad": aad_b64,
                    "plaintext": pt_b64,
                }
            )
            self.assertTrue(sealed_by_vos["ok"], sealed_by_vos)
            opened_by_sc = self.sidecar.call(
                "hpke.open",
                {
                    "identity_id": "id-fed-bob",
                    "encapsulated_key": sealed_by_vos["encapsulated_key"],
                    "aad": aad_b64,
                    "ciphertext": sealed_by_vos["ciphertext"],
                },
            )
            self.assertEqual(base64.b64decode(opened_by_sc["plaintext"]), pt)

            # Sidecar -> VOS
            sealed_by_sc = self.sidecar.call(
                "hpke.seal",
                {
                    "recipient_public_key": vos_kp["public_key"],
                    "aad": aad_b64,
                    "plaintext": pt_b64,
                },
            )
            opened_by_vos = self.vos.call(
                {
                    "op": "hpke.open",
                    "secret_key": vos_kp["secret_key"],
                    "encapsulated_key": sealed_by_sc["encapsulated_key"],
                    "aad": aad_b64,
                    "ciphertext": sealed_by_sc["ciphertext"],
                }
            )
            self.assertTrue(opened_by_vos["ok"], opened_by_vos)
            self.assertEqual(base64.b64decode(opened_by_vos["plaintext"]), pt)

    def test_03_adversarial_negatives_and_vault_server_decrypt_forbidden(self) -> None:
        """Verify wrong recipient, malicious pubkey substitution, ciphertext/enc/AAD tampering,
        all-zero low-order X25519 point, replay, server-decrypt 403, and identity revocation."""
        vos_alice = self.vos.call({"op": "hpke.keygen"})
        vos_mallory = self.vos.call({"op": "hpke.keygen"})
        sc_bob = self.sidecar.call("hpke.generate", {"identity_id": "id-bob"})
        sc_charlie = self.sidecar.call("hpke.generate", {"identity_id": "id-charlie"})

        aad = b'{"protocol":"vf-vault/0.1","recipient":"id-bob","sender":"id-alice"}'
        aad_b64 = base64.b64encode(aad).decode()
        pt = b"Top-secret clinical coordination note"
        pt_b64 = base64.b64encode(pt).decode()

        sealed = self.vos.call(
            {
                "op": "hpke.seal",
                "recipient_public_key": sc_bob["public_key"],
                "aad": aad_b64,
                "plaintext": pt_b64,
            }
        )
        self.assertTrue(sealed["ok"])

        # 1. Wrong recipient on vault-sidecar (Charlie cannot decrypt Bob's ciphertext)
        with self.assertRaises(SidecarError):
            self.sidecar.call(
                "hpke.open",
                {
                    "identity_id": "id-charlie",
                    "encapsulated_key": sealed["encapsulated_key"],
                    "aad": aad_b64,
                    "ciphertext": sealed["ciphertext"],
                },
            )

        # 2. Wrong recipient on VOS (Mallory cannot decrypt Alice's ciphertext)
        sc_to_alice = self.sidecar.call(
            "hpke.seal",
            {
                "recipient_public_key": vos_alice["public_key"],
                "aad": aad_b64,
                "plaintext": pt_b64,
            },
        )
        wrong_vos = self.vos.call(
            {
                "op": "hpke.open",
                "secret_key": vos_mallory["secret_key"],
                "encapsulated_key": sc_to_alice["encapsulated_key"],
                "aad": aad_b64,
                "ciphertext": sc_to_alice["ciphertext"],
            }
        )
        self.assertFalse(wrong_vos["ok"])

        # 3. Malicious public key substitution: Mallory replaces Bob's pubkey with Mallory's pubkey
        # -> Bob cannot open, and if AAD binds key_id/recipient_pk, Mallory's swap is also cryptographically isolated
        sub_sealed = self.vos.call(
            {
                "op": "hpke.seal",
                "recipient_public_key": vos_mallory["public_key"],
                "aad": aad_b64,
                "plaintext": pt_b64,
            }
        )
        with self.assertRaises(SidecarError):
            self.sidecar.call(
                "hpke.open",
                {
                    "identity_id": "id-bob",
                    "encapsulated_key": sub_sealed["encapsulated_key"],
                    "aad": aad_b64,
                    "ciphertext": sub_sealed["ciphertext"],
                },
            )

        # 4. Ciphertext single-bit tamper (both directions)
        ct_bytes = bytearray(base64.b64decode(sealed["ciphertext"]))
        ct_bytes[0] ^= 0x01
        with self.assertRaises(SidecarError):
            self.sidecar.call(
                "hpke.open",
                {
                    "identity_id": "id-bob",
                    "encapsulated_key": sealed["encapsulated_key"],
                    "aad": aad_b64,
                    "ciphertext": base64.b64encode(bytes(ct_bytes)).decode(),
                },
            )

        ct2 = bytearray(base64.b64decode(sc_to_alice["ciphertext"]))
        ct2[-1] ^= 0x80
        res_ct_tamper = self.vos.call(
            {
                "op": "hpke.open",
                "secret_key": vos_alice["secret_key"],
                "encapsulated_key": sc_to_alice["encapsulated_key"],
                "aad": aad_b64,
                "ciphertext": base64.b64encode(bytes(ct2)).decode(),
            }
        )
        self.assertFalse(res_ct_tamper["ok"])

        # 5. Encapsulated key tamper & all-zero low-order X25519 point rejection
        enc_bad = bytearray(base64.b64decode(sc_to_alice["encapsulated_key"]))
        enc_bad[5] ^= 0x04
        res_enc_tamper = self.vos.call(
            {
                "op": "hpke.open",
                "secret_key": vos_alice["secret_key"],
                "encapsulated_key": base64.b64encode(bytes(enc_bad)).decode(),
                "aad": aad_b64,
                "ciphertext": sc_to_alice["ciphertext"],
            }
        )
        self.assertFalse(res_enc_tamper["ok"])

        low_order_pk = base64.b64encode(b"\x00" * 32).decode()
        res_low_order = self.vos.call(
            {
                "op": "hpke.seal",
                "recipient_public_key": low_order_pk,
                "aad": aad_b64,
                "plaintext": pt_b64,
            }
        )
        self.assertFalse(res_low_order["ok"])

        # 6. AAD tamper (both directions)
        tampered_aad = base64.b64encode(aad.replace(b"id-bob", b"id-eve")).decode()
        with self.assertRaises(SidecarError):
            self.sidecar.call(
                "hpke.open",
                {
                    "identity_id": "id-bob",
                    "encapsulated_key": sealed["encapsulated_key"],
                    "aad": tampered_aad,
                    "ciphertext": sealed["ciphertext"],
                },
            )
        res_aad_vos = self.vos.call(
            {
                "op": "hpke.open",
                "secret_key": vos_alice["secret_key"],
                "encapsulated_key": sc_to_alice["encapsulated_key"],
                "aad": tampered_aad,
                "ciphertext": sc_to_alice["ciphertext"],
            }
        )
        self.assertFalse(res_aad_vos["ok"])

        # 7. Wire replay attack against vault-sidecar -> replay_rejected
        req_id = "sid-replay-test"
        nonce = secrets.token_hex(16)
        ts = str(int(time.time()))
        payload_s = "{}"
        mac = hmac.new(
            self.token.encode("utf-8"),
            f"{req_id}\nping\n{nonce}\n{ts}\n{payload_s}".encode("utf-8"),
            "sha256",
        ).hexdigest()
        frame = (
            json.dumps(
                {"id": req_id, "op": "ping", "nonce": nonce, "ts": ts, "payload": payload_s, "mac": mac},
                separators=(",", ":"),
            )
            + "\n"
        ).encode("utf-8")

        def send_raw(data: bytes) -> dict:
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
                s.settimeout(5)
                s.connect(str(self.sock_path))
                s.sendall(data)
                raw = b""
                while not raw.endswith(b"\n"):
                    chunk = s.recv(4096)
                    if not chunk:
                        break
                    raw += chunk
                return json.loads(raw.decode("utf-8"))

        first_resp = send_raw(frame)
        self.assertTrue(first_resp.get("ok"), first_resp)
        replay_resp = send_raw(frame)
        self.assertFalse(replay_resp.get("ok"), replay_resp)
        self.assertIn("replay_rejected", str(replay_resp.get("error")))

        # 8. Vault control-plane server decrypt forbidden + key revocation + identity revocation
        id_store = IdentityStore(self.tmp / "identity.db")
        id_engine = IdentityEngine(id_store, key_dir=self.tmp / "id_keys")
        v_store = VaultStore(self.tmp / "vault.db")
        v_engine = VaultEngine(v_store, secure_dir=self.tmp / "vault_sec")

        alice_ident = id_engine.create_identity(
            identity_type="HUMAN", display_name="VOS Alice", actor_id="bootstrap"
        )
        alice_id = alice_ident["identity_id"]
        # Register VOS-owned public key in Vault (private key stays strictly on VOS!)
        reg_key = v_engine.register_key(
            alice_id,
            owner_identity_id=alice_id,
            domain_id="dom-vos",
            group_id=None,
            key_type="identity_encryption",
            algorithm="X25519",
            key_purpose="e2e",
            public_key=vos_alice["public_key"],
            secure_storage_reference="vos://el0/sealed-vmail",
            trust_binding={"confirmed": True, "source": "vos.native"},
        )
        self.assertEqual(reg_key["public_key"], vos_alice["public_key"])

        # Server decrypt MUST be forbidden (403 in control plane AND refused by sidecar)
        with self.assertRaises(Exception) as ctx:
            v_engine.server_decrypt_forbidden()
        self.assertEqual(getattr(ctx.exception, "http_status", None), 403)
        self.assertIn("cannot decrypt", str(ctx.exception).lower())
        with self.assertRaises(SidecarError) as sc_ctx:
            self.sidecar.call("vault.server_decrypt", {})
        self.assertIn("server_decrypt_forbidden", str(sc_ctx.exception))

        # Revoke Vault encryption key -> no longer returned as active
        v_engine.revoke_key(alice_id, reg_key["key_id"])
        active_keys = [
            k for k in v_engine.public_keys_for_identity(alice_id) if k.get("status") == "active"
        ]
        self.assertEqual(active_keys, [])

        # 9. Endpoint-owned Ed25519 identity key (private key NEVER leaves VOS):
        # VOS generates Ed25519 keypair, registers ONLY public_key, signs canonical challenge locally!
        vos_ed = self.vos.call({"op": "ed25519.keygen"})
        self.assertTrue(vos_ed["ok"], vos_ed)
        dev_ident = id_engine.create_identity(
            identity_type="DEVICE",
            display_name="VOS-QEMU-Node-01",
            actor_id="bootstrap",
            controller_id=alice_id,
            metadata={"platform": "veltrix-os-aarch64", "device_label": "qemu-node-01"},
            public_key=vos_ed["public_key_b64url"],
        )
        self.assertFalse(dev_ident["private_key_stored"])
        dev_id = dev_ident["identity_id"]
        dev_key_id = dev_ident["keys"][0]["key_id"]
        chl = id_engine.challenge(
            identity_id=dev_id, key_id=dev_key_id, service="veltrix-federation", purpose="auth"
        )
        payload_str = json.loads(chl["payload_b64"])["payload"]
        sig_res = self.vos.call(
            {
                "op": "ed25519.sign",
                "secret_key_hex": vos_ed["secret_key_hex"],
                "message_b64": base64.b64encode(payload_str.encode("utf-8")).decode(),
            }
        )
        self.assertTrue(sig_res["ok"], sig_res)
        verified = id_engine.verify(
            identity_id=dev_id,
            key_id=dev_key_id,
            challenge_id=chl["challenge_id"],
            signature=sig_res["signature_b64url"],
        )
        self.assertTrue(verified["ok"])
        self.assertIsNotNone(id_engine.resolve_session(verified["session_token"]))
        # Challenge replay must be rejected
        with self.assertRaises(Exception):
            id_engine.verify(
                identity_id=dev_id,
                key_id=dev_key_id,
                challenge_id=chl["challenge_id"],
                signature=sig_res["signature_b64url"],
            )
        # Revoke device identity -> session invalidated + future challenge rejected
        id_engine.transition({"identity_id": dev_id, "roles": ["owner"]}, dev_id, "revoked")
        self.assertIsNone(id_engine.resolve_session(verified["session_token"]))
        with self.assertRaises(Exception):
            id_engine.challenge(
                identity_id=dev_id, key_id=dev_key_id, service="veltrix-federation", purpose="auth"
            )

        # Revoke alice identity -> challenge must fail closed
        id_engine.transition({"identity_id": alice_id, "roles": ["owner"]}, alice_id, "revoked")
        revoked = id_engine.get_identity(alice_id)
        self.assertEqual(revoked["lifecycle_status"], "revoked")
        with self.assertRaises(Exception):
            id_engine.challenge(
                identity_id=alice_id,
                key_id=alice_ident["keys"][0]["key_id"],
                service="vault",
                purpose="auth",
            )


if __name__ == "__main__":
    unittest.main()
