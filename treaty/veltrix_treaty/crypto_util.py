"""Ed25519 signing helpers for federation descriptors/treaties (not user E2E keys)."""
from __future__ import annotations
import base64, hashlib, json
from typing import Any
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives import serialization

def b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode().rstrip("=")

def b64d(s: str) -> bytes:
    pad = "=" * (-len(s) % 4)
    return base64.urlsafe_b64decode(s + pad)

def generate_keypair() -> tuple[str, str]:
    priv = Ed25519PrivateKey.generate()
    pub = priv.public_key()
    priv_b = priv.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption())
    pub_b = pub.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return b64(priv_b), b64(pub_b)

def fingerprint(pub_b64: str) -> str:
    return hashlib.sha256(b64d(pub_b64)).hexdigest()

def canonical_json(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)

def digest(obj: Any) -> str:
    return hashlib.sha256(canonical_json(obj).encode()).hexdigest()

def sign(priv_b64: str, message: str | bytes) -> str:
    data = message.encode() if isinstance(message, str) else message
    priv = Ed25519PrivateKey.from_private_bytes(b64d(priv_b64))
    return b64(priv.sign(data))

def verify(pub_b64: str, message: str | bytes, signature_b64: str) -> bool:
    data = message.encode() if isinstance(message, str) else message
    try:
        pub = Ed25519PublicKey.from_public_bytes(b64d(pub_b64))
        pub.verify(b64d(signature_b64), data)
        return True
    except Exception:
        return False
