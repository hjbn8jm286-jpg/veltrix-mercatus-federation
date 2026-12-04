from __future__ import annotations

import json
from typing import Any

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from . import PROTOCOL_VERSION
from .store import b64d, b64e, sha256_hex


def canonical_json(obj: Any) -> bytes:
    return json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")


def keygen() -> tuple[Ed25519PrivateKey, str]:
    private = Ed25519PrivateKey.generate()
    public = private.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return private, b64e(public)


def load_public_key(pub_b64: str) -> Ed25519PublicKey:
    return Ed25519PublicKey.from_public_bytes(b64d(pub_b64))


def public_fingerprint(pub_b64: str) -> str:
    return sha256_hex(b64d(pub_b64))


def sign_bytes(private: Ed25519PrivateKey, payload: bytes) -> str:
    return b64e(private.sign(payload))


def verify_bytes(pub_b64: str, payload: bytes, signature_b64: str) -> bool:
    try:
        load_public_key(pub_b64).verify(b64d(signature_b64), payload)
        return True
    except Exception:
        return False


def challenge_payload(
    *,
    challenge_id: str,
    identity_id: str,
    key_id: str,
    challenge: str,
    service: str,
    purpose: str,
    expires_at: str,
) -> bytes:
    return canonical_json(
        {
            "protocol": PROTOCOL_VERSION,
            "kind": "challenge",
            "challenge_id": challenge_id,
            "identity_id": identity_id,
            "key_id": key_id,
            "challenge": challenge,
            "service": service,
            "purpose": purpose,
            "expires_at": expires_at,
        }
    )


def credential_payload(
    *,
    credential_id: str,
    issuer_id: str,
    subject_id: str,
    audience: str | None,
    credential_type: str,
    claims: dict,
    issued_at: str,
    expires_at: str | None,
) -> bytes:
    return canonical_json(
        {
            "protocol": PROTOCOL_VERSION,
            "kind": "credential",
            "credential_id": credential_id,
            "issuer_id": issuer_id,
            "subject_id": subject_id,
            "audience": audience,
            "credential_type": credential_type,
            "claims": claims,
            "issued_at": issued_at,
            "expires_at": expires_at,
        }
    )
