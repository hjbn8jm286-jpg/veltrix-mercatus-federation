"""VCP Federation Envelope 0.1 — ciphertext payload; gateway cannot decrypt E2E body."""
from __future__ import annotations
import uuid
from datetime import datetime, timezone, timedelta
from typing import Any
from .crypto_util import digest
from .errors import ValidationError

PROTOCOL = "vf-federation/0.1"

DELIVERY_STAGES = (
    "local_accepted","local_persisted","remote_gateway_received","remote_persisted",
    "remote_delivered","recipient_acknowledged","application_processed","expired","rejected","failed",
)

def utcnow() -> str:
    return datetime.now(timezone.utc).isoformat()

def build_envelope(raw: dict[str, Any]) -> dict[str, Any]:
    required = ("treaty_id","source_domain_id","target_domain_id","sender_identity_id",
                "recipient_identity_id","encrypted_payload")
    for k in required:
        if not raw.get(k):
            raise ValidationError(f"missing {k}")
    if raw.get("plaintext") or raw.get("cleartext"):
        raise ValidationError("plaintext forbidden in federation envelope")
    created = raw.get("created_at") or utcnow()
    expires = raw.get("expires_at") or (datetime.now(timezone.utc)+timedelta(hours=24)).isoformat()
    payload = raw["encrypted_payload"]
    env = {
        "protocol_version": PROTOCOL,
        "federation_message_id": raw.get("federation_message_id") or f"fmsg-{uuid.uuid4()}",
        "original_message_id": raw.get("original_message_id"),
        "treaty_id": raw["treaty_id"],
        "treaty_version": int(raw.get("treaty_version") or 1),
        "source_domain_id": raw["source_domain_id"],
        "target_domain_id": raw["target_domain_id"],
        "sender_identity_id": raw["sender_identity_id"],
        "recipient_identity_id": raw["recipient_identity_id"],
        "message_type": raw.get("message_type") or "vcp.federated",
        "created_at": created,
        "expires_at": expires,
        "delivery_policy": raw.get("delivery_policy") or "at_least_once",
        "correlation_id": raw.get("correlation_id"),
        "payload_digest": digest({"ciphertext": payload}),
        "encrypted_payload": payload,
        "encryption_metadata": raw.get("encryption_metadata") or {},
        "origin_signature": raw.get("origin_signature") or "",
        "transport_metadata": raw.get("transport_metadata") or {},
        "hop_count": int(raw.get("hop_count") or 0),
        "hop_limit": int(raw.get("hop_limit") or 1),
    }
    return env
