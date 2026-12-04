from __future__ import annotations

import hashlib
import json
from typing import Any

from . import CHANNELS, MAX_FAST_BYTES, MAX_MESSAGE_BYTES, PROTOCOL_VERSION
from .store import new_id, utc_now

SIGNED_FIELDS = (
    "protocol_version",
    "message_id",
    "correlation_id",
    "causation_id",
    "sender_identity_id",
    "recipient_identity_id",
    "source_domain_id",
    "target_domain_id",
    "group_id",
    "channel_type",
    "message_type",
    "priority",
    "created_at",
    "expires_at",
    "delivery_policy",
    "sequence_number",
    "encryption_metadata",
    "ciphertext",
)

TRANSPORT_MUTABLE = ("trace_id", "broker_seq", "delivery_state")


class EnvelopeError(ValueError):
    pass


def subject_for(envelope: dict[str, Any]) -> str:
    domain = envelope["target_domain_id"]
    channel = envelope["channel_type"]
    if channel == "group":
        return f"vf.v1.{domain}.group.{envelope['group_id']}"
    if channel == "event":
        return f"vf.v1.{domain}.event.{envelope['message_type']}"
    if channel == "stream":
        stream_id = envelope.get("stream_id") or envelope.get("message_type") or "default"
        return f"vf.v1.{domain}.stream.{stream_id}"
    if channel == "command":
        rid = envelope.get("recipient_identity_id") or "broadcast"
        return f"vf.v1.{domain}.command.{rid}"
    rid = envelope.get("recipient_identity_id")
    if not rid:
        raise EnvelopeError("direct/fast/reliable require recipient_identity_id")
    return f"vf.v1.{domain}.direct.{rid}"


def canonical_signed_bytes(envelope: dict[str, Any]) -> bytes:
    payload = {k: envelope.get(k) for k in SIGNED_FIELDS}
    return json.dumps(payload, ensure_ascii=False, separators=(",", ":"), sort_keys=True).encode("utf-8")


def signature_digest(envelope: dict[str, Any]) -> str:
    return hashlib.sha256(canonical_signed_bytes(envelope)).hexdigest()


def build_envelope(raw: dict[str, Any]) -> dict[str, Any]:
    if raw.get("plaintext") or raw.get("private_key") or raw.get("body_plaintext"):
        raise EnvelopeError("plaintext/private_key must not enter Pulse control plane")
    channel = str(raw.get("channel_type") or "reliable")
    if channel not in CHANNELS:
        raise EnvelopeError(f"invalid channel_type: {channel}")
    ciphertext = raw.get("ciphertext")
    if ciphertext is None or ciphertext == "":
        raise EnvelopeError("ciphertext required; plaintext transport forbidden")
    if isinstance(ciphertext, str):
        ct_bytes = ciphertext.encode("utf-8")
    else:
        ct_bytes = bytes(ciphertext)
    limit = MAX_FAST_BYTES if channel == "fast" else MAX_MESSAGE_BYTES
    if len(ct_bytes) > limit:
        raise EnvelopeError(f"message too large for {channel}: {len(ct_bytes)} > {limit}")
    now = utc_now()
    env = {
        "protocol_version": PROTOCOL_VERSION,
        "message_id": str(raw.get("message_id") or new_id("pmsg-")),
        "correlation_id": raw.get("correlation_id"),
        "causation_id": raw.get("causation_id"),
        "sender_identity_id": str(raw.get("sender_identity_id") or ""),
        "recipient_identity_id": raw.get("recipient_identity_id"),
        "source_domain_id": str(raw.get("source_domain_id") or ""),
        "target_domain_id": str(raw.get("target_domain_id") or ""),
        "group_id": raw.get("group_id"),
        "channel_type": channel,
        "message_type": str(raw.get("message_type") or "vcp.message"),
        "priority": int(raw.get("priority") or 5),
        "created_at": str(raw.get("created_at") or now),
        "expires_at": raw.get("expires_at"),
        "delivery_policy": str(raw.get("delivery_policy") or ("volatile" if channel == "fast" else "at_least_once")),
        "sequence_number": raw.get("sequence_number"),
        "trace_id": raw.get("trace_id") or new_id("tr-"),
        "encryption_metadata": dict(raw.get("encryption_metadata") or {}),
        "ciphertext": ct_bytes.decode("utf-8") if isinstance(ciphertext, str) else ciphertext.hex() if not isinstance(ciphertext, str) else ciphertext,
        "signature": str(raw.get("signature") or ""),
        "stream_id": raw.get("stream_id"),
    }
    if not env["sender_identity_id"] or not env["source_domain_id"] or not env["target_domain_id"]:
        raise EnvelopeError("sender_identity_id, source_domain_id, target_domain_id required")
    if channel == "group" and not env.get("group_id"):
        raise EnvelopeError("group channel requires group_id")
    if not env["signature"]:
        # Development digest-signature placeholder: identity sidecar signing hooks in later.
        env["signature"] = "sha256:" + signature_digest(env)
    expected = "sha256:" + signature_digest(env)
    if env["signature"] != expected and not env["signature"].startswith("ed25519:"):
        # Allow precomputed sha256 digest signatures only if they match.
        if env["signature"].startswith("sha256:") and env["signature"] != expected:
            raise EnvelopeError("signature mismatch")
    env["subject"] = subject_for(env)
    env["size_bytes"] = len(ct_bytes)
    return env


def wire_payload(envelope: dict[str, Any]) -> bytes:
    """Broker payload is ciphertext envelope JSON — no plaintext body."""
    body = {k: envelope.get(k) for k in SIGNED_FIELDS}
    body["signature"] = envelope["signature"]
    body["trace_id"] = envelope.get("trace_id")
    body["subject"] = envelope["subject"]
    return json.dumps(body, ensure_ascii=False, separators=(",", ":"), sort_keys=True).encode("utf-8")
