from __future__ import annotations

import json
from typing import Any

from . import PROTOCOL_VERSION
from .store import new_id, utc_now


def envelope_aad(
    *,
    message_id: str,
    sender_identity_id: str,
    recipient_identity_id: str,
    source_domain_id: str,
    target_domain_id: str,
    message_type: str,
    created_at: str,
    expires_at: str | None,
    sender_key_id: str,
    recipient_key_id: str,
    key_version: int,
    group_id: str | None = None,
    group_epoch: int | None = None,
) -> bytes:
    return json.dumps(
        {
            "protocol_version": PROTOCOL_VERSION,
            "message_id": message_id,
            "sender_identity_id": sender_identity_id,
            "recipient_identity_id": recipient_identity_id,
            "source_domain_id": source_domain_id,
            "target_domain_id": target_domain_id,
            "message_type": message_type,
            "created_at": created_at,
            "expires_at": expires_at,
            "sender_key_id": sender_key_id,
            "recipient_key_id": recipient_key_id,
            "key_version": key_version,
            "group_id": group_id,
            "group_epoch": group_epoch,
        },
        ensure_ascii=False,
        separators=(",", ":"),
        sort_keys=True,
    ).encode("utf-8")


def new_message_id() -> str:
    return new_id("msg-")
