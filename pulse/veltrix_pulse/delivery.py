from __future__ import annotations

from typing import Any

from . import DELIVERY_STATES
from .store import Store, utc_now


class DeliveryEngine:
    """Tracks delivery lifecycle. Broker ack ≠ recipient ack ≠ processed."""

    def __init__(self, store: Store):
        self.store = store

    def set_status(self, message_id: str, status: str, *, reason: str | None = None) -> dict[str, Any]:
        if status not in DELIVERY_STATES:
            raise ValueError(f"invalid status: {status}")
        now = utc_now()
        with self.store.tx() as conn:
            row = conn.execute("SELECT * FROM pulse_messages WHERE message_id=?", (message_id,)).fetchone()
            if not row:
                raise KeyError(message_id)
            conn.execute(
                "UPDATE pulse_messages SET delivery_state=?, broker_seq=COALESCE(broker_seq, broker_seq) WHERE message_id=?",
                (status, message_id),
            )
            if reason and status == "failed":
                # reason stored only in event detail — never plaintext message body
                pass
            conn.execute(
                "INSERT INTO pulse_delivery_events(message_id, status, detail, created_at) VALUES (?,?,?,?)",
                (message_id, status, Store.dumps({"reason": reason} if reason else {}), now),
            )
            if status in ("acknowledged", "processed"):
                conn.execute(
                    "INSERT OR IGNORE INTO pulse_acks(message_id, identity_id, ack_type, created_at) VALUES (?,?,?,?)",
                    (message_id, row["recipient_identity_id"] or "", status, now),
                )
        return self.get(message_id)

    def get(self, message_id: str) -> dict[str, Any]:
        row = self.store.execute_one("SELECT * FROM pulse_messages WHERE message_id=?", (message_id,))
        if not row:
            raise KeyError(message_id)
        events = self.store.execute(
            "SELECT status, detail, created_at FROM pulse_delivery_events WHERE message_id=? ORDER BY id",
            (message_id,),
        )
        out = {
            "message_id": row["message_id"],
            "delivery_state": row["delivery_state"],
            "channel_type": row["channel_type"],
            "sender_identity_id": row["sender_identity_id"],
            "recipient_identity_id": row["recipient_identity_id"],
            "source_domain_id": row["source_domain_id"],
            "target_domain_id": row["target_domain_id"],
            "created_at": row["created_at"],
            "expires_at": row["expires_at"],
            "broker_seq": row["broker_seq"],
            "size_bytes": row["size_bytes"],
            "encryption_metadata": __import__("json").loads(row["encryption_metadata"] or "{}"),
            "events": [
                {
                    "status": e["status"],
                    "detail": __import__("json").loads(e["detail"]),
                    "created_at": e["created_at"],
                }
                for e in events
            ],
        }
        return out

    def ack(self, message_id: str, *, actor_id: str, level: str = "acknowledged") -> dict[str, Any]:
        if level not in ("acknowledged", "processed"):
            raise ValueError("ack level must be acknowledged|processed")
        row = self.store.execute_one(
            "SELECT recipient_identity_id FROM pulse_messages WHERE message_id=?",
            (message_id,),
        )
        if not row:
            raise KeyError(message_id)
        if row["recipient_identity_id"] and row["recipient_identity_id"] != actor_id:
            if not (actor_id.startswith("prin-operator") or actor_id.startswith("dev-operator")):
                raise PermissionError("only recipient may ack")
        return self.set_status(message_id, level)
