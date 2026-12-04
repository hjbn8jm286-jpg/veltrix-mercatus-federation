from __future__ import annotations

from typing import Any

from .store import Store, utc_now


class OfflineQueue:
    """Offline reliable-message queue. Ciphertext only. Fast channel is not queued."""

    def __init__(self, store: Store, *, max_messages: int = 10_000):
        self.store = store
        self.max_messages = max_messages

    def check_capacity(self, envelope: dict[str, Any]) -> None:
        """Call before persisting a non-fast message when recipient may be offline."""
        if envelope["channel_type"] == "fast":
            return
        row = self.store.execute_one(
            "SELECT COUNT(*) AS c FROM pulse_messages WHERE recipient_identity_id=? AND delivery_state IN ('accepted','persisted','delivered')",
            (envelope.get("recipient_identity_id"),),
        )
        if row and int(row["c"]) >= self.max_messages:
            raise RuntimeError("offline queue capacity exceeded")

    def enqueue_meta(self, envelope: dict[str, Any]) -> None:
        # Messages already stored in pulse_messages; offline drain uses delivery_state.
        # Capacity must be checked before INSERT via check_capacity().
        if envelope["channel_type"] == "fast":
            return

    def pending(self, identity_id: str, *, limit: int = 100) -> list[dict[str, Any]]:
        rows = self.store.execute(
            "SELECT message_id, channel_type, sender_identity_id, target_domain_id, created_at, expires_at,"
            " delivery_state, ciphertext, encryption_metadata, signature, size_bytes, subject"
            " FROM pulse_messages WHERE recipient_identity_id=? AND delivery_state IN ('accepted','persisted','delivered')"
            " AND (expires_at IS NULL OR expires_at > ?) ORDER BY created_at LIMIT ?",
            (identity_id, utc_now(), limit),
        )
        out = []
        for r in rows:
            item = dict(r)
            item["encryption_metadata"] = __import__("json").loads(item["encryption_metadata"])
            # ciphertext remains opaque hex/base encoding — never decrypted here
            out.append(item)
        return out

    def purge_expired(self) -> int:
        with self.store.tx() as conn:
            cur = conn.execute(
                "UPDATE pulse_messages SET delivery_state='expired' WHERE expires_at IS NOT NULL AND expires_at <= ? AND delivery_state NOT IN ('expired','processed','failed')",
                (utc_now(),),
            )
            return cur.rowcount
