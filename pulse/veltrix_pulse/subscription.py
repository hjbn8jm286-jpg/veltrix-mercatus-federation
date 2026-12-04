from __future__ import annotations

from typing import Any

from .store import Store, new_id, utc_now


class SubscriptionService:
    def __init__(self, store: Store):
        self.store = store

    def create(
        self,
        *,
        identity_id: str,
        domain_id: str,
        subject_pattern: str,
        channel_type: str,
    ) -> dict[str, Any]:
        sid = new_id("psub-")
        with self.store.tx() as conn:
            conn.execute(
                "INSERT INTO pulse_subscriptions(subscription_id, identity_id, domain_id, subject_pattern, channel_type, created_at, status)"
                " VALUES (?,?,?,?,?,?,?)",
                (sid, identity_id, domain_id, subject_pattern, channel_type, utc_now(), "active"),
            )
        return self.get(sid)

    def get(self, subscription_id: str) -> dict[str, Any]:
        row = self.store.execute_one(
            "SELECT * FROM pulse_subscriptions WHERE subscription_id=?",
            (subscription_id,),
        )
        if not row:
            raise KeyError(subscription_id)
        return dict(row)

    def delete(self, subscription_id: str) -> None:
        with self.store.tx() as conn:
            conn.execute(
                "UPDATE pulse_subscriptions SET status='deleted' WHERE subscription_id=?",
                (subscription_id,),
            )

    def list_for(self, identity_id: str) -> list[dict[str, Any]]:
        rows = self.store.execute(
            "SELECT * FROM pulse_subscriptions WHERE identity_id=? AND status='active'",
            (identity_id,),
        )
        return [dict(r) for r in rows]
