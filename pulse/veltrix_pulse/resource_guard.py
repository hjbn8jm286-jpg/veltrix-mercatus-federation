from __future__ import annotations

import time

from . import MAX_MESSAGE_BYTES
from .store import Store


class ResourceGuardError(PermissionError):
    pass


class ResourceGuard:
    """Per-identity / per-domain rate and size limits."""

    def __init__(
        self,
        store: Store,
        *,
        per_identity_per_min: int = 600,
        per_domain_per_min: int = 6000,
        max_message_bytes: int = MAX_MESSAGE_BYTES,
        max_subscriptions: int = 64,
        max_connections: int = 256,
    ):
        self.store = store
        self.per_identity_per_min = per_identity_per_min
        self.per_domain_per_min = per_domain_per_min
        self.max_message_bytes = max_message_bytes
        self.max_subscriptions = max_subscriptions
        self.max_connections = max_connections

    def check_message(self, *, identity_id: str, domain_id: str, size_bytes: int) -> None:
        if size_bytes > self.max_message_bytes:
            raise ResourceGuardError(f"message exceeds max size {self.max_message_bytes}")
        self._bump(f"id:{identity_id}", self.per_identity_per_min)
        self._bump(f"dom:{domain_id}", self.per_domain_per_min)

    def check_subscription(self, identity_id: str) -> None:
        row = self.store.execute_one(
            "SELECT COUNT(*) AS c FROM pulse_subscriptions WHERE identity_id=? AND status='active'",
            (identity_id,),
        )
        if row and int(row["c"]) >= self.max_subscriptions:
            raise ResourceGuardError("subscription limit reached")

    def check_session(self, domain_id: str) -> None:
        row = self.store.execute_one(
            "SELECT COUNT(*) AS c FROM pulse_sessions WHERE domain_id=? AND status='open'",
            (domain_id,),
        )
        if row and int(row["c"]) >= self.max_connections:
            raise ResourceGuardError("domain connection limit reached")

    def _bump(self, bucket: str, limit: int) -> None:
        now = time.time()
        window = now - (now % 60)
        with self.store.tx() as conn:
            row = conn.execute("SELECT window_start, count FROM pulse_rate WHERE bucket=?", (bucket,)).fetchone()
            if not row or float(row["window_start"]) != window:
                conn.execute(
                    "INSERT OR REPLACE INTO pulse_rate(bucket, window_start, count) VALUES (?,?,?)",
                    (bucket, window, 1),
                )
                return
            if int(row["count"]) >= limit:
                raise ResourceGuardError(f"rate limit exceeded for {bucket}")
            conn.execute(
                "UPDATE pulse_rate SET count=count+1 WHERE bucket=?",
                (bucket,),
            )
