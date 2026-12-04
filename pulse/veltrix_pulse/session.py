from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any

from .store import Store, new_id, utc_now


class SessionService:
    def __init__(self, store: Store, *, ttl_seconds: int = 3600):
        self.store = store
        self.ttl_seconds = ttl_seconds

    def open(
        self,
        *,
        identity_id: str,
        domain_id: str,
        node_id: str | None = None,
        capabilities: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        now = datetime.now(timezone.utc)
        expires = now + timedelta(seconds=self.ttl_seconds)
        session_id = new_id("psess-")
        with self.store.tx() as conn:
            conn.execute(
                "INSERT INTO pulse_sessions(session_id, identity_id, domain_id, node_id, status, created_at, last_seen_at, expires_at, capabilities)"
                " VALUES (?,?,?,?,?,?,?,?,?)",
                (
                    session_id,
                    identity_id,
                    domain_id,
                    node_id or new_id("node-"),
                    "open",
                    now.strftime("%Y-%m-%dT%H:%M:%SZ"),
                    now.strftime("%Y-%m-%dT%H:%M:%SZ"),
                    expires.strftime("%Y-%m-%dT%H:%M:%SZ"),
                    Store.dumps(capabilities or {}),
                ),
            )
        return self.get(session_id)

    def get(self, session_id: str) -> dict[str, Any]:
        row = self.store.execute_one("SELECT * FROM pulse_sessions WHERE session_id=?", (session_id,))
        if not row:
            raise KeyError(session_id)
        out = dict(row)
        out["capabilities"] = __import__("json").loads(out["capabilities"])
        return out

    def touch(self, session_id: str) -> None:
        with self.store.tx() as conn:
            conn.execute(
                "UPDATE pulse_sessions SET last_seen_at=? WHERE session_id=? AND status='open'",
                (utc_now(), session_id),
            )

    def close(self, session_id: str) -> dict[str, Any]:
        with self.store.tx() as conn:
            conn.execute(
                "UPDATE pulse_sessions SET status='closed', last_seen_at=? WHERE session_id=?",
                (utc_now(), session_id),
            )
        return self.get(session_id)

    def assert_open(self, session_id: str, identity_id: str) -> dict[str, Any]:
        sess = self.get(session_id)
        if sess["status"] != "open":
            raise PermissionError("session closed")
        if sess["identity_id"] != identity_id:
            raise PermissionError("session identity mismatch")
        if sess["expires_at"] < utc_now():
            self.close(session_id)
            raise PermissionError("session expired")
        self.touch(session_id)
        return sess
