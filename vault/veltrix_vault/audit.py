from __future__ import annotations

from typing import Any

from .store import Store, new_id, utc_now


class AuditLog:
    def __init__(self, store: Store):
        self.store = store

    def record(
        self,
        actor_id: str,
        action: str,
        object_type: str,
        object_id: str,
        *,
        domain_id: str | None = None,
        detail: dict[str, Any] | None = None,
        conn=None,
    ) -> str:
        event_id = new_id("vaud-")
        params = (
            event_id,
            utc_now(),
            actor_id,
            action,
            object_type,
            object_id,
            domain_id,
            Store.dumps(detail or {}),
        )
        if conn is None:
            self.store.execute(
                "INSERT INTO vault_audit_events(event_id, ts, actor_id, action, object_type, object_id, domain_id, detail)"
                " VALUES (?,?,?,?,?,?,?,?)",
                params,
            )
        else:
            conn.execute(
                "INSERT INTO vault_audit_events(event_id, ts, actor_id, action, object_type, object_id, domain_id, detail)"
                " VALUES (?,?,?,?,?,?,?,?)",
                params,
            )
        return event_id
