"""Append-only audit log."""
from __future__ import annotations

import json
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
        domain_id: str | None = None,
        detail: dict[str, Any] | None = None,
        request_id: str | None = None,
        conn=None,
    ) -> str:
        eid = new_id("aud-")
        payload = (
            eid,
            utc_now(),
            actor_id,
            action,
            object_type,
            object_id,
            domain_id,
            Store.dumps(detail or {}),
            request_id,
        )
        sql = (
            "INSERT INTO audit_events("
            "event_id, ts, actor_id, action, object_type, object_id, domain_id, detail, request_id"
            ") VALUES (?,?,?,?,?,?,?,?,?)"
        )
        if conn is not None:
            conn.execute(sql, payload)
        else:
            self.store.execute(sql, payload)
        return eid

    def list_for_domain(self, domain_id: str, limit: int = 100) -> list[dict[str, Any]]:
        rows = self.store.execute(
            "SELECT * FROM audit_events WHERE domain_id=? OR object_id=? "
            "ORDER BY ts DESC LIMIT ?",
            (domain_id, domain_id, limit),
        )
        out = []
        for r in rows:
            d = dict(r)
            d["detail"] = json.loads(d["detail"])
            out.append(d)
        return out
