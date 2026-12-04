from __future__ import annotations

from typing import Any

from . import PRESENCE_STATES
from .store import Store, utc_now


class PresenceService:
    def __init__(self, store: Store):
        self.store = store

    def heartbeat(
        self,
        identity_id: str,
        domain_id: str,
        *,
        state: str = "online",
        node_id: str | None = None,
        load: float | None = None,
        latency_ms: float | None = None,
        capabilities: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        if state not in PRESENCE_STATES:
            state = "unknown"
        now = utc_now()
        with self.store.tx() as conn:
            conn.execute(
                "INSERT INTO pulse_presence(identity_id, domain_id, state, node_id, last_heartbeat_at, load, latency_ms, capabilities)"
                " VALUES (?,?,?,?,?,?,?,?) ON CONFLICT(identity_id) DO UPDATE SET"
                " domain_id=excluded.domain_id, state=excluded.state, node_id=excluded.node_id,"
                " last_heartbeat_at=excluded.last_heartbeat_at, load=excluded.load,"
                " latency_ms=excluded.latency_ms, capabilities=excluded.capabilities",
                (
                    identity_id,
                    domain_id,
                    state,
                    node_id,
                    now,
                    load,
                    latency_ms,
                    Store.dumps(capabilities or {}),
                ),
            )
        return self.get(identity_id)

    def get(self, identity_id: str) -> dict[str, Any]:
        row = self.store.execute_one("SELECT * FROM pulse_presence WHERE identity_id=?", (identity_id,))
        if not row:
            return {"identity_id": identity_id, "state": "unknown"}
        out = dict(row)
        out["capabilities"] = __import__("json").loads(out["capabilities"])
        return out

    def list_domain(self, domain_id: str) -> list[dict[str, Any]]:
        rows = self.store.execute(
            "SELECT * FROM pulse_presence WHERE domain_id=? ORDER BY last_heartbeat_at DESC",
            (domain_id,),
        )
        out = []
        for row in rows:
            item = dict(row)
            item["capabilities"] = __import__("json").loads(item["capabilities"])
            out.append(item)
        return out
