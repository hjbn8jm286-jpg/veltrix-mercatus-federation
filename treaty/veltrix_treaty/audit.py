from __future__ import annotations
import hashlib, json, uuid
from datetime import datetime, timezone
from typing import Any
from .store import Store

def _utcnow():
    return datetime.now(timezone.utc).isoformat()

class AuditLog:
    def __init__(self, store: Store):
        self.store = store

    def append(self, *, actor_identity_id: str, domain_id: str, action: str, result: str,
               target: str | None = None, detail: dict | None = None) -> dict[str, Any]:
        safe = dict(detail or {})
        for k in list(safe):
            if any(x in k.lower() for x in ("private","secret","password","recovery","plaintext")):
                safe[k] = "[redacted]"
        prev = self.store.fetchone("SELECT seq, integrity_hash FROM audit_events ORDER BY seq DESC LIMIT 1")
        seq = int(prev["seq"]) + 1 if prev else 1
        prev_hash = prev["integrity_hash"] if prev else "genesis"
        event_id = f"taud-{uuid.uuid4()}"
        ts = _utcnow()
        payload = {"event_id":event_id,"seq":seq,"actor_identity_id":actor_identity_id,"domain_id":domain_id,
                   "action":action,"target":target,"result":result,"timestamp":ts,"prev_hash":prev_hash,"detail":safe}
        integrity = hashlib.sha256(json.dumps(payload, sort_keys=True).encode()).hexdigest()
        self.store.execute(
            """INSERT INTO audit_events(event_id,seq,actor_identity_id,domain_id,action,target,result,timestamp,prev_hash,integrity_hash,detail_json)
               VALUES (?,?,?,?,?,?,?,?,?,?,?)""",
            (event_id,seq,actor_identity_id,domain_id,action,target,result,ts,prev_hash,integrity,json.dumps(safe)))
        payload["integrity_hash"] = integrity
        return payload

    def list_events(self, limit: int = 100) -> list[dict]:
        return [dict(r) for r in self.store.fetchall("SELECT * FROM audit_events ORDER BY seq DESC LIMIT ?", (limit,))]
