"""Governance audit with hash-chain integrity references (not absolute tamper-proof)."""
from __future__ import annotations

import hashlib
import json
import uuid
from datetime import datetime, timezone
from typing import Any

from .store import Store


def _utcnow() -> str:
    return datetime.now(timezone.utc).isoformat()


class AuditLog:
    def __init__(self, store: Store):
        self.store = store

    def append(
        self,
        *,
        actor_identity_id: str,
        domain_id: str,
        action: str,
        result: str,
        target: str | None = None,
        policy_version: int | None = None,
        decision_id: str | None = None,
        correlation_id: str | None = None,
        detail: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        # Never log secrets
        safe = dict(detail or {})
        for k in list(safe.keys()):
            if any(x in k.lower() for x in ("private", "secret", "password", "recovery", "ciphertext_plain")):
                safe[k] = "[redacted]"
        prev = self.store.fetchone("SELECT seq, integrity_hash FROM audit_events ORDER BY seq DESC LIMIT 1")
        seq = int(prev["seq"]) + 1 if prev else 1
        prev_hash = prev["integrity_hash"] if prev else "genesis"
        event_id = f"gaud-{uuid.uuid4()}"
        ts = _utcnow()
        payload = {
            "event_id": event_id,
            "seq": seq,
            "actor_identity_id": actor_identity_id,
            "domain_id": domain_id,
            "action": action,
            "target": target,
            "policy_version": policy_version,
            "decision_id": decision_id,
            "result": result,
            "timestamp": ts,
            "correlation_id": correlation_id,
            "prev_hash": prev_hash,
            "detail": safe,
        }
        integrity = hashlib.sha256(json.dumps(payload, sort_keys=True).encode()).hexdigest()
        self.store.execute(
            """INSERT INTO audit_events(
                event_id, seq, actor_identity_id, domain_id, action, target, policy_version,
                decision_id, result, timestamp, correlation_id, prev_hash, integrity_hash, detail_json
            ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            (
                event_id, seq, actor_identity_id, domain_id, action, target, policy_version,
                decision_id, result, ts, correlation_id, prev_hash, integrity, json.dumps(safe),
            ),
        )
        payload["integrity_hash"] = integrity
        payload["integrity_note"] = "hash_chain_detectable_not_absolute"
        return payload

    def list_events(self, domain_id: str | None = None, limit: int = 100) -> list[dict[str, Any]]:
        if domain_id:
            rows = self.store.fetchall(
                "SELECT * FROM audit_events WHERE domain_id=? ORDER BY seq DESC LIMIT ?",
                (domain_id, limit),
            )
        else:
            rows = self.store.fetchall("SELECT * FROM audit_events ORDER BY seq DESC LIMIT ?", (limit,))
        return [dict(r) for r in rows]

    def verify_chain(self, limit: int = 10000) -> dict[str, Any]:
        rows = self.store.fetchall("SELECT * FROM audit_events ORDER BY seq ASC LIMIT ?", (limit,))
        prev = "genesis"
        for r in rows:
            if r["prev_hash"] != prev:
                return {"ok": False, "broken_at": r["event_id"], "expected_prev": prev, "got": r["prev_hash"]}
            prev = r["integrity_hash"]
        return {"ok": True, "checked": len(rows), "note": "hash_chain_ok_not_hardware_rooted"}
