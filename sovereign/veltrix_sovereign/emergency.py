"""Emergency governance — scoped, expiring, audited; never grants decrypt."""
from __future__ import annotations

import json
import uuid
from datetime import datetime, timezone, timedelta
from typing import Any

from .errors import Forbidden, NotFound, ValidationError
from .store import Store


def _utcnow() -> str:
    return datetime.now(timezone.utc).isoformat()


class EmergencyEngine:
    def __init__(self, store: Store):
        self.store = store

    def activate(
        self,
        *,
        domain_id: str,
        activator_identity_id: str,
        reason: str,
        scope: dict[str, Any],
        duration_seconds: int = 3600,
        approval_id: str | None = None,
        max_duration: int = 86400,
    ) -> dict[str, Any]:
        if duration_seconds <= 0 or duration_seconds > max_duration:
            raise ValidationError("invalid emergency duration")
        if scope.get("grant_decrypt"):
            raise Forbidden("emergency_cannot_grant_decrypt")
        aid = f"emrg-{uuid.uuid4()}"
        exp = (datetime.now(timezone.utc) + timedelta(seconds=duration_seconds)).isoformat()
        self.store.execute(
            """INSERT INTO emergency_actions(action_id, domain_id, activator_identity_id, scope_json, reason, status, activated_at, expires_at, approval_id)
               VALUES (?,?,?,?,?,?,?,?,?)""",
            (aid, domain_id, activator_identity_id, json.dumps(scope), reason, "active", _utcnow(), exp, approval_id),
        )
        return {"action_id": aid, "status": "active", "expires_at": exp, "scope": scope}

    def deactivate(self, action_id: str) -> dict[str, Any]:
        row = self.store.fetchone("SELECT * FROM emergency_actions WHERE action_id=?", (action_id,))
        if not row:
            raise NotFound("emergency action not found")
        self.store.execute(
            "UPDATE emergency_actions SET status='deactivated', deactivated_at=? WHERE action_id=?",
            (_utcnow(), action_id),
        )
        return {"action_id": action_id, "status": "deactivated"}

    def expire_due(self) -> int:
        now = _utcnow()
        cur = self.store.execute(
            "UPDATE emergency_actions SET status='expired', deactivated_at=? WHERE status='active' AND expires_at < ?",
            (now, now),
        )
        return cur.rowcount
