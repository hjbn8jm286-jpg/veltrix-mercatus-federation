"""Agent Mandate 0.1 — AI agent behavioral authorization (governance only; Phase 9 for providers)."""
from __future__ import annotations

import json
import uuid
from datetime import datetime, timezone
from typing import Any

from .errors import Forbidden, NotFound, ValidationError
from .store import Store


def _utcnow() -> str:
    return datetime.now(timezone.utc).isoformat()


DEFAULT_MANDATE = {
    "allowed_actions": [],
    "allowed_resources": [],
    "allowed_data_classes": ["PUBLIC", "INTERNAL"],
    "allowed_recipients": [],
    "external_egress_policy": "deny",
    "token_budget": 0,
    "cost_budget": 0,
    "max_subagents": 0,
    "max_delegation_depth": 0,
    "max_message_rate": 60,
    "max_task_duration": 3600,
    "approval_requirements": {"sensitive": True},
}


class AgentGuard:
    def __init__(self, store: Store):
        self.store = store

    def authorize(self, *, agent_identity_id: str, responsible_human_id: str, domain_id: str, body: dict[str, Any] | None = None, expires_at: str | None = None) -> dict[str, Any]:
        if agent_identity_id == responsible_human_id:
            # still allowed if human is also agent id in tests? typically distinct
            pass
        mid = f"amand-{uuid.uuid4()}"
        payload = {**DEFAULT_MANDATE, **(body or {})}
        # hard caps
        payload["max_subagents"] = min(int(payload.get("max_subagents", 0)), 2)
        payload["max_delegation_depth"] = min(int(payload.get("max_delegation_depth", 0)), 1)
        self.store.execute(
            """INSERT INTO agent_mandates(mandate_id, agent_identity_id, responsible_human_id, authorized_domain_id, body_json, revocation_status, valid_from, expires_at, created_at)
               VALUES (?,?,?,?,?,?,?,?,?)""",
            (mid, agent_identity_id, responsible_human_id, domain_id, json.dumps(payload), "active", _utcnow(), expires_at, _utcnow()),
        )
        return {"mandate_id": mid, "agent_identity_id": agent_identity_id, "body": payload, "revocation_status": "active"}

    def get_active(self, agent_identity_id: str, domain_id: str) -> dict[str, Any] | None:
        row = self.store.fetchone(
            """SELECT * FROM agent_mandates WHERE agent_identity_id=? AND authorized_domain_id=? AND revocation_status='active'
               ORDER BY created_at DESC LIMIT 1""",
            (agent_identity_id, domain_id),
        )
        return dict(row) if row else None

    def assert_allowed(self, agent_identity_id: str, domain_id: str, action: str) -> None:
        m = self.get_active(agent_identity_id, domain_id)
        if not m:
            raise Forbidden("agent_mandate_required")
        if m["expires_at"] and m["expires_at"] < _utcnow():
            raise Forbidden("agent_mandate_expired")
        body = json.loads(m["body_json"])
        allowed = body.get("allowed_actions") or []
        if allowed and action not in allowed and "*" not in allowed:
            raise Forbidden("agent_action_not_in_mandate", action=action)
        if action in ("agent.authorize", "agent.mandate.edit"):
            raise Forbidden("agent_cannot_modify_mandate")

    def revoke(self, mandate_id: str) -> dict[str, Any]:
        row = self.store.fetchone("SELECT * FROM agent_mandates WHERE mandate_id=?", (mandate_id,))
        if not row:
            raise NotFound("mandate not found")
        self.store.execute("UPDATE agent_mandates SET revocation_status='revoked' WHERE mandate_id=?", (mandate_id,))
        return {"mandate_id": mandate_id, "revocation_status": "revoked"}

    def suspend(self, agent_identity_id: str, domain_id: str) -> dict[str, Any]:
        self.store.execute(
            "UPDATE agent_mandates SET revocation_status='suspended' WHERE agent_identity_id=? AND authorized_domain_id=? AND revocation_status='active'",
            (agent_identity_id, domain_id),
        )
        return {"agent_identity_id": agent_identity_id, "status": "suspended"}
