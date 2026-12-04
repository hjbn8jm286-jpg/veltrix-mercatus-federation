"""Approval engine — single, dual, M-of-N; bound to action digest."""
from __future__ import annotations

import hashlib
import json
import uuid
from datetime import datetime, timezone, timedelta
from typing import Any

from .errors import Conflict, Forbidden, NotFound, ValidationError
from .store import Store


def _utcnow() -> str:
    return datetime.now(timezone.utc).isoformat()


def params_digest(action: str, target: str, params: dict[str, Any]) -> str:
    return hashlib.sha256(json.dumps({"action": action, "target": target, "params": params}, sort_keys=True).encode()).hexdigest()


class ApprovalEngine:
    def __init__(self, store: Store):
        self.store = store

    def create(
        self,
        *,
        domain_id: str,
        requester_identity_id: str,
        action: str,
        target_resource: str,
        params: dict[str, Any],
        policy_version: int,
        m: int = 1,
        n: int = 1,
        role_constraint: str | None = None,
        humans_only: bool = True,
        ttl_seconds: int = 3600,
    ) -> dict[str, Any]:
        if m < 1 or n < 1 or m > n:
            raise ValidationError("invalid m-of-n")
        aid = f"appr-{uuid.uuid4()}"
        digest = params_digest(action, target_resource, params)
        exp = (datetime.now(timezone.utc) + timedelta(seconds=ttl_seconds)).isoformat()
        self.store.execute(
            """INSERT INTO approvals(
                approval_id, domain_id, requester_identity_id, action, target_resource, params_digest,
                policy_version, required_m, required_n, role_constraint, humans_only, status, expires_at, created_at
            ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            (aid, domain_id, requester_identity_id, action, target_resource, digest, policy_version, m, n,
             role_constraint, 1 if humans_only else 0, "pending", exp, _utcnow()),
        )
        return {"approval_id": aid, "params_digest": digest, "status": "pending", "expires_at": exp, "m": m, "n": n}

    def decide(self, approval_id: str, identity_id: str, decision: str, *, subject_type: str = "human") -> dict[str, Any]:
        if decision not in ("approve", "reject"):
            raise ValidationError("decision must be approve|reject")
        row = self.store.fetchone("SELECT * FROM approvals WHERE approval_id=?", (approval_id,))
        if not row:
            raise NotFound("approval not found")
        if row["status"] not in ("pending",):
            raise Conflict("approval not pending")
        if row["expires_at"] < _utcnow():
            self.store.execute("UPDATE approvals SET status='expired' WHERE approval_id=?", (approval_id,))
            raise Forbidden("approval expired")
        if row["humans_only"] and subject_type == "agent":
            raise Forbidden("humans_only_approval")
        if identity_id == row["requester_identity_id"] and subject_type == "agent":
            raise Forbidden("agent_cannot_self_approve")
        try:
            self.store.execute(
                """INSERT INTO approval_decisions(decision_id, approval_id, identity_id, decision, created_at)
                   VALUES (?,?,?,?,?)""",
                (f"apd-{uuid.uuid4()}", approval_id, identity_id, decision, _utcnow()),
            )
        except Exception as e:
            raise Conflict("duplicate_decision") from e
        if decision == "reject":
            self.store.execute("UPDATE approvals SET status='rejected' WHERE approval_id=?", (approval_id,))
            return {"approval_id": approval_id, "status": "rejected"}
        approvals = self.store.fetchall(
            "SELECT * FROM approval_decisions WHERE approval_id=? AND decision='approve'",
            (approval_id,),
        )
        if len(approvals) >= int(row["required_m"]):
            self.store.execute("UPDATE approvals SET status='approved' WHERE approval_id=?", (approval_id,))
            return {"approval_id": approval_id, "status": "approved", "approver_count": len(approvals)}
        return {"approval_id": approval_id, "status": "pending", "approver_count": len(approvals), "required_m": row["required_m"]}

    def assert_usable(self, approval_id: str, *, action: str, target: str, params: dict[str, Any], policy_version: int) -> None:
        row = self.store.fetchone("SELECT * FROM approvals WHERE approval_id=?", (approval_id,))
        if not row or row["status"] != "approved":
            raise Forbidden("approval_not_approved")
        if row["expires_at"] < _utcnow():
            raise Forbidden("approval_expired")
        if row["action"] != action or row["target_resource"] != target:
            raise Forbidden("approval_action_mismatch")
        if row["params_digest"] != params_digest(action, target, params):
            raise Forbidden("approval_params_mismatch")
        if int(row["policy_version"]) != int(policy_version):
            raise Forbidden("approval_policy_version_mismatch")
