"""Capability grants — fine-grained, delegable, revocable power credentials."""
from __future__ import annotations

import hashlib
import json
import uuid
from datetime import datetime, timezone
from typing import Any

from .errors import Forbidden, ValidationError
from .store import Store

KNOWN_ACTIONS = {
    "domain.create", "domain.delegate", "domain.manage", "domain.migrate",
    "charter.propose", "charter.approve", "charter.publish",
    "member.invite", "member.remove", "identity.manage",
    "vault.policy.manage",
    "pulse.publish", "pulse.subscribe", "pulse.resource.manage",
    "resource.allocate", "budget.reserve", "budget.approve",
    "agent.authorize", "agent.suspend",
    "governance.vote", "governance.audit",
    "emergency.activate", "independence.request", "federation.propose",
    "governance.admin", "*",
}


def _utcnow() -> str:
    return datetime.now(timezone.utc).isoformat()


def _sign(payload: dict[str, Any]) -> str:
    # Development integrity tag — not hardware HSM.
    return hashlib.sha256(json.dumps(payload, sort_keys=True).encode()).hexdigest()


class CapabilityEngine:
    def __init__(self, store: Store):
        self.store = store

    def grant(
        self,
        *,
        issuer_identity_id: str,
        holder_identity_id: str,
        domain_scope: str,
        action_scope: str,
        resource_scope: str = "*",
        delegation_depth: int = 0,
        max_delegation_depth: int = 0,
        delegable: bool = False,
        valid_from: str | None = None,
        expires_at: str | None = None,
        parent_grant_id: str | None = None,
        quota_constraints: dict | None = None,
        approval_requirements: dict | None = None,
    ) -> dict[str, Any]:
        if action_scope not in KNOWN_ACTIONS and not action_scope.endswith(".*"):
            raise ValidationError("unknown action_scope", action_scope=action_scope)
        if parent_grant_id:
            parent = self.store.fetchone(
                "SELECT * FROM capability_grants WHERE grant_id=?", (parent_grant_id,)
            )
            if not parent or parent["revocation_status"] != "active":
                raise Forbidden("parent grant inactive")
            if not parent["delegable"]:
                raise Forbidden("parent grant not delegable")
            if int(parent["delegation_depth"]) >= int(parent["max_delegation_depth"]):
                raise Forbidden("delegation depth exhausted")
            # no amplification
            if parent["action_scope"] != "*" and action_scope != parent["action_scope"]:
                if not (parent["action_scope"].endswith(".*") and action_scope.startswith(parent["action_scope"][:-1])):
                    raise Forbidden("capability amplification denied")
            if parent["domain_scope"] != domain_scope and parent["domain_scope"] != "*":
                raise Forbidden("cross-domain capability inheritance denied")
            delegation_depth = int(parent["delegation_depth"]) + 1
            max_delegation_depth = int(parent["max_delegation_depth"])
        # cycle check
        seen = set()
        cur = parent_grant_id
        while cur:
            if cur in seen:
                raise Forbidden("delegation cycle")
            seen.add(cur)
            row = self.store.fetchone("SELECT parent_grant_id FROM capability_grants WHERE grant_id=?", (cur,))
            cur = row["parent_grant_id"] if row else None

        grant_id = f"cap-{uuid.uuid4()}"
        vf = valid_from or _utcnow()
        body = {
            "grant_id": grant_id,
            "issuer_identity_id": issuer_identity_id,
            "holder_identity_id": holder_identity_id,
            "domain_scope": domain_scope,
            "action_scope": action_scope,
            "resource_scope": resource_scope,
            "delegation_depth": delegation_depth,
            "max_delegation_depth": max_delegation_depth,
            "delegable": bool(delegable),
            "valid_from": vf,
            "expires_at": expires_at,
            "parent_grant_id": parent_grant_id,
        }
        sig = _sign(body)
        self.store.execute(
            """INSERT INTO capability_grants(
                grant_id, issuer_identity_id, holder_identity_id, domain_scope, action_scope,
                resource_scope, delegation_depth, max_delegation_depth, delegable, valid_from,
                expires_at, quota_constraints_json, approval_requirements_json, revocation_status,
                parent_grant_id, signature, created_at
            ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            (
                grant_id, issuer_identity_id, holder_identity_id, domain_scope, action_scope,
                resource_scope, delegation_depth, max_delegation_depth, 1 if delegable else 0, vf,
                expires_at, json.dumps(quota_constraints or {}), json.dumps(approval_requirements or {}),
                "active", parent_grant_id, sig, _utcnow(),
            ),
        )
        body["signature"] = sig
        body["revocation_status"] = "active"
        return body

    def revoke(self, grant_id: str, *, cascade: bool = True) -> dict[str, Any]:
        row = self.store.fetchone("SELECT * FROM capability_grants WHERE grant_id=?", (grant_id,))
        if not row:
            raise ValidationError("grant not found")
        self.store.execute(
            "UPDATE capability_grants SET revocation_status='revoked' WHERE grant_id=?",
            (grant_id,),
        )
        revoked = [grant_id]
        if cascade:
            # revoke descendants that depend on this grant
            queue = [grant_id]
            while queue:
                pid = queue.pop()
                kids = self.store.fetchall(
                    "SELECT grant_id FROM capability_grants WHERE parent_grant_id=? AND revocation_status='active'",
                    (pid,),
                )
                for k in kids:
                    self.store.execute(
                        "UPDATE capability_grants SET revocation_status='revoked' WHERE grant_id=?",
                        (k["grant_id"],),
                    )
                    revoked.append(k["grant_id"])
                    queue.append(k["grant_id"])
        return {"revoked": revoked}

    def get(self, grant_id: str) -> dict[str, Any]:
        row = self.store.fetchone("SELECT * FROM capability_grants WHERE grant_id=?", (grant_id,))
        if not row:
            raise ValidationError("grant not found")
        return dict(row)

    def holder_allows(self, holder_identity_id: str, domain_id: str, action: str, now: str | None = None) -> bool:
        now = now or _utcnow()
        rows = self.store.fetchall(
            """SELECT * FROM capability_grants WHERE holder_identity_id=? AND revocation_status='active'
               AND (domain_scope=? OR domain_scope='*')""",
            (holder_identity_id, domain_id),
        )
        for r in rows:
            if r["expires_at"] and r["expires_at"] < now:
                continue
            if r["valid_from"] > now:
                continue
            # verify parent chain still active
            if r["parent_grant_id"]:
                p = self.store.fetchone(
                    "SELECT revocation_status, expires_at FROM capability_grants WHERE grant_id=?",
                    (r["parent_grant_id"],),
                )
                if not p or p["revocation_status"] != "active":
                    continue
                if p["expires_at"] and p["expires_at"] < now:
                    continue
            scope = r["action_scope"]
            if scope == "*" or scope == action:
                return True
            if scope.endswith(".*") and action.startswith(scope[:-1]):
                return True
        return False
