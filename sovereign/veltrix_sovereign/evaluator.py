"""Unified policy decision engine — default deny; fail closed."""
from __future__ import annotations

import hashlib
import json
import uuid
from datetime import datetime, timezone, timedelta
from typing import Any, Callable

from .boundary import evaluate_layers
from .charter import PROTOCOL_INVARIANTS
from .store import Store


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


class PolicyEngine:
    def __init__(
        self,
        store: Store,
        *,
        get_charter: Callable[[str], dict[str, Any] | None],
        get_parent_charter: Callable[[str], dict[str, Any] | None],
        capability_check: Callable[[str, str, str], bool],
        cache_ttl_seconds: int = 2,
    ):
        self.store = store
        self.get_charter = get_charter
        self.get_parent_charter = get_parent_charter
        self.capability_check = capability_check
        self.cache_ttl_seconds = cache_ttl_seconds

    def set_unavailable(self, unavailable: bool) -> None:
        self.store.execute("UPDATE policy_unavailable SET unavailable=?", (1 if unavailable else 0,))

    def is_unavailable(self) -> bool:
        row = self.store.fetchone("SELECT unavailable FROM policy_unavailable WHERE flag=1")
        return bool(row and row["unavailable"])

    def invalidate_cache(self, domain_id: str | None = None) -> None:
        if domain_id:
            self.store.execute("DELETE FROM decision_cache WHERE cache_key LIKE ?", (f"%:{domain_id}:%",))
        else:
            self.store.execute("DELETE FROM decision_cache")

    def evaluate(self, req: dict[str, Any], *, use_cache: bool = True) -> dict[str, Any]:
        if self.is_unavailable():
            # fail closed for sensitive ops
            return self._decision("deny", "policy_service_unavailable", req, matched=[], constraints=["fail_closed"])

        subject = req.get("subject_identity_id") or ""
        action = req.get("requested_action") or ""
        source = req.get("source_domain_id") or ""
        target = req.get("target_domain_id") or source
        if not subject or not action:
            return self._decision("deny", "incomplete_request", req, matched=[], constraints=[])

        cache_key = hashlib.sha256(
            json.dumps({k: req.get(k) for k in (
                "subject_identity_id", "requested_action", "source_domain_id",
                "target_domain_id", "resource_id", "policy_version"
            )}, sort_keys=True).encode()
        ).hexdigest()
        if use_cache:
            row = self.store.fetchone("SELECT * FROM decision_cache WHERE cache_key=?", (cache_key,))
            if row and row["expires_at"] > _utcnow().isoformat():
                return json.loads(row["decision_json"])

        # Emergency blocks
        em = self.store.fetchone(
            """SELECT * FROM emergency_actions WHERE domain_id=? AND status='active'
               AND expires_at > ? ORDER BY activated_at DESC LIMIT 1""",
            (target or source, _utcnow().isoformat()),
        )
        if em:
            scope = json.loads(em["scope_json"])
            if scope.get("block_cross_domain") and source and target and source != target:
                return self._decision("deny", "emergency_block_cross_domain", req, matched=["emergency"], constraints=["emergency"])
            if scope.get("suspend_new_grants") and action.startswith("capability."):
                return self._decision("deny", "emergency_suspend_grants", req, matched=["emergency"], constraints=["emergency"])
            if action.startswith("agent.") and subject in (scope.get("suspended_agents") or []):
                return self._decision("deny", "emergency_agent_suspended", req, matched=["emergency"], constraints=["emergency"])

        charter = self.get_charter(target or source)
        parent = self.get_parent_charter(target or source) if (target or source) else None

        # Explicit protocol denies
        if action in ("vault.decrypt_e2e", "pulse.server_decrypt", "capability.amplify", "agent.self_approve", "agent.self_elevate"):
            return self._decision("deny", "protocol_invariant", req, matched=["layer1"], constraints=["protocol_safety_invariants"])

        # Agent self-service denies
        if req.get("subject_type") == "agent":
            if action in ("agent.authorize", "agent.mandate.edit") and req.get("resource_id") == subject:
                return self._decision("deny", "agent_cannot_self_authorize", req, matched=["agent_guard"], constraints=["protocol"])
            if action.endswith(".approve") and req.get("approval_context", {}).get("requester") == subject:
                return self._decision("deny", "agent_cannot_self_approve", req, matched=["agent_guard"], constraints=["protocol"])

        cap_ok = self.capability_check(subject, target or source, action)
        # Owner bootstrap: domain owner always has domain.manage / charter.* until revoked role exists
        if not cap_ok:
            gov = self.store.fetchone("SELECT * FROM domain_governance WHERE domain_id=?", (target or source,))
            if gov and gov["owner_identity_id"] == subject:
                if action.startswith(("domain.", "charter.", "governance.", "resource.", "budget.", "agent.", "emergency.", "independence.", "member.", "pulse.", "vault.policy")):
                    cap_ok = True

        layers = evaluate_layers(
            action=action,
            charter=charter,
            parent_charter=parent,
            capability_allows=cap_ok,
        )
        if layers["decision"] == "deny":
            return self._decision("deny", layers["reason_code"], req, matched=layers.get("applicable_constraints") or [], constraints=layers.get("applicable_constraints") or [])

        # Sensitive ops may require approval
        if charter and charter.get("require_approval_for_sensitive_ops"):
            sensitive = {
                "agent.authorize", "domain.migrate", "charter.publish",
                "vault.policy.manage", "independence.request", "emergency.activate",
                "resource.allocate",
            }
            if action in sensitive and not req.get("approval_context", {}).get("approved"):
                # owner mode may auto-allow without multi-party if mode=owner and m=1
                mode = (charter.get("governance_mode") or "owner")
                if mode in ("council", "hybrid") or (charter.get("sensitive_ops_approval", {}).get("m_of_n", {}).get("m", 1) > 1):
                    return self._decision("require_approval", "sensitive_requires_approval", req, matched=["sensitive_ops"], constraints=layers.get("applicable_constraints") or [])

        # Data egress
        if action == "data.egress":
            klass = (req.get("session_context") or {}).get("data_class") or "INTERNAL"
            rules = (charter or {}).get("data_egress", {}).get("rules", {})
            rule = rules.get(klass) or {}
            dest = (req.get("session_context") or {}).get("egress_dest")
            if rule.get("forbid_egress"):
                return self._decision("deny", "data_egress_forbidden", req, matched=[f"data_class:{klass}"], constraints=["data_boundary"])
            if dest == "external_model" and not rule.get("external_model"):
                return self._decision("deny", "external_model_denied", req, matched=[f"data_class:{klass}"], constraints=["data_boundary"])
            if dest == "ai" and not rule.get("ai"):
                return self._decision("deny", "ai_egress_denied", req, matched=[f"data_class:{klass}"], constraints=["data_boundary"])
            if dest == "cross_domain" and not rule.get("cross_domain"):
                if rule.get("require_approval") and not req.get("approval_context", {}).get("approved"):
                    return self._decision("require_approval", "egress_requires_approval", req, matched=[f"data_class:{klass}"], constraints=["data_boundary"])
                return self._decision("deny", "cross_domain_egress_denied", req, matched=[f"data_class:{klass}"], constraints=["data_boundary"])

        out = self._decision("allow", "allow", req, matched=["capability", "layers"], constraints=layers.get("applicable_constraints") or [])
        if use_cache:
            exp = (_utcnow() + timedelta(seconds=self.cache_ttl_seconds)).isoformat()
            pv = int((charter or {}).get("policy_version") or req.get("policy_version") or 1)
            self.store.execute(
                "INSERT OR REPLACE INTO decision_cache(cache_key, decision_json, expires_at, policy_version) VALUES (?,?,?,?)",
                (cache_key, json.dumps(out), exp, pv),
            )
        return out

    def simulate(self, req: dict[str, Any]) -> dict[str, Any]:
        # same as evaluate but never caches; for preflight
        return self.evaluate(req, use_cache=False)

    def _decision(self, decision: str, reason: str, req: dict[str, Any], matched: list, constraints: list) -> dict[str, Any]:
        did = f"pdec-{uuid.uuid4()}"
        return {
            "decision": decision,
            "reason_code": reason,
            "effective_policy_version": req.get("policy_version") or 1,
            "matched_rules": matched,
            "applicable_constraints": constraints,
            "decision_id": did,
            "expires_at": (_utcnow() + timedelta(seconds=self.cache_ttl_seconds)).isoformat(),
            "subject_identity_id": req.get("subject_identity_id"),
            "requested_action": req.get("requested_action"),
            "protocol_invariants": PROTOCOL_INVARIANTS,
        }
