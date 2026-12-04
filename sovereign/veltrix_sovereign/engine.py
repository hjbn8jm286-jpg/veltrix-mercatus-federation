"""Sovereign Engine — unified governance control plane facade."""
from __future__ import annotations

import json
import uuid
from datetime import datetime, timezone
from typing import Any

from .agent_guard import AgentGuard
from .approval import ApprovalEngine
from .audit import AuditLog
from .capability import CapabilityEngine
from .charter import charter_diff, default_charter, detect_conflicts, simulate_rule, validate_charter
from .emergency import EmergencyEngine
from .errors import Forbidden, NotFound, ValidationError
from .evaluator import PolicyEngine
from .governance import GovernanceEngine
from .independence import IndependenceEngine
from .store import Store
from .treasury import Treasury


def _utcnow() -> str:
    return datetime.now(timezone.utc).isoformat()


class SovereignEngine:
    def __init__(self, store: Store, *, genesis_engine=None, identity_engine=None, vault_engine=None, pulse_engine=None):
        self.store = store
        self.genesis = genesis_engine
        self.identity = identity_engine
        self.vault = vault_engine
        self.pulse = pulse_engine
        self.audit = AuditLog(store)
        self.capabilities = CapabilityEngine(store)
        self.governance = GovernanceEngine(store)
        self.approvals = ApprovalEngine(store)
        self.treasury = Treasury(store)
        self.agents = AgentGuard(store)
        self.emergency = EmergencyEngine(store)
        self.independence = IndependenceEngine(store)
        self.policy = PolicyEngine(
            store,
            get_charter=self._published_charter_body,
            get_parent_charter=self._parent_charter_body,
            capability_check=self.capabilities.holder_allows,
            cache_ttl_seconds=2,
        )

    # ----- bootstrap / domain -----
    def bootstrap_domain(self, domain_id: str, owner_identity_id: str, *, mode: str = "owner", charter: dict | None = None) -> dict[str, Any]:
        gov = self.governance.set_mode(domain_id, mode, owner_identity_id)
        body = validate_charter(charter or default_charter(governance_mode=mode))
        body["governance_mode"] = mode
        ver = self._publish_charter_internal(domain_id, body, owner_identity_id, version=1)
        # root capability to owner
        cap = self.capabilities.grant(
            issuer_identity_id=owner_identity_id,
            holder_identity_id=owner_identity_id,
            domain_scope=domain_id,
            action_scope="*",
            delegable=True,
            max_delegation_depth=3,
        )
        acct = self.treasury.ensure_account(domain_id, "root", owner_identity_id=owner_identity_id)
        rq = body.get("resource_quota") or {}
        for rt, key in (
            ("pulse_messages_per_min", "pulse_messages_per_min"),
            ("pulse_connections", "pulse_connections"),
            ("pulse_queue_depth", "queue_depth"),
            ("storage_mb", "storage_mb"),
        ):
            self.treasury.allocate(acct, rt, float(rq.get(key, 0) or 0) or 10000)
        self.audit.append(
            actor_identity_id=owner_identity_id,
            domain_id=domain_id,
            action="domain.bootstrap",
            result="ok",
            target=domain_id,
            detail={"mode": mode, "charter_version": ver},
        )
        return {"governance": gov, "charter_version": ver, "root_capability": cap["grant_id"], "account_id": acct}

    def get_domain(self, domain_id: str) -> dict[str, Any]:
        gov = self.governance.get_domain(domain_id)
        ch = self.get_charter(domain_id)
        return {"domain_id": domain_id, "governance": gov, "charter": ch}

    # ----- charter -----
    def get_charter(self, domain_id: str) -> dict[str, Any]:
        row = self.store.fetchone(
            "SELECT * FROM charters WHERE domain_id=? AND status='published' ORDER BY version DESC LIMIT 1",
            (domain_id,),
        )
        if not row:
            raise NotFound("published charter not found", domain_id=domain_id)
        return {
            "domain_id": domain_id,
            "version": row["version"],
            "status": row["status"],
            "charter": json.loads(row["body_json"]),
            "published_at": row["published_at"],
            "created_by": row["created_by"],
        }

    def _published_charter_body(self, domain_id: str) -> dict[str, Any] | None:
        try:
            return self.get_charter(domain_id)["charter"]
        except NotFound:
            return None

    def _parent_charter_body(self, domain_id: str) -> dict[str, Any] | None:
        if not self.genesis:
            return None
        try:
            dom = self.genesis.get_domain(domain_id)
            parent_id = (dom.get("domain") or dom).get("parent_domain_id")
            if not parent_id:
                return None
            return self._published_charter_body(parent_id)
        except Exception:
            return None

    def validate_charter_body(self, domain_id: str, body: dict[str, Any]) -> dict[str, Any]:
        parent = self._parent_charter_body(domain_id)
        validated = validate_charter(body, parent=parent)
        conflicts = []
        try:
            old = self.get_charter(domain_id)["charter"]
            conflicts = detect_conflicts(old, validated)
        except NotFound:
            pass
        return {"ok": True, "charter": validated, "conflicts": conflicts}

    def propose_charter(self, actor: str, domain_id: str, body: dict[str, Any]) -> dict[str, Any]:
        self._require(actor, domain_id, "charter.propose")
        validated = self.validate_charter_body(domain_id, body)["charter"]
        version = self._next_charter_version(domain_id)
        self.store.execute(
            """INSERT INTO charters(domain_id, version, status, body_json, schema_version, created_by, created_at)
               VALUES (?,?,?,?,?,?,?)""",
            (domain_id, version, "draft", json.dumps(validated), validated["schema"], actor, _utcnow()),
        )
        prop = self.governance.create_proposal(
            domain_id=domain_id,
            proposer_identity_id=actor,
            proposal_type="charter.amend",
            title=f"Charter v{version}",
            body={"charter_version": version, "charter": validated},
            policy_version=version,
        )
        self.store.execute(
            "UPDATE charters SET status='proposed', proposal_id=? WHERE domain_id=? AND version=?",
            (prop["proposal_id"], domain_id, version),
        )
        self.audit.append(actor_identity_id=actor, domain_id=domain_id, action="charter.propose", result="ok", target=str(version))
        return {"version": version, "proposal": prop, "charter": validated}

    def publish_charter(self, actor: str, domain_id: str, version: int | None = None, approval_id: str | None = None) -> dict[str, Any]:
        decision = self._require(actor, domain_id, "charter.publish", approval_id=approval_id)
        if version is None:
            row = self.store.fetchone(
                "SELECT version FROM charters WHERE domain_id=? AND status='proposed' ORDER BY version DESC LIMIT 1",
                (domain_id,),
            )
            if not row:
                raise NotFound("no proposed charter")
            version = int(row["version"])
        row = self.store.fetchone("SELECT * FROM charters WHERE domain_id=? AND version=?", (domain_id, version))
        if not row:
            raise NotFound("charter version not found")
        body = validate_charter(json.loads(row["body_json"]), parent=self._parent_charter_body(domain_id))
        # mode change from council/hybrid to owner requires multiparty — already via proposal
        self.store.execute(
            "UPDATE charters SET status='published', published_at=?, body_json=? WHERE domain_id=? AND version=?",
            (_utcnow(), json.dumps(body), domain_id, version),
        )
        self.store.execute(
            """INSERT OR REPLACE INTO policy_versions(domain_id, version, charter_version, body_json, created_at)
               VALUES (?,?,?,?,?)""",
            (domain_id, version, version, json.dumps(body), _utcnow()),
        )
        # sync governance mode
        self.governance.set_mode(domain_id, body.get("governance_mode") or "owner", actor)
        self.policy.invalidate_cache(domain_id)
        self.audit.append(
            actor_identity_id=actor,
            domain_id=domain_id,
            action="charter.publish",
            result="ok",
            target=str(version),
            decision_id=decision.get("decision_id"),
            policy_version=version,
        )
        return {"domain_id": domain_id, "version": version, "charter": body}

    def _publish_charter_internal(self, domain_id: str, body: dict, actor: str, version: int) -> int:
        self.store.execute(
            """INSERT INTO charters(domain_id, version, status, body_json, schema_version, created_by, created_at, published_at)
               VALUES (?,?,?,?,?,?,?,?)""",
            (domain_id, version, "published", json.dumps(body), body["schema"], actor, _utcnow(), _utcnow()),
        )
        self.store.execute(
            """INSERT INTO policy_versions(domain_id, version, charter_version, body_json, created_at)
               VALUES (?,?,?,?,?)""",
            (domain_id, version, version, json.dumps(body), _utcnow()),
        )
        return version

    def _next_charter_version(self, domain_id: str) -> int:
        row = self.store.fetchone("SELECT MAX(version) AS m FROM charters WHERE domain_id=?", (domain_id,))
        return int(row["m"] or 0) + 1

    def compare_charters(self, domain_id: str, v1: int, v2: int) -> dict[str, Any]:
        a = self.store.fetchone("SELECT body_json FROM charters WHERE domain_id=? AND version=?", (domain_id, v1))
        b = self.store.fetchone("SELECT body_json FROM charters WHERE domain_id=? AND version=?", (domain_id, v2))
        if not a or not b:
            raise NotFound("charter version missing")
        return charter_diff(json.loads(a["body_json"]), json.loads(b["body_json"]))

    def rollback_charter(self, actor: str, domain_id: str, to_version: int) -> dict[str, Any]:
        self._require(actor, domain_id, "charter.publish")
        row = self.store.fetchone("SELECT * FROM charters WHERE domain_id=? AND version=?", (domain_id, to_version))
        if not row:
            raise NotFound("target version missing")
        body = json.loads(row["body_json"])
        # ensure invariants still enforced
        body = validate_charter(body, parent=self._parent_charter_body(domain_id))
        new_v = self._next_charter_version(domain_id)
        self.store.execute(
            """INSERT INTO charters(domain_id, version, status, body_json, schema_version, created_by, created_at, published_at)
               VALUES (?,?,?,?,?,?,?,?)""",
            (domain_id, new_v, "published", json.dumps(body), body["schema"], actor, _utcnow(), _utcnow()),
        )
        self.policy.invalidate_cache(domain_id)
        self.audit.append(actor_identity_id=actor, domain_id=domain_id, action="charter.rollback", result="ok", target=str(to_version))
        return {"rolled_back_to": to_version, "new_version": new_v}

    # ----- policy -----
    def evaluate(self, req: dict[str, Any]) -> dict[str, Any]:
        out = self.policy.evaluate(req)
        self.audit.append(
            actor_identity_id=req.get("subject_identity_id") or "unknown",
            domain_id=req.get("target_domain_id") or req.get("source_domain_id") or "unknown",
            action="policy.evaluate",
            result=out["decision"],
            decision_id=out["decision_id"],
            detail={"reason": out["reason_code"], "requested_action": req.get("requested_action")},
        )
        return out

    def simulate(self, req: dict[str, Any], *, viewer_domain: str | None = None) -> dict[str, Any]:
        # do not leak other domains' private charter details
        target = req.get("target_domain_id")
        if viewer_domain and target and viewer_domain != target:
            # only return decision without full charter
            out = self.policy.simulate(req)
            return {k: out[k] for k in ("decision", "reason_code", "decision_id", "matched_rules")}
        return self.policy.simulate(req)

    def _require(self, actor: str, domain_id: str, action: str, approval_id: str | None = None, **extra) -> dict[str, Any]:
        req = {
            "subject_identity_id": actor,
            "subject_type": extra.get("subject_type") or "human",
            "source_domain_id": domain_id,
            "target_domain_id": domain_id,
            "requested_action": action,
            "resource_id": extra.get("resource_id"),
            "resource_type": extra.get("resource_type"),
            "approval_context": {},
            "policy_version": extra.get("policy_version") or 1,
            "timestamp": _utcnow(),
        }
        if approval_id:
            # re-validate approval bound to this action
            params = extra.get("params") or {}
            self.approvals.assert_usable(
                approval_id,
                action=action,
                target=extra.get("target") or domain_id,
                params=params,
                policy_version=int(req["policy_version"]),
            )
            req["approval_context"] = {"approved": True, "approval_id": approval_id}
        out = self.policy.evaluate(req)
        if out["decision"] == "deny":
            raise Forbidden(out["reason_code"], decision_id=out["decision_id"])
        if out["decision"] == "require_approval" and not approval_id:
            raise Forbidden("require_approval", decision_id=out["decision_id"])
        return out

    # ----- fusion hooks -----
    def on_genesis_domain_created(self, domain_id: str, owner_identity_id: str, parent_domain_id: str | None = None) -> dict[str, Any]:
        mode = "owner"
        charter = default_charter()
        if parent_domain_id:
            parent = self._published_charter_body(parent_domain_id)
            if parent:
                charter = validate_charter(default_charter(), parent=parent)
                # child cannot exceed — already validated
                # recursive sovereignty: child owner gets domain.manage under parent-delegated bounds
        return self.bootstrap_domain(domain_id, owner_identity_id, mode=mode, charter=charter)

    def _domain_enrolled(self, domain_id: str) -> bool:
        row = self.store.fetchone("SELECT domain_id FROM domain_governance WHERE domain_id=?", (domain_id,))
        return bool(row)

    def assert_pulse_publish(self, actor_id: str, domain_id: str) -> dict[str, Any]:
        """Publish-time governance. Unenrolled domains keep Pulse-only authz (Phase 4 compat)."""
        self.emergency.expire_due()
        if not self._domain_enrolled(domain_id):
            return {"decision": "allow", "reason_code": "domain_not_enrolled_pulse_only"}
        m = self.agents.get_active(actor_id, domain_id)
        if m:
            self.agents.assert_allowed(actor_id, domain_id, "pulse.publish")
        return self._require(actor_id, domain_id, "pulse.publish")

    def assert_pulse_subscribe(self, actor_id: str, domain_id: str) -> dict[str, Any]:
        if not self._domain_enrolled(domain_id):
            return {"decision": "allow", "reason_code": "domain_not_enrolled_pulse_only"}
        return self._require(actor_id, domain_id, "pulse.subscribe")

    def fuse_pulse_quota(self, domain_id: str) -> dict[str, Any]:
        """Return fused pulse quota for resource_guard (honest fused types only)."""
        try:
            info = self.treasury.inspect_domain(domain_id)
        except Exception:
            return {}
        out = {}
        for acct in info.get("accounts") or []:
            for a in acct.get("allocations") or []:
                if a.get("metering_status") == "fused":
                    out[a["resource_type"]] = {
                        "hard_limit": a["hard_limit"],
                        "used": a["used"],
                        "reserved": a["reserved"],
                    }
        return out

    def health(self) -> dict[str, Any]:
        return {
            "ok": True,
            "module": "sovereign",
            "version": "0.1.0",
            "policy_unavailable": self.policy.is_unavailable(),
            "hardware_hsm": False,
            "audit_status": "not_performed",
            "production_clearance": False,
        }
