"""Domain Independence 0.1 — governance-level plan (full DNS/migration later)."""
from __future__ import annotations

import json
import uuid
from datetime import datetime, timezone
from typing import Any

from .errors import ValidationError
from .store import Store


def _utcnow() -> str:
    return datetime.now(timezone.utc).isoformat()


class IndependenceEngine:
    def __init__(self, store: Store):
        self.store = store

    def plan(self, domain_id: str, mode: str, requester_identity_id: str, context: dict[str, Any] | None = None) -> dict[str, Any]:
        if mode not in ("fork", "migration", "independence"):
            raise ValidationError("mode must be fork|migration|independence")
        ctx = context or {}
        plan = {
            "mode": mode,
            "domain_id": domain_id,
            "eligibility": {"has_owner": True, "notes": "governance-level only"},
            "authorization_analysis": {"severs_parent_governance": mode == "independence"},
            "subdomain_impact": ctx.get("subdomains", []),
            "data_migration_scope": "metadata_and_config_export_only",
            "identity_migration_impact": "no_active_private_key_duplication",
            "key_migration_impact": "sovereign_modes_retain_endpoint_keys",
            "pulse_queue_impact": "requires_new_broker_binding_for_true_independence",
            "resource_settlement": "release_parent_allocations_after_cutover",
            "new_root_binding": {"requires_own_dns": True, "dns_not_guaranteed": True},
            "rollback_plan": "keep_request_status=planned until cutover commit",
            "phase_limits": "full cross-server federation migration deferred to Phase 6/7",
            "forbids": [
                "copy_active_private_keys",
                "transfer_third_party_data_without_auth",
                "unilateral_dns_retention",
            ],
        }
        if mode == "fork":
            plan["new_domain_id_required"] = True
            plan["keep_original_domain_id"] = False
        elif mode == "migration":
            plan["new_domain_id_required"] = False
            plan["keep_original_domain_id"] = True
        else:
            plan["new_domain_id_required"] = False
            plan["keep_original_domain_id"] = True
            plan["sever_governance_dependency"] = True
        rid = f"indep-{uuid.uuid4()}"
        self.store.execute(
            """INSERT INTO independence_requests(request_id, domain_id, requester_identity_id, mode, plan_json, status, created_at)
               VALUES (?,?,?,?,?,?,?)""",
            (rid, domain_id, requester_identity_id, mode, json.dumps(plan), "planned", _utcnow()),
        )
        return {"request_id": rid, "status": "planned", "plan": plan}
