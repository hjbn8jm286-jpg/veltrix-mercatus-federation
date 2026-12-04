"""Sovereign Charter 0.1 — executable governance rules (extends Genesis charter)."""
from __future__ import annotations

import copy
import json
from typing import Any

from .errors import ValidationError

CHARTER_SCHEMA = "sovereign-charter/0.1"

PROTOCOL_INVARIANTS = {
    "forbid_central_decrypt_backdoor": True,
    "forbid_plaintext_pulse_fallback": True,
    "forbid_capability_amplification": True,
    "forbid_agent_self_approval": True,
    "forbid_agent_self_mandate_edit": True,
    "default_deny_unspecified": True,
    "require_identity_bound_governance": True,
}

DEFAULT_CHARTER: dict[str, Any] = {
    "schema": CHARTER_SCHEMA,
    "governance_mode": "owner",  # owner|administrative|council|hybrid
    "member_admission": {"require_invite": True, "auto_accept": False},
    "admin_appointment": {"require_approval": True, "min_approvers": 1},
    "child_domain_creation": {"allowed": True, "max_depth": 8, "max_children": 100},
    "redelegation": {"allowed": True, "max_depth": 3},
    "communication_access": {"cross_domain_default": "deny", "require_capability": True},
    "data_egress": {
        "default_class": "INTERNAL",
        "rules": {
            "PUBLIC": {"cross_domain": True, "ai": True, "external_model": False},
            "INTERNAL": {"cross_domain": False, "ai": True, "external_model": False},
            "CONFIDENTIAL": {"cross_domain": False, "ai": False, "external_model": False, "require_approval": True},
            "RESTRICTED": {"cross_domain": False, "ai": False, "external_model": False, "forbid_egress": True},
        },
    },
    "key_governance": {
        "vault_policy_change_requires_approval": True,
        "custody_mode_change_requires_approval": True,
        "admins_cannot_decrypt_e2e": True,
    },
    "ai_behavior": {
        "agents_require_mandate": True,
        "max_subagents": 2,
        "max_delegation_depth": 1,
        "forbid_self_elevate": True,
    },
    "resource_allocation": {
        "hard_deny_over_quota": True,
        "fuse_pulse_quotas": True,
    },
    "sensitive_ops_approval": {
        "required": True,
        "m_of_n": {"m": 1, "n": 1},
        "humans_only": True,
    },
    "charter_amendment": {
        "require_proposal": True,
        "quorum": 1,
        "threshold": 1.0,
        "cannot_disable_protocol_invariants": True,
    },
    "emergency": {
        "allowed": True,
        "max_duration_seconds": 86400,
        "auto_expire": True,
        "cannot_grant_decrypt": True,
    },
    "independence": {"allowed": True, "require_approval": True},
    "federation": {"propose_only": True},  # Phase 6
    "protocol_invariants": copy.deepcopy(PROTOCOL_INVARIANTS),
    # Genesis-compatible flags (kept for fusion)
    "allow_create_children": True,
    "allow_redelegate": True,
    "allow_external_communication": False,
    "allow_cross_domain_access": False,
    "require_approval_for_sensitive_ops": True,
    "max_children": 100,
    "max_depth": 8,
    "resource_quota": {
        "max_domains_total": 1000,
        "pulse_messages_per_min": 10000,
        "pulse_connections": 1000,
        "queue_depth": 100000,
        "storage_mb": 1024,
        "ai_token_budget": 0,  # Phase 9 metering — not enforced as real provider yet
        "ai_token_budget_status": "interface_reserved",
    },
}


def default_charter(**overrides: Any) -> dict[str, Any]:
    c = copy.deepcopy(DEFAULT_CHARTER)
    for k, v in overrides.items():
        if isinstance(v, dict) and isinstance(c.get(k), dict):
            c[k] = {**c[k], **v}
        else:
            c[k] = v
    return c


def validate_charter(body: dict[str, Any], *, parent: dict[str, Any] | None = None) -> dict[str, Any]:
    if not isinstance(body, dict):
        raise ValidationError("charter must be object")
    c = default_charter()
    # deep-ish merge top-level
    for k, v in body.items():
        if isinstance(v, dict) and isinstance(c.get(k), dict):
            merged = {**c[k], **v}
            c[k] = merged
        else:
            c[k] = v
    c["schema"] = CHARTER_SCHEMA
    # Force protocol invariants — cannot be turned off by local charter
    for k, v in PROTOCOL_INVARIANTS.items():
        if c.get("protocol_invariants", {}).get(k) is False and v is True:
            raise ValidationError(f"cannot disable protocol invariant: {k}")
    c["protocol_invariants"] = copy.deepcopy(PROTOCOL_INVARIANTS)

    mode = c.get("governance_mode")
    if mode not in ("owner", "administrative", "council", "hybrid"):
        raise ValidationError("invalid governance_mode")

    if parent:
        if int(c.get("max_depth", 0)) > int(parent.get("max_depth", 10**9)):
            raise ValidationError("max_depth exceeds parent delegated constraint")
        if int(c.get("max_children", 0)) > int(parent.get("max_children", 10**9)):
            raise ValidationError("max_children exceeds parent")
        for flag in ("allow_external_communication", "allow_cross_domain_access"):
            if c.get(flag) and not parent.get(flag):
                raise ValidationError(f"{flag} blocked by delegated constraint")
        prq = parent.get("resource_quota") or {}
        crq = c.get("resource_quota") or {}
        for key in ("pulse_messages_per_min", "pulse_connections", "queue_depth", "storage_mb", "max_domains_total"):
            pv = int(prq.get(key, 0) or 0)
            cv = int(crq.get(key, 0) or 0)
            if pv > 0 and cv > pv:
                raise ValidationError(f"resource_quota.{key} exceeds parent")
    return c


def detect_conflicts(old: dict[str, Any], new: dict[str, Any]) -> list[str]:
    issues = []
    if old.get("governance_mode") != new.get("governance_mode"):
        if old.get("governance_mode") in ("council", "hybrid") and new.get("governance_mode") == "owner":
            issues.append("downgrade_from_multiparty_to_owner")
    if old.get("allow_create_children") and not new.get("allow_create_children"):
        issues.append("disable_child_creation")
    return issues


def charter_diff(a: dict[str, Any], b: dict[str, Any]) -> dict[str, Any]:
    return {"from": a, "to": b, "conflicts": detect_conflicts(a, b)}


def simulate_rule(charter: dict[str, Any], action: str, context: dict[str, Any]) -> dict[str, Any]:
    """Lightweight preflight against charter (not full capability check)."""
    matched = []
    if action.startswith("domain.create"):
        if not charter.get("allow_create_children", True):
            return {"decision": "deny", "reason_code": "charter_forbid_children", "matched_rules": ["child_domain_creation"]}
        matched.append("child_domain_creation.allowed")
    if action.startswith("agent.") and charter.get("ai_behavior", {}).get("agents_require_mandate"):
        matched.append("ai_behavior.agents_require_mandate")
    if action == "vault.decrypt_e2e":
        return {"decision": "deny", "reason_code": "protocol_forbid_admin_decrypt", "matched_rules": ["key_governance.admins_cannot_decrypt_e2e"]}
    return {"decision": "continue", "reason_code": "charter_ok", "matched_rules": matched}
