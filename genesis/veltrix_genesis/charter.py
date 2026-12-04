"""Genesis Charter 0.1 — machine-readable domain autonomy rules."""
from __future__ import annotations

from copy import deepcopy
from typing import Any

from .errors import ValidationError

CHARTER_SPEC = "0.1"

DEFAULT_CHARTER: dict[str, Any] = {
    "spec": CHARTER_SPEC,
    "allow_create_children": True,
    "allow_redelegate": True,
    "allow_external_communication": False,  # Treaty Phase 6
    "allow_cross_domain_access": False,
    "allow_ai_nodes": True,  # membership flag only; Identity Phase 2
    "allow_device_nodes": True,
    "allow_domain_migration": True,
    "allow_third_party_admin": False,
    "require_approval_for_sensitive_ops": True,
    "max_children": 100,
    "max_depth": 8,
    "resource_quota": {
        "max_domains_total": 1000,
        "max_storage_mb": 0,  # 0 = unset; Vault Phase 3
        "max_identities": 0,  # Identity Phase 2
    },
    "data_retention": {"audit_days": 365, "deleted_tombstone_days": 30},
    "policy_version": 1,
    "unimplemented": {
        "e2e_encryption": True,
        "identity_crypto": True,
        "public_dns": True,
        "mail_mx": True,
        "cross_instance_federation": True,
    },
}


def default_charter(**overrides: Any) -> dict[str, Any]:
    c = deepcopy(DEFAULT_CHARTER)
    for k, v in overrides.items():
        if k == "resource_quota" and isinstance(v, dict):
            c["resource_quota"].update(v)
        else:
            c[k] = v
    return c


def validate_charter(body: dict[str, Any], parent_bounds: dict[str, Any] | None = None) -> dict[str, Any]:
    if not isinstance(body, dict):
        raise ValidationError("charter must be an object")
    c = default_charter()
    c.update(body)
    c["spec"] = CHARTER_SPEC
    if c.get("max_children", 0) < 0 or c.get("max_depth", 0) < 0:
        raise ValidationError("max_children/max_depth must be >= 0")
    rq = c.get("resource_quota") or {}
    if not isinstance(rq, dict):
        raise ValidationError("resource_quota must be object")
    c["resource_quota"] = {**DEFAULT_CHARTER["resource_quota"], **rq}

    if parent_bounds:
        # Child charter cannot exceed parent resource/security envelope.
        pmax_c = int(parent_bounds.get("max_children", 10**9))
        pmax_d = int(parent_bounds.get("max_depth", 10**9))
        if int(c["max_children"]) > pmax_c:
            raise ValidationError(
                "charter max_children exceeds parent bound",
                child=c["max_children"],
                parent=pmax_c,
            )
        if int(c["max_depth"]) > pmax_d:
            raise ValidationError(
                "charter max_depth exceeds parent bound",
                child=c["max_depth"],
                parent=pmax_d,
            )
        prq = parent_bounds.get("resource_quota") or {}
        for key in ("max_domains_total", "max_storage_mb", "max_identities"):
            pv = int(prq.get(key, 0) or 0)
            cv = int(c["resource_quota"].get(key, 0) or 0)
            if pv > 0 and cv > pv:
                raise ValidationError(
                    f"charter resource_quota.{key} exceeds parent",
                    child=cv,
                    parent=pv,
                )
        for flag in (
            "allow_external_communication",
            "allow_cross_domain_access",
            "allow_third_party_admin",
        ):
            if c.get(flag) and not parent_bounds.get(flag):
                raise ValidationError(f"charter {flag} not permitted by parent")
    return c


def charter_conflict(old: dict[str, Any], new: dict[str, Any]) -> list[str]:
    """Detect risky flips (informational)."""
    issues = []
    if old.get("allow_create_children") and not new.get("allow_create_children"):
        issues.append("disabling child creation")
    if old.get("allow_redelegate") and not new.get("allow_redelegate"):
        issues.append("disabling redelegation")
    return issues
