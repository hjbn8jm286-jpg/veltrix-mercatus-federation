from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from . import GOVERNANCE_MODES


@dataclass(frozen=True)
class GovernancePolicy:
    governance_mode: str
    central_server_can_decrypt: bool
    managed_crypto_allowed: bool
    local_endpoint_required: bool
    server_group_state_allowed: bool


def default_policy(governance_mode: str) -> GovernancePolicy:
    if governance_mode not in GOVERNANCE_MODES:
        raise ValueError(f"invalid governance_mode: {governance_mode}")
    if governance_mode == "personal":
        return GovernancePolicy(governance_mode, False, False, True, False)
    if governance_mode == "managed":
        return GovernancePolicy(governance_mode, True, True, False, True)
    if governance_mode == "enterprise":
        return GovernancePolicy(governance_mode, True, True, False, True)
    return GovernancePolicy(governance_mode, False, False, True, False)


def validate_policy_snapshot(raw: dict[str, Any]) -> GovernancePolicy:
    mode = str(raw.get("governance_mode") or "")
    base = default_policy(mode)
    if mode in ("personal", "sovereign"):
        if raw.get("central_server_can_decrypt") or raw.get("server_group_state_allowed"):
            raise ValueError("personal/sovereign mode cannot grant server decrypt or MLS state custody")
    return GovernancePolicy(
        governance_mode=mode,
        central_server_can_decrypt=bool(raw.get("central_server_can_decrypt", base.central_server_can_decrypt)),
        managed_crypto_allowed=bool(raw.get("managed_crypto_allowed", base.managed_crypto_allowed)),
        local_endpoint_required=bool(raw.get("local_endpoint_required", base.local_endpoint_required)),
        server_group_state_allowed=bool(raw.get("server_group_state_allowed", base.server_group_state_allowed)),
    )
