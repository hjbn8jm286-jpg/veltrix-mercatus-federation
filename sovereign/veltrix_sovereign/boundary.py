"""Three-layer governance boundaries."""
from __future__ import annotations

from typing import Any

from .charter import PROTOCOL_INVARIANTS


LAYER1 = "protocol_safety_invariants"
LAYER2 = "delegated_constraints"
LAYER3 = "local_sovereign_policy"


def evaluate_layers(
    *,
    action: str,
    charter: dict[str, Any] | None,
    parent_charter: dict[str, Any] | None,
    capability_allows: bool,
) -> dict[str, Any]:
    """Return deny if any layer blocks; else allow candidate."""
    applicable = []

    # Layer 1 — never overridable
    applicable.append(LAYER1)
    inv = (charter or {}).get("protocol_invariants") or PROTOCOL_INVARIANTS
    if action in ("vault.decrypt_e2e", "pulse.server_decrypt", "capability.amplify"):
        return {
            "decision": "deny",
            "reason_code": "layer1_protocol_invariant",
            "applicable_constraints": applicable,
        }
    if action == "agent.self_approve" and inv.get("forbid_agent_self_approval"):
        return {
            "decision": "deny",
            "reason_code": "layer1_agent_self_approval",
            "applicable_constraints": applicable,
        }
    if action == "agent.self_elevate" and inv.get("forbid_agent_self_elevate", True):
        return {
            "decision": "deny",
            "reason_code": "layer1_agent_self_elevate",
            "applicable_constraints": applicable,
        }

    # Layer 2 — parent/delegated
    if parent_charter is not None:
        applicable.append(LAYER2)
        if action.startswith("domain.create") and not parent_charter.get("allow_create_children", True):
            return {
                "decision": "deny",
                "reason_code": "layer2_parent_forbid_children",
                "applicable_constraints": applicable,
            }
        if action.startswith("pulse.") and parent_charter.get("communication_access", {}).get("cross_domain_default") == "deny":
            # cross-domain pulse checked elsewhere when domains differ
            pass

    # Layer 3 — local
    applicable.append(LAYER3)
    if charter:
        if action.startswith("domain.create") and not charter.get("allow_create_children", True):
            return {
                "decision": "deny",
                "reason_code": "layer3_local_forbid_children",
                "applicable_constraints": applicable,
            }
        if action in ("charter.publish", "charter.approve") and charter.get("charter_amendment", {}).get("require_proposal"):
            # may require approval path — signal continue with note
            pass

    if not capability_allows and action not in ("policy.evaluate", "sovereign.health"):
        return {
            "decision": "deny",
            "reason_code": "no_capability",
            "applicable_constraints": applicable,
        }

    return {
        "decision": "allow",
        "reason_code": "layers_pass",
        "applicable_constraints": applicable,
    }
