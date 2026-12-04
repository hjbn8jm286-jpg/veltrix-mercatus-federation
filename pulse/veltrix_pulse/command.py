from __future__ import annotations

from typing import Any

from . import AGENT_MESSAGE_TYPES

# Structured task transport only — never executes system commands.


def validate_command_payload(meta: dict[str, Any]) -> dict[str, Any]:
    msg_type = str(meta.get("message_type") or "")
    if msg_type and msg_type not in AGENT_MESSAGE_TYPES and not msg_type.startswith("command."):
        # Allow custom command.* types that are transport-only.
        if not msg_type.startswith("task.") and not msg_type.startswith("approval."):
            pass
    out = {
        "task_id": meta.get("task_id"),
        "initiator_id": meta.get("initiator_id"),
        "assigned_agent_id": meta.get("assigned_agent_id"),
        "correlation_id": meta.get("correlation_id"),
        "deadline": meta.get("deadline"),
        "authorization_scope": meta.get("authorization_scope"),
        "budget_limit": meta.get("budget_limit"),
        "execution_status": meta.get("execution_status") or "recorded",
        "max_hops": int(meta.get("max_hops") or 8),
        "hop_count": int(meta.get("hop_count") or 0),
    }
    if out["hop_count"] >= out["max_hops"]:
        raise ValueError("max message hops exceeded")
    # Receiving a command message ≠ authorization to execute.
    out["auto_execute"] = False
    out["system_command_execution"] = False
    return out
