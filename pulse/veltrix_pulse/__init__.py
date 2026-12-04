"""Veltrix Federation Pulse 0.1.0 — realtime communication data plane."""

__version__ = "0.1.1"
SCHEMA_VERSION = "1.0.0"
PROTOCOL_VERSION = "vf-pulse/0.1"

CHANNELS = ("fast", "reliable", "group", "command", "stream", "event")
DELIVERY_STATES = (
    "accepted",
    "persisted",
    "delivered",
    "acknowledged",
    "processed",
    "expired",
    "failed",
)
PRESENCE_STATES = ("online", "offline", "idle", "busy", "degraded", "suspended", "unknown")
MAX_MESSAGE_BYTES = 1024 * 1024  # 1 MiB hard cap on realtime broker path
MAX_FAST_BYTES = 64 * 1024
AGENT_MESSAGE_TYPES = (
    "task.request",
    "task.accepted",
    "task.rejected",
    "task.progress",
    "task.result",
    "task.failed",
    "task.cancel",
    "resource.request",
    "approval.request",
    "approval.result",
    "agent.status",
)
