from __future__ import annotations

from typing import Any


class StreamPolicy:
    """Retention / backpressure policy for Pulse Stream channel."""

    def __init__(
        self,
        *,
        max_bytes: int = 64 * 1024 * 1024,
        max_msgs: int = 100_000,
        max_age_s: int = 7 * 24 * 3600,
        rate_limit_per_sec: int = 500,
    ):
        self.max_bytes = max_bytes
        self.max_msgs = max_msgs
        self.max_age_s = max_age_s
        self.rate_limit_per_sec = rate_limit_per_sec

    def as_dict(self) -> dict[str, Any]:
        return {
            "max_bytes": self.max_bytes,
            "max_msgs": self.max_msgs,
            "max_age_s": self.max_age_s,
            "rate_limit_per_sec": self.rate_limit_per_sec,
            "backpressure": True,
            "reconnect_resume": True,
        }
