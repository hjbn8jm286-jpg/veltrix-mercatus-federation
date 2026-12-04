from __future__ import annotations

"""Transport helpers. WebSocket realtime entry is mounted by the HTTP server.

Pulse never falls back to plaintext when sidecar/crypto fails.
"""

from typing import Any


class TransportPolicy:
    require_tls_for_remote = True
    allow_plaintext_fallback = False
    websocket_path = "/v1/pulse/ws"
    websocket_implemented = True

    @staticmethod
    def describe() -> dict[str, Any]:
        return {
            "websocket_path": TransportPolicy.websocket_path,
            "websocket_implemented": True,
            "allow_plaintext_fallback": False,
            "require_ciphertext_envelope": True,
            "broker_holds_user_keys": False,
            "auth": "bearer_query_or_header",
            "heartbeat": "ping/pong + app ping",
            "offline_resume": True,
            "backpressure": True,
        }
