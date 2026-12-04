from __future__ import annotations

from typing import Any


def openapi_spec() -> dict[str, Any]:
    return {
        "openapi": "3.0.3",
        "info": {
            "title": "Veltrix Pulse API",
            "version": "0.1.0",
            "description": "Realtime communication data plane. Ciphertext envelopes only.",
        },
        "paths": {
            "/v1/pulse/health": {"get": {"summary": "Pulse health"}},
            "/v1/pulse/messages": {"post": {"summary": "Publish ciphertext envelope"}},
            "/v1/pulse/messages/{id}/status": {"get": {"summary": "Delivery status"}},
            "/v1/pulse/messages/{id}/ack": {"post": {"summary": "Recipient ack"}},
            "/v1/pulse/inbox": {"get": {"summary": "Offline/pending ciphertext inbox"}},
            "/v1/pulse/sessions": {"post": {"summary": "Open session"}},
            "/v1/pulse/sessions/{id}/close": {"post": {"summary": "Close session"}},
            "/v1/pulse/subscriptions": {"post": {"summary": "Create subscription"}},
            "/v1/pulse/subscriptions/{id}": {"delete": {"summary": "Delete subscription"}},
            "/v1/pulse/presence": {"get": {"summary": "Domain presence"}},
            "/v1/pulse/queues": {"get": {"summary": "Queue depth"}},
            "/v1/pulse/metrics": {"get": {"summary": "Metrics snapshot"}},
            "/v1/pulse/audit": {"get": {"summary": "Audit events"}},
        },
    }
