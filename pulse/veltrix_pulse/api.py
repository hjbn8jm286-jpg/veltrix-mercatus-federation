from __future__ import annotations

import json
import re
from typing import Any, Callable
from urllib.parse import parse_qs

from .engine import PulseEngine, PulseError


class PulseAPI:
    def __init__(self, engine: PulseEngine, *, resolve_actor: Callable[[dict[str, str]], str] | None = None):
        self.engine = engine
        self.resolve_actor = resolve_actor or _default_actor

    def handle(self, method: str, path: str, headers: dict[str, str], body: dict[str, Any] | bytes, query: str = "") -> tuple[int, dict[str, Any]]:
        try:
            if isinstance(body, (bytes, bytearray)):
                payload = json.loads(body.decode("utf-8")) if body else {}
            else:
                payload = body or {}
        except json.JSONDecodeError as e:
            return 400, {"ok": False, "error": "invalid_json", "message": str(e)}
        qs = parse_qs(query or "")
        try:
            return self._route(method, path, headers, payload, qs)
        except PulseError as e:
            return e.http, {"ok": False, "error": e.code, "message": e.message}
        except KeyError as e:
            return 404, {"ok": False, "error": "not_found", "message": str(e)}
        except PermissionError as e:
            return 403, {"ok": False, "error": "forbidden", "message": str(e)}
        except Exception as e:
            return 500, {"ok": False, "error": "internal", "message": str(e)}

    def _route(self, method: str, path: str, headers: dict[str, str], body: dict[str, Any], qs: dict) -> tuple[int, dict[str, Any]]:
        if method == "GET" and path == "/v1/pulse/health":
            return 200, {"ok": True, **self.engine.health()}

        if method == "GET" and path == "/v1/pulse/openapi.json":
            from .openapi import openapi_spec

            return 200, openapi_spec()

        try:
            actor = self.resolve_actor(headers)
        except Exception as e:
            return 401, {"ok": False, "error": "unauthorized", "message": str(e)}
        if not actor:
            return 401, {"ok": False, "error": "unauthorized"}

        if method == "GET" and path == "/v1/pulse/metrics":
            return 200, {"ok": True, "metrics": self.engine.metrics_snapshot()}

        if method == "GET" and path == "/v1/pulse/audit":
            limit = int((qs.get("limit") or ["100"])[0])
            return 200, {"ok": True, "events": self.engine.audit_list(actor, limit=limit)}

        if method == "POST" and path == "/v1/pulse/messages":
            if "sender_identity_id" not in body:
                body["sender_identity_id"] = actor
            out = self.engine.publish(actor, body)
            return 201, out

        m = re.fullmatch(r"/v1/pulse/messages/([^/]+)/status", path)
        if method == "GET" and m:
            return 200, {"ok": True, "status": self.engine.message_status(actor, m.group(1))}

        m = re.fullmatch(r"/v1/pulse/messages/([^/]+)/ack", path)
        if method == "POST" and m:
            level = body.get("level") or "acknowledged"
            return 200, {"ok": True, "status": self.engine.ack(actor, m.group(1), level=level)}

        if method == "GET" and path == "/v1/pulse/inbox":
            limit = int((qs.get("limit") or ["100"])[0])
            return 200, {"ok": True, "messages": self.engine.inbox(actor, limit=limit)}

        if method == "POST" and path == "/v1/pulse/sessions":
            return 201, {"ok": True, "session": self.engine.open_session(actor, body)}

        m = re.fullmatch(r"/v1/pulse/sessions/([^/]+)/close", path)
        if method == "POST" and m:
            return 200, {"ok": True, "session": self.engine.close_session(actor, m.group(1))}

        if method == "POST" and path == "/v1/pulse/subscriptions":
            return 201, {"ok": True, "subscription": self.engine.subscribe(actor, body)}

        m = re.fullmatch(r"/v1/pulse/subscriptions/([^/]+)", path)
        if method == "DELETE" and m:
            self.engine.unsubscribe(actor, m.group(1))
            return 200, {"ok": True}

        if method == "GET" and path == "/v1/pulse/presence":
            domain_id = (qs.get("domain_id") or [""])[0]
            if not domain_id:
                return 400, {"ok": False, "error": "domain_id required"}
            return 200, {"ok": True, "presence": self.engine.presence_list(actor, domain_id)}

        if method == "GET" and path == "/v1/pulse/queues":
            return 200, {"ok": True, "queues": self.engine.queues(actor)}

        return 404, {"ok": False, "error": "not_found", "path": path}


def _default_actor(headers: dict[str, str]) -> str:
    auth = headers.get("Authorization") or headers.get("authorization") or ""
    if auth.lower().startswith("bearer "):
        return auth[7:].strip()
    return headers.get("X-Veltrix-Actor") or headers.get("x-veltrix-actor") or ""
