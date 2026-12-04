"""HTTP routing helpers for /v1/genesis/*."""
from __future__ import annotations

import json
import re
from typing import Any, Callable
from urllib.parse import parse_qs, urlparse

from .auth import AuthRegistry, Principal
from .engine import GenesisEngine
from .errors import GenesisError, Unauthorized, ValidationError

Handler = Callable[[Principal, dict[str, str], Any], dict[str, Any]]


class GenesisAPI:
    def __init__(self, engine: GenesisEngine, auth: AuthRegistry):
        self.engine = engine
        self.auth = auth

    def handle(
        self,
        method: str,
        path: str,
        headers: dict[str, str],
        body: bytes,
        query: str = "",
    ) -> tuple[int, dict[str, Any]]:
        try:
            principal = self.auth.authenticate(headers.get("Authorization") or headers.get("authorization"))
            payload = {}
            if body:
                try:
                    payload = json.loads(body.decode("utf-8"))
                except json.JSONDecodeError as e:
                    raise ValidationError("invalid JSON body", detail=str(e)) from e
            qs = parse_qs(query)
            return 200, self._dispatch(method.upper(), path, principal, payload, qs)
        except GenesisError as e:
            return e.http_status, e.to_dict()

    def _dispatch(
        self,
        method: str,
        path: str,
        principal: Principal,
        payload: dict,
        qs: dict,
    ) -> dict[str, Any]:
        # OpenAPI
        if method == "GET" and path in ("/v1/genesis/openapi.json", "/v1/openapi.json"):
            from .openapi import OPENAPI

            return OPENAPI

        if method == "POST" and path == "/v1/genesis/roots":
            display_name = str(payload.get("display_name") or "").strip()
            if not display_name:
                raise ValidationError("display_name required")
            d = self.engine.create_root(
                principal,
                display_name=display_name,
                domain_label=str(payload.get("domain_label") or ""),
                sovereignty_level=str(payload.get("sovereignty_level") or "independent"),
                resource_quota=payload.get("resource_quota"),
                charter=payload.get("charter"),
                idempotency_key=payload.get("idempotency_key"),
                deployment_mode=str(payload.get("deployment_mode") or "local_sqlite"),
            )
            return {"ok": True, "domain": d}

        if method == "POST" and path == "/v1/genesis/domains":
            parent = payload.get("parent_domain_id")
            if not parent:
                raise ValidationError("parent_domain_id required")
            display_name = str(payload.get("display_name") or "").strip()
            if not display_name:
                raise ValidationError("display_name required")
            d = self.engine.create_domain(
                principal,
                parent_domain_id=str(parent),
                display_name=display_name,
                domain_label=str(payload.get("domain_label") or ""),
                sovereignty_level=str(payload.get("sovereignty_level") or "autonomous"),
                domain_type=str(payload.get("domain_type") or "organizational"),
                charter=payload.get("charter"),
                idempotency_key=payload.get("idempotency_key"),
            )
            return {"ok": True, "domain": d}

        if method == "GET" and path == "/v1/genesis/domains":
            domains = self.engine.list_domains_visible(principal)
            return {"ok": True, "domains": domains, "count": len(domains)}

        m = re.fullmatch(r"/v1/genesis/domains/([^/]+)", path)
        if m:
            did = m.group(1)
            if method == "GET":
                self.engine.require_permission(principal, did, "domain.read")
                return {"ok": True, "domain": self.engine.get_domain(did)}
            if method == "PATCH":
                return {"ok": True, "domain": self.engine.update_domain(principal, did, payload)}

        m = re.fullmatch(r"/v1/genesis/domains/([^/]+)/children", path)
        if m and method == "GET":
            return {"ok": True, "children": self.engine.children(principal, m.group(1))}

        m = re.fullmatch(r"/v1/genesis/domains/([^/]+)/tree", path)
        if m and method == "GET":
            return {"ok": True, "tree": self.engine.tree(principal, m.group(1))}

        m = re.fullmatch(r"/v1/genesis/domains/([^/]+)/delegate", path)
        if m and method == "POST":
            return {
                "ok": True,
                "delegation": self.engine.delegate(
                    principal,
                    m.group(1),
                    grantee_id=str(payload.get("grantee_id") or ""),
                    permissions=list(payload.get("permissions") or []),
                    max_depth=payload.get("max_depth"),
                    max_children=payload.get("max_children"),
                    resource_quota=payload.get("resource_quota"),
                    allow_redelegate=bool(payload.get("allow_redelegate", False)),
                    valid_until=payload.get("valid_until"),
                ),
            }

        m = re.fullmatch(r"/v1/genesis/domains/([^/]+)/revoke", path)
        if m and method == "POST":
            return {
                "ok": True,
                **self.engine.revoke(
                    principal, m.group(1), str(payload.get("delegation_id") or "")
                ),
            }

        m = re.fullmatch(r"/v1/genesis/domains/([^/]+)/charter", path)
        if m:
            did = m.group(1)
            if method == "GET":
                self.engine.require_permission(principal, did, "domain.read")
                return {"ok": True, **self.engine.get_charter(did)}
            if method == "PUT":
                return {
                    "ok": True,
                    **self.engine.put_charter(
                        principal, did, payload.get("charter") or payload
                    ),
                }

        m = re.fullmatch(r"/v1/genesis/domains/([^/]+)/suspend", path)
        if m and method == "POST":
            return {"ok": True, "domain": self.engine.suspend(principal, m.group(1))}

        m = re.fullmatch(r"/v1/genesis/domains/([^/]+)/reactivate", path)
        if m and method == "POST":
            return {"ok": True, "domain": self.engine.reactivate(principal, m.group(1))}

        m = re.fullmatch(r"/v1/genesis/domains/([^/]+)/archive", path)
        if m and method == "POST":
            return {"ok": True, "domain": self.engine.archive(principal, m.group(1))}

        m = re.fullmatch(r"/v1/genesis/domains/([^/]+)/export", path)
        if m and method == "POST":
            return {"ok": True, "export": self.engine.export_domain(principal, m.group(1))}

        m = re.fullmatch(r"/v1/genesis/domains/([^/]+)/migration/plan", path)
        if m and method == "POST":
            return {"ok": True, "plan": self.engine.migration_plan(principal, m.group(1))}

        m = re.fullmatch(r"/v1/genesis/domains/([^/]+)/fork", path)
        if m and method == "POST":
            return {
                "ok": True,
                **self.engine.fork(
                    principal, m.group(1), new_label=payload.get("domain_label")
                ),
            }

        m = re.fullmatch(r"/v1/genesis/domains/([^/]+)/audit", path)
        if m and method == "GET":
            did = m.group(1)
            self.engine.require_permission(principal, did, "domain.read")
            limit = int((qs.get("limit") or ["100"])[0])
            return {"ok": True, "events": self.engine.audit.list_for_domain(did, limit=limit)}

        m = re.fullmatch(r"/v1/genesis/import/validate", path)
        if m and method == "POST":
            return {"ok": True, **self.engine.validate_import(payload.get("export") or payload)}

        raise GenesisError("not_found", f"no route {method} {path}", http_status=404)
