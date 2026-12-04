from __future__ import annotations

import re
from typing import Any

from .engine import Forbidden, IdentityEngine, IdentityError, ValidationError
from .openapi import OPENAPI_IDENTITY


class IdentityAPI:
    def __init__(self, engine: IdentityEngine):
        self.engine = engine

    def handle(self, method: str, path: str, headers: dict[str, str], payload: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        try:
            return 200, self._dispatch(method.upper(), path, headers, payload)
        except IdentityError as e:
            return e.http_status, e.to_dict()

    def _actor(self, headers: dict[str, str]) -> dict[str, Any]:
        auth = headers.get("Authorization") or headers.get("authorization")
        return self.engine.authenticate(auth)

    def _dispatch(self, method: str, path: str, headers: dict[str, str], payload: dict[str, Any]) -> dict[str, Any]:
        if method == "GET" and path in ("/v1/identity/openapi.json",):
            return OPENAPI_IDENTITY
        if method == "GET" and path == "/v1/identity/list":
            actor = self._actor(headers)
            return {"ok": True, "identities": self.engine.list_identities(actor["identity_id"])}
        if method == "POST" and path == "/v1/identity/register":
            ident = self.engine.create_identity(
                identity_type=str(payload.get("identity_type") or ""),
                display_name=str(payload.get("display_name") or ""),
                actor_id=str(payload.get("actor_id") or "local-bootstrap"),
                controller_id=payload.get("controller_id"),
                alias_type=payload.get("alias_type"),
                alias_value=payload.get("alias_value"),
                metadata=payload.get("metadata") if isinstance(payload.get("metadata"), dict) else None,
                public_key=payload.get("public_key"),
            )
            return {"ok": True, "identity": ident}
        if method == "POST" and path == "/v1/identity/legacy/migrate":
            return self.engine.migrate_legacy_principal(
                actor_id=str(payload.get("actor_id") or "local-bootstrap"),
                legacy_principal_id=str(payload.get("legacy_principal_id") or ""),
                display_name=str(payload.get("display_name") or ""),
                identity_type=str(payload.get("identity_type") or "HUMAN"),
                source=str(payload.get("source") or "phase1-dev-bearer"),
                controller_id=payload.get("controller_id"),
                metadata=payload.get("metadata") if isinstance(payload.get("metadata"), dict) else None,
                note=payload.get("note"),
            )
        if method == "GET" and path == "/v1/identity/legacy/links":
            self._actor(headers)
            return {"ok": True, "links": self.engine.list_legacy_links()}
        if method == "POST" and path == "/v1/identity/challenge":
            return {"ok": True, "challenge": self.engine.challenge(
                identity_id=str(payload.get("identity_id") or ""),
                key_id=str(payload.get("key_id") or ""),
                service=str(payload.get("service") or "veltrix-federation"),
                purpose=str(payload.get("purpose") or "authentication"),
            )}
        if method == "POST" and path == "/v1/identity/verify":
            return self.engine.verify(
                identity_id=str(payload.get("identity_id") or ""),
                key_id=str(payload.get("key_id") or ""),
                challenge_id=str(payload.get("challenge_id") or ""),
                signature=str(payload.get("signature") or ""),
            )
        if method == "POST" and path == "/v1/identity/credentials/issue":
            actor = self._actor(headers)
            return {
                "ok": True,
                "credential": self.engine.issue_credential(
                    actor,
                    issuer_id=str(payload.get("issuer_id") or ""),
                    subject_id=str(payload.get("subject_id") or ""),
                    audience=payload.get("audience"),
                    credential_type=str(payload.get("credential_type") or ""),
                    claims=dict(payload.get("claims") or {}),
                    expires_at=payload.get("expires_at"),
                ),
            }
        if method == "POST" and path == "/v1/identity/credentials/verify":
            cred = payload.get("credential")
            return self.engine.verify_credential(credential_id=payload.get("credential_id"), credential=cred)
        if method == "POST" and path == "/v1/identity/credentials/revoke":
            actor = self._actor(headers)
            return self.engine.revoke_credential(actor, str(payload.get("credential_id") or ""))

        m = re.fullmatch(r"/v1/identity/([^/]+)", path)
        if m and method == "GET":
            actor = self._actor(headers)
            if actor["identity_id"] != m.group(1):
                raise Forbidden("cannot inspect other identity directly")
            return {"ok": True, "identity": self.engine.get_identity(m.group(1))}

        m = re.fullmatch(r"/v1/identity/([^/]+)/keys", path)
        if m and method == "GET":
            actor = self._actor(headers)
            if actor["identity_id"] != m.group(1):
                raise Forbidden("cannot inspect other identity keys")
            ident = self.engine.get_identity(m.group(1))
            return {"ok": True, "keys": ident["keys"]}

        m = re.fullmatch(r"/v1/identity/([^/]+)/keys/rotate", path)
        if m and method == "POST":
            return {"ok": True, **self.engine.rotate_key(self._actor(headers), m.group(1))}

        m = re.fullmatch(r"/v1/identity/([^/]+)/keys/revoke", path)
        if m and method == "POST":
            return self.engine.revoke_key(self._actor(headers), m.group(1), str(payload.get("key_id") or ""))

        m = re.fullmatch(r"/v1/identity/([^/]+)/(suspend|reactivate|revoke)", path)
        if m and method == "POST":
            target = {"suspend": "suspended", "reactivate": "active", "revoke": "revoked"}[m.group(2)]
            return {"ok": True, "identity": self.engine.transition(self._actor(headers), m.group(1), target)}

        m = re.fullmatch(r"/v1/identity/([^/]+)/memberships", path)
        if m:
            if method == "GET":
                actor = self._actor(headers)
                if actor["identity_id"] != m.group(1):
                    raise Forbidden("cannot inspect other identity memberships")
                return {"ok": True, "memberships": self.engine.get_identity(m.group(1))["memberships"]}
            if method == "POST":
                actor = self._actor(headers)
                return {"ok": True, "membership": self.engine.join_domain(
                    actor,
                    identity_id=m.group(1),
                    domain_id=str(payload.get("domain_id") or ""),
                    role=str(payload.get("role") or "member"),
                    permissions=list(payload.get("permissions") or []),
                    delegation_reference=payload.get("delegation_reference"),
                    expires_at=payload.get("expires_at"),
                )}

        m = re.fullmatch(r"/v1/identity/([^/]+)/memberships/leave", path)
        if m and method == "POST":
            actor = self._actor(headers)
            return {"ok": True, "membership": self.engine.leave_domain(
                actor,
                identity_id=m.group(1),
                membership_id=payload.get("membership_id"),
                domain_id=payload.get("domain_id"),
            )}

        m = re.fullmatch(r"/v1/identity/([^/]+)/migration/plan", path)
        if m and method == "POST":
            actor = self._actor(headers)
            return {"ok": True, "plan": self.engine.migration_plan(actor, m.group(1), payload.get("target_domain_id"))}

        m = re.fullmatch(r"/v1/identity/([^/]+)/migration/execute", path)
        if m and method == "POST":
            actor = self._actor(headers)
            return self.engine.execute_migration(
                actor,
                identity_id=m.group(1),
                target_domain_id=str(payload.get("target_domain_id") or ""),
                source_membership_id=payload.get("source_membership_id"),
                retain_source=bool(payload.get("retain_source")),
            )

        m = re.fullmatch(r"/v1/identity/([^/]+)/metadata", path)
        if m and method == "POST":
            actor = self._actor(headers)
            return {
                "ok": True,
                "identity": self.engine.update_metadata(
                    actor,
                    m.group(1),
                    dict(payload.get("metadata") or payload),
                ),
            }

        m = re.fullmatch(r"/v1/identity/([^/]+)/legacy/remap-genesis", path)
        if m and method == "POST":
            actor = self._actor(headers)
            return self.engine.remap_legacy_genesis(actor, m.group(1))

        m = re.fullmatch(r"/v1/identity/([^/]+)/audit", path)
        if m and method == "GET":
            actor = self._actor(headers)
            if actor["identity_id"] != m.group(1):
                raise Forbidden("cannot inspect other identity audit")
            return {"ok": True, "events": self.engine.audit_for_identity(m.group(1), limit=int(payload.get("limit") or 100))}

        raise ValidationError("no route", method=method, path=path)
