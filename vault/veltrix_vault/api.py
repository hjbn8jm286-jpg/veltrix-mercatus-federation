from __future__ import annotations

import re
from typing import Any

from .engine import VaultEngine, VaultError, ValidationError


class VaultAPI:
    def __init__(self, engine: VaultEngine, *, resolve_actor=None):
        self.engine = engine
        self._resolve_actor = resolve_actor

    def handle(self, method: str, path: str, headers: dict[str, str], payload: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        try:
            return 200, self._dispatch(method.upper(), path, headers, payload)
        except VaultError as e:
            return e.http_status, e.to_dict()

    def _actor(self, headers: dict[str, str]) -> str:
        if self._resolve_actor is not None:
            resolved = self._resolve_actor(headers)
            if resolved:
                return resolved
        auth = headers.get("Authorization") or headers.get("authorization") or ""
        parts = auth.strip().split(None, 1)
        if len(parts) != 2 or parts[0].lower() != "bearer":
            raise ValidationError("expected Bearer token")
        return parts[1].strip()

    def _dispatch(self, method: str, path: str, headers: dict[str, str], payload: dict[str, Any]) -> dict[str, Any]:
        actor = self._actor(headers)
        if method == "GET" and path == "/v1/vault/keys":
            return {
                "ok": True,
                "keys": self.engine.list_keys(
                    owner_identity_id=payload.get("owner_identity_id"),
                    domain_id=payload.get("domain_id"),
                ),
            }
        if method == "POST" and path == "/v1/vault/keys/register":
            return {
                "ok": True,
                "key": self.engine.register_key(
                    actor,
                    owner_identity_id=payload.get("owner_identity_id"),
                    domain_id=payload.get("domain_id"),
                    group_id=payload.get("group_id"),
                    key_type=str(payload.get("key_type") or ""),
                    algorithm=str(payload.get("algorithm") or ""),
                    key_purpose=str(payload.get("key_purpose") or ""),
                    public_key=payload.get("public_key"),
                    secure_storage_reference=str(payload.get("secure_storage_reference") or ""),
                    trust_binding=dict(payload.get("trust_binding") or {}),
                ),
            }

        m = re.fullmatch(r"/v1/vault/keys/([^/]+)", path)
        if m and method == "GET":
            return {"ok": True, "key": self.engine.get_key(m.group(1))}

        m = re.fullmatch(r"/v1/vault/keys/([^/]+)/rotate", path)
        if m and method == "POST":
            return {"ok": True, "key": self.engine.rotate_key(actor, m.group(1), new_public_key=payload.get("public_key"))}

        m = re.fullmatch(r"/v1/vault/keys/([^/]+)/revoke", path)
        if m and method == "POST":
            return {"ok": True, "key": self.engine.revoke_key(actor, m.group(1))}

        m = re.fullmatch(r"/v1/vault/domains/([^/]+)/policy", path)
        if m and method == "POST":
            return {
                "ok": True,
                "policy": self.engine.bootstrap_domain_vault(
                    actor,
                    domain_id=m.group(1),
                    governance_mode=str(payload.get("governance_mode") or "sovereign"),
                    encryption_suite=str(
                        payload.get("encryption_suite") or "HPKE_X25519_HKDF_SHA256_CHACHA20POLY1305"
                    ),
                ),
            }
        if m and method == "GET":
            return {"ok": True, "policy": self.engine.get_domain_policy(m.group(1))}
        if m and method == "PUT":
            return {"ok": True, "policy": self.engine.update_domain_policy(actor, m.group(1), payload)}

        if method == "GET" and path == "/v1/vault/audit":
            return {"ok": True, "events": self.engine.list_audit(domain_id=payload.get("domain_id"), limit=int(payload.get("limit") or 100))}

        m = re.fullmatch(r"/v1/vault/identities/([^/]+)/public-keys", path)
        if m and method == "GET":
            return {"ok": True, "keys": self.engine.public_keys_for_identity(m.group(1))}

        if method == "POST" and path == "/v1/vault/envelopes":
            return {"ok": True, "envelope": self.engine.store_envelope(actor, payload)}

        m = re.fullmatch(r"/v1/vault/envelopes/([^/]+)", path)
        if m and method == "GET":
            return {"ok": True, "envelope": self.engine.get_envelope(m.group(1))}

        m = re.fullmatch(r"/v1/vault/envelopes/([^/]+)/decrypt", path)
        if m and method == "POST":
            self.engine.server_decrypt_forbidden()

        m = re.fullmatch(r"/v1/vault/domains/([^/]+)/recovery", path)
        if m and method == "GET":
            return {"ok": True, "bundle": self.engine.export_public_recovery(actor, m.group(1))}

        if method == "POST" and path == "/v1/vault/groups":
            return {
                "ok": True,
                "group": self.engine.upsert_group(
                    actor,
                    group_id=str(payload.get("group_id") or ""),
                    domain_id=str(payload.get("domain_id") or ""),
                    epoch=int(payload.get("epoch") or 0),
                    member_identity_ids=list(payload.get("member_identity_ids") or []),
                    last_commit_message_id=payload.get("last_commit_message_id"),
                    state_ref=str(payload.get("state_ref") or "sidecar-local"),
                ),
            }
        m = re.fullmatch(r"/v1/vault/groups/([^/]+)", path)
        if m and method == "GET":
            return {"ok": True, "group": self.engine.get_group(m.group(1))}
        m = re.fullmatch(r"/v1/vault/groups/([^/]+)/envelopes", path)
        if m and method == "GET":
            return {"ok": True, "envelopes": self.engine.list_group_envelopes(m.group(1))}

        if method == "GET" and path == "/v1/vault/security":
            return {"ok": True, "security": self.engine.security_status()}
        if method == "POST" and path == "/v1/vault/audit/attestations":
            return {"ok": True, "attestation": self.engine.attach_independent_audit(actor, payload)}
        if method == "POST" and path == "/v1/vault/hsm/wrap":
            secret = payload.get("secret") or payload.get("private_key")
            if secret:
                raise ValidationError("refusing to accept secret/private_key on the wrap route; use handle-only managed enrollment")
            raise ValidationError("managed wrap requires a local HSM session, not an HTTP secret upload")

        raise ValidationError("no route", method=method, path=path)
