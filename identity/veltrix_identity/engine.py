from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any

from veltrix_genesis.auth import Principal

from . import (
    CREDENTIAL_STATUSES,
    IDENTITY_TYPES,
    KEY_PURPOSES,
    KEY_STATUSES,
    LIFECYCLE_STATES,
    MEMBERSHIP_STATUSES,
    SCHEMA_VERSION,
    SUPPORTED_ALGORITHMS,
)
from .audit import AuditLog
from .crypto import (
    challenge_payload,
    credential_payload,
    load_public_key,
    public_fingerprint,
    sign_bytes,
    verify_bytes,
)
from .keystore import KeyStore
from .store import Store, new_id, new_token, utc_now


class IdentityError(Exception):
    def __init__(self, error: str, message: str, *, http_status: int = 400, **detail):
        super().__init__(message)
        self.error = error
        self.message = message
        self.http_status = http_status
        self.detail = detail

    def to_dict(self) -> dict[str, Any]:
        out = {"ok": False, "error": self.error, "message": self.message}
        if self.detail:
            out["details"] = self.detail
        return out


class Forbidden(IdentityError):
    def __init__(self, message: str, **detail):
        super().__init__("forbidden", message, http_status=403, **detail)


class NotFound(IdentityError):
    def __init__(self, message: str, **detail):
        super().__init__("not_found", message, http_status=404, **detail)


class Conflict(IdentityError):
    def __init__(self, message: str, **detail):
        super().__init__("conflict", message, http_status=409, **detail)


class ValidationError(IdentityError):
    def __init__(self, message: str, **detail):
        super().__init__("validation_error", message, http_status=400, **detail)


class IdentityEngine:
    def __init__(self, store: Store, *, key_dir: str | Path, genesis_engine=None):
        self.store = store
        self.audit = AuditLog(store)
        self.keys = KeyStore(key_dir)
        self.genesis = genesis_engine
        self.vault_engine = None
        self.sidecar = None

    def _decode_metadata(self, raw: Any) -> dict[str, Any]:
        if raw is None or raw == "":
            return {}
        if isinstance(raw, dict):
            return dict(raw)
        try:
            value = json.loads(raw)
        except (TypeError, json.JSONDecodeError):
            return {}
        return value if isinstance(value, dict) else {}

    def _row_identity(self, row: Any) -> dict[str, Any]:
        ident = dict(row)
        ident["metadata"] = self._decode_metadata(ident.get("metadata"))
        return ident

    def _identity(self, identity_id: str) -> dict[str, Any]:
        row = self.store.execute_one("SELECT * FROM identities WHERE identity_id=?", (identity_id,))
        if not row:
            raise NotFound("identity not found", identity_id=identity_id)
        return self._row_identity(row)

    def _key(self, key_id: str) -> dict[str, Any]:
        row = self.store.execute_one("SELECT * FROM identity_keys WHERE key_id=?", (key_id,))
        if not row:
            raise NotFound("key not found", key_id=key_id)
        return dict(row)

    def _session(self, token: str) -> dict[str, Any] | None:
        row = self.store.execute_one(
            "SELECT * FROM auth_sessions WHERE session_token=? AND revoked_at IS NULL", (token,)
        )
        return dict(row) if row else None

    def _normalize_agent_metadata(self, metadata: dict[str, Any] | None) -> dict[str, Any]:
        meta = dict(metadata or {})
        missing = [
            key
            for key in ("capabilities", "allowed_operations", "allowed_resources", "budget_limits")
            if key not in meta
        ]
        if missing:
            raise ValidationError("AGENT metadata incomplete", missing=missing)
        for key in ("capabilities", "allowed_operations", "allowed_resources"):
            value = meta.get(key)
            if not isinstance(value, list) or not all(isinstance(item, str) and item.strip() for item in value):
                raise ValidationError(f"AGENT metadata.{key} must be a non-empty string list", field=key)
            if not value:
                raise ValidationError(f"AGENT metadata.{key} must not be empty", field=key)
            meta[key] = [item.strip() for item in value]
        budgets = meta.get("budget_limits")
        if not isinstance(budgets, dict) or not budgets:
            raise ValidationError("AGENT metadata.budget_limits must be a non-empty object")
        clean_budgets: dict[str, float] = {}
        for key, value in budgets.items():
            if not isinstance(key, str) or not key.strip():
                raise ValidationError("budget_limits keys must be strings")
            if not isinstance(value, (int, float)) or isinstance(value, bool) or value < 0:
                raise ValidationError("budget_limits values must be non-negative numbers", field=key)
            clean_budgets[key.strip()] = float(value)
        meta["budget_limits"] = clean_budgets
        meta["allow_redelegation"] = bool(meta.get("allow_redelegation", False))
        if "expires_at" in meta and meta["expires_at"] is not None:
            if not isinstance(meta["expires_at"], str) or not meta["expires_at"].strip():
                raise ValidationError("AGENT metadata.expires_at must be an ISO timestamp string")
            meta["expires_at"] = meta["expires_at"].strip()
        if "credential_ttl_s" in meta and meta["credential_ttl_s"] is not None:
            ttl = meta["credential_ttl_s"]
            if not isinstance(ttl, int) or isinstance(ttl, bool) or ttl <= 0:
                raise ValidationError("AGENT metadata.credential_ttl_s must be a positive integer")
        adapters = meta.get("platform_adapters")
        if adapters is None:
            meta["platform_adapters"] = []
        else:
            if not isinstance(adapters, list) or not all(isinstance(item, str) for item in adapters):
                raise ValidationError("AGENT metadata.platform_adapters must be a string list")
            meta["platform_adapters"] = [item.strip() for item in adapters if item.strip()]
        meta["live_platform_federation"] = False
        return meta

    def _normalize_device_metadata(self, metadata: dict[str, Any] | None) -> dict[str, Any]:
        meta = dict(metadata or {})
        platform = str(meta.get("platform") or "").strip()
        label = str(meta.get("device_label") or "").strip()
        if not platform:
            raise ValidationError("DEVICE metadata.platform required")
        if not label:
            raise ValidationError("DEVICE metadata.device_label required")
        status = str(meta.get("attestation_status") or "unverified").strip()
        allowed = {"unverified", "pending", "attested", "failed", "revoked"}
        if status not in allowed:
            raise ValidationError("invalid DEVICE attestation_status", attestation_status=status)
        hint = meta.get("hardware_fingerprint_hint")
        if hint is not None:
            hint = str(hint).strip()
            if not hint:
                hint = None
        return {
            "platform": platform,
            "device_label": label,
            "attestation_status": status,
            "hardware_fingerprint_hint": hint,
            "trust_basis": "cryptographic_identity_not_network_address",
        }

    def _normalize_metadata(self, identity_type: str, metadata: dict[str, Any] | None) -> dict[str, Any]:
        if identity_type == "AGENT":
            return self._normalize_agent_metadata(metadata)
        if identity_type == "DEVICE":
            return self._normalize_device_metadata(metadata)
        return dict(metadata or {})

    def resolve_session(self, token: str) -> dict[str, Any] | None:
        s = self._session(token)
        if not s:
            return None
        if s["expires_at"] < utc_now():
            return None
        ident = self._identity(s["identity_id"])
        if ident["lifecycle_status"] != "active":
            return None
        return {
            "identity_id": ident["identity_id"],
            "display_name": ident["display_name"],
            "roles": [],
            "session_token": token,
            "key_id": s["key_id"],
            "identity_type": ident["identity_type"],
            "metadata": ident.get("metadata") or {},
        }

    def list_identities(self, actor_id: str | None = None, identity_type: str | None = None) -> list[dict[str, Any]]:
        sql = "SELECT * FROM identities"
        params: list[Any] = []
        if identity_type:
            sql += " WHERE identity_type=?"
            params.append(identity_type)
        sql += " ORDER BY created_at DESC"
        rows = self.store.execute(sql, tuple(params))
        return [self._row_identity(r) for r in rows]

    def get_identity(self, identity_id: str) -> dict[str, Any]:
        ident = self._identity(identity_id)
        keys = self.store.execute(
            "SELECT * FROM identity_keys WHERE identity_id=? ORDER BY created_at DESC", (identity_id,)
        )
        aliases = self.store.execute("SELECT * FROM identity_aliases WHERE identity_id=?", (identity_id,))
        memberships = self.store.execute(
            "SELECT * FROM domain_memberships WHERE identity_id=? ORDER BY joined_at DESC", (identity_id,)
        )
        links = self.store.execute(
            "SELECT * FROM legacy_principal_links WHERE identity_id=? ORDER BY created_at DESC", (identity_id,)
        )
        return {
            **ident,
            "keys": [dict(r) for r in keys],
            "aliases": [dict(r) for r in aliases],
            "memberships": [
                {**dict(r), "permissions": json.loads(r["permissions"])} for r in memberships
            ],
            "legacy_links": [dict(r) for r in links],
        }

    def create_identity(
        self,
        *,
        identity_type: str,
        display_name: str,
        actor_id: str,
        controller_id: str | None = None,
        alias_type: str | None = None,
        alias_value: str | None = None,
        metadata: dict[str, Any] | None = None,
        public_key: str | None = None,
    ) -> dict[str, Any]:
        if identity_type not in IDENTITY_TYPES:
            raise ValidationError("invalid identity_type", identity_type=identity_type)
        if not display_name.strip():
            raise ValidationError("display_name required")
        if identity_type in ("AGENT", "DEVICE") and not (controller_id and str(controller_id).strip()):
            raise ValidationError(f"{identity_type} requires controller_id")
        normalized = self._normalize_metadata(identity_type, metadata)
        identity_id = new_id("id-")
        key_id = new_id("key-")
        now = utc_now()
        endpoint_owned = bool(public_key and str(public_key).strip())
        if endpoint_owned:
            public_b64 = str(public_key).strip()
            try:
                load_public_key(public_b64)
            except Exception as exc:
                raise ValidationError("invalid Ed25519 public_key", detail=str(exc))
            key_path = "endpoint:local"
        else:
            key_path, public_b64 = self.keys.generate_identity_key(identity_id, key_id)
        with self.store.tx() as conn:
            conn.execute(
                "INSERT INTO identities(identity_id, identity_type, display_name, controller_id, lifecycle_status,"
                " created_at, updated_at, schema_version, metadata) VALUES (?,?,?,?,?,?,?,?,?)",
                (
                    identity_id,
                    identity_type,
                    display_name.strip(),
                    controller_id,
                    "pending",
                    now,
                    now,
                    SCHEMA_VERSION,
                    json.dumps(normalized, ensure_ascii=False),
                ),
            )
            conn.execute(
                "INSERT INTO identity_keys(key_id, identity_id, algorithm, public_key, key_purpose, key_status,"
                " created_at, expires_at, revoked_at, previous_key_id) VALUES (?,?,?,?,?,?,?,?,?,?)",
                (
                    key_id,
                    identity_id,
                    "Ed25519",
                    public_b64,
                    "authentication",
                    "active",
                    now,
                    None,
                    None,
                    None,
                ),
            )
            if alias_type and alias_value:
                conn.execute(
                    "INSERT INTO identity_aliases(alias_id, identity_id, alias_type, alias_value, verification_status)"
                    " VALUES (?,?,?,?,?)",
                    (new_id("alias-"), identity_id, alias_type, alias_value, "unverified"),
                )
            self.audit.record(
                actor_id,
                "identity.create",
                "identity",
                identity_id,
                identity_id=identity_id,
                detail={
                    "identity_type": identity_type,
                    "key_id": key_id,
                    "key_path": key_path,
                    "endpoint_owned_key": endpoint_owned,
                    "metadata_keys": sorted(normalized.keys()),
                },
                conn=conn,
            )
        ident = self.get_identity(identity_id)
        ident["private_key_stored"] = not endpoint_owned
        ident["public_key_fingerprint"] = public_fingerprint(public_b64)
        if not endpoint_owned:
            enc = self._provision_hpke(identity_id, actor_id)
            if enc:
                ident["encryption_key"] = enc
        return ident

    def _provision_hpke(self, identity_id: str, actor_id: str) -> dict[str, Any] | None:
        """Register an HPKE public key in Vault. Private key stays in the local sidecar."""
        if self.vault_engine is None or self.sidecar is None:
            return None
        generated = self.sidecar.call("hpke.generate", {"identity_id": identity_id})
        public_key = generated["public_key"]
        return self.vault_engine.register_key(
            actor_id,
            owner_identity_id=identity_id,
            domain_id=None,
            group_id=None,
            key_type="identity_encryption",
            algorithm=str(generated.get("algorithm") or "X25519"),
            key_purpose="e2e",
            public_key=public_key,
            secure_storage_reference=f"sidecar://{identity_id}",
            trust_binding={"confirmed": True, "source": "identity.register"},
        )

    def challenge(self, *, identity_id: str, key_id: str, service: str, purpose: str) -> dict[str, Any]:
        ident = self._identity(identity_id)
        if ident["lifecycle_status"] in ("suspended", "revoked"):
            raise Forbidden("identity not active", lifecycle_status=ident["lifecycle_status"])
        key = self._key(key_id)
        if key["identity_id"] != identity_id:
            raise ValidationError("key does not belong to identity")
        if key["key_status"] != "active":
            raise Forbidden("key not active")
        challenge_id = new_id("chl-")
        challenge = new_token("nonce_")
        now = utc_now()
        expires_at = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() + 300))
        with self.store.tx() as conn:
            conn.execute(
                "INSERT INTO challenges(challenge_id, identity_id, key_id, challenge, service, purpose,"
                " expires_at, used_at, created_at) VALUES (?,?,?,?,?,?,?,?,?)",
                (challenge_id, identity_id, key_id, challenge, service, purpose, expires_at, None, now),
            )
            self.audit.record(
                identity_id,
                "identity.challenge",
                "challenge",
                challenge_id,
                identity_id=identity_id,
                detail={"service": service, "purpose": purpose},
                conn=conn,
            )
        payload = challenge_payload(
            challenge_id=challenge_id,
            identity_id=identity_id,
            key_id=key_id,
            challenge=challenge,
            service=service,
            purpose=purpose,
            expires_at=expires_at,
        )
        return {
            "challenge_id": challenge_id,
            "identity_id": identity_id,
            "key_id": key_id,
            "service": service,
            "purpose": purpose,
            "challenge": challenge,
            "expires_at": expires_at,
            "payload_b64": Store.dumps({"payload": payload.decode("utf-8")}),
        }

    def sign_registered_challenge(self, identity_id: str, key_id: str, challenge_id: str) -> dict[str, Any]:
        row = self.store.execute_one("SELECT * FROM challenges WHERE challenge_id=?", (challenge_id,))
        if not row:
            raise NotFound("challenge not found", challenge_id=challenge_id)
        r = dict(row)
        payload = challenge_payload(
            challenge_id=r["challenge_id"],
            identity_id=r["identity_id"],
            key_id=r["key_id"],
            challenge=r["challenge"],
            service=r["service"],
            purpose=r["purpose"],
            expires_at=r["expires_at"],
        )
        private = self.keys.load_private_key(identity_id, key_id)
        return {"signature": sign_bytes(private, payload)}

    def verify(self, *, identity_id: str, key_id: str, challenge_id: str, signature: str) -> dict[str, Any]:
        row = self.store.execute_one("SELECT * FROM challenges WHERE challenge_id=?", (challenge_id,))
        if not row:
            raise NotFound("challenge not found", challenge_id=challenge_id)
        r = dict(row)
        if r["identity_id"] != identity_id or r["key_id"] != key_id:
            raise ValidationError("challenge binding mismatch")
        if r["used_at"]:
            raise Forbidden("challenge already used", challenge_id=challenge_id)
        if r["expires_at"] < utc_now():
            raise Forbidden("challenge expired", challenge_id=challenge_id)
        ident = self._identity(identity_id)
        if ident["lifecycle_status"] in ("suspended", "revoked"):
            raise Forbidden("identity not active", lifecycle_status=ident["lifecycle_status"])
        key = self._key(key_id)
        if key["key_status"] != "active":
            raise Forbidden("key not active")
        payload = challenge_payload(
            challenge_id=r["challenge_id"],
            identity_id=r["identity_id"],
            key_id=r["key_id"],
            challenge=r["challenge"],
            service=r["service"],
            purpose=r["purpose"],
            expires_at=r["expires_at"],
        )
        if not verify_bytes(key["public_key"], payload, signature):
            raise Forbidden("invalid signature", key_id=key_id)
        now = utc_now()
        session_token = new_token()
        with self.store.tx() as conn:
            conn.execute("UPDATE challenges SET used_at=? WHERE challenge_id=?", (now, challenge_id))
            conn.execute(
                "UPDATE identities SET lifecycle_status='active', updated_at=? WHERE identity_id=? AND lifecycle_status='pending'",
                (now, identity_id),
            )
            conn.execute(
                "INSERT INTO auth_sessions(session_token, identity_id, key_id, created_at, expires_at, revoked_at)"
                " VALUES (?,?,?,?,?,?)",
                (
                    session_token,
                    identity_id,
                    key_id,
                    now,
                    time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() + 3600)),
                    None,
                ),
            )
            conn.execute(
                "UPDATE legacy_principal_links SET status='active', activated_at=? "
                "WHERE identity_id=? AND status='linked_pending'",
                (now, identity_id),
            )
            self.audit.record(
                identity_id,
                "identity.verify",
                "identity",
                identity_id,
                identity_id=identity_id,
                detail={"challenge_id": challenge_id, "key_id": key_id},
                conn=conn,
            )
        return {"ok": True, "identity_id": identity_id, "session_token": session_token, "key_id": key_id}

    def authenticate(self, authorization_header: str | None) -> dict[str, Any]:
        if not authorization_header:
            raise Forbidden("Authorization required")
        parts = authorization_header.strip().split(None, 1)
        if len(parts) != 2 or parts[0].lower() != "bearer":
            raise Forbidden("expected Bearer token")
        sess = self.resolve_session(parts[1].strip())
        if not sess:
            raise Forbidden("invalid or expired session")
        return sess

    def rotate_key(self, actor: dict[str, Any], identity_id: str) -> dict[str, Any]:
        if actor["identity_id"] != identity_id:
            raise Forbidden("cannot rotate other identity key")
        now = utc_now()
        old = self.store.execute_one(
            "SELECT * FROM identity_keys WHERE identity_id=? AND key_status='active' ORDER BY created_at DESC LIMIT 1",
            (identity_id,),
        )
        if not old:
            raise NotFound("active key not found")
        key_id = new_id("key-")
        key_path, public_b64 = self.keys.generate_identity_key(identity_id, key_id)
        with self.store.tx() as conn:
            conn.execute(
                "UPDATE identity_keys SET key_status='revoked', revoked_at=? WHERE key_id=?",
                (now, old["key_id"]),
            )
            conn.execute(
                "INSERT INTO identity_keys(key_id, identity_id, algorithm, public_key, key_purpose, key_status,"
                " created_at, expires_at, revoked_at, previous_key_id) VALUES (?,?,?,?,?,?,?,?,?,?)",
                (key_id, identity_id, "Ed25519", public_b64, "authentication", "active", now, None, None, old["key_id"]),
            )
            self.audit.record(
                identity_id,
                "identity.key.rotate",
                "identity_key",
                key_id,
                identity_id=identity_id,
                detail={"previous_key_id": old["key_id"], "key_path": key_path},
                conn=conn,
            )
        return {"identity_id": identity_id, "new_key_id": key_id, "previous_key_id": old["key_id"]}

    def revoke_key(self, actor: dict[str, Any], identity_id: str, key_id: str) -> dict[str, Any]:
        if actor["identity_id"] != identity_id:
            raise Forbidden("cannot revoke other identity key")
        now = utc_now()
        with self.store.tx() as conn:
            conn.execute(
                "UPDATE identity_keys SET key_status='revoked', revoked_at=? WHERE key_id=? AND identity_id=?",
                (now, key_id, identity_id),
            )
            self.audit.record(
                identity_id, "identity.key.revoke", "identity_key", key_id, identity_id=identity_id, conn=conn
            )
        return {"ok": True, "identity_id": identity_id, "key_id": key_id}

    def _require_active(self, identity_id: str) -> dict[str, Any]:
        ident = self._identity(identity_id)
        if ident["lifecycle_status"] != "active":
            raise Forbidden("identity not active", lifecycle_status=ident["lifecycle_status"])
        return ident

    def _sync_genesis_admin_binding(self, identity_id: str, domain_id: str, *, present: bool) -> None:
        if self.genesis is None:
            return
        dom = self.genesis.get_domain(domain_id)
        admins = list(dom.get("administrator_ids") or [])
        now = utc_now()
        if present:
            if identity_id in admins:
                return
            admins.append(identity_id)
        else:
            if identity_id not in admins:
                return
            admins = [admin_id for admin_id in admins if admin_id != identity_id]
        self.genesis.store.execute(
            "UPDATE domains SET administrator_ids=?, updated_at=? WHERE domain_id=?",
            (self.genesis.store.dumps(admins), now, domain_id),
        )

    def _upsert_membership(
        self,
        conn,
        *,
        actor_id: str,
        identity_id: str,
        domain_id: str,
        role: str,
        permissions: list[str],
        delegation_reference: str | None,
        expires_at: str | None,
    ) -> dict[str, Any]:
        existing = conn.execute(
            "SELECT * FROM domain_memberships WHERE identity_id=? AND domain_id=? AND role=?",
            (identity_id, domain_id, role),
        ).fetchone()
        now = utc_now()
        if existing and existing["membership_status"] == "active":
            raise Conflict("membership already active", identity_id=identity_id, domain_id=domain_id, role=role)
        if existing:
            conn.execute(
                "UPDATE domain_memberships SET permissions=?, delegation_reference=?, membership_status='active',"
                " joined_at=?, expires_at=? WHERE membership_id=?",
                (Store.dumps(permissions), delegation_reference, now, expires_at, existing["membership_id"]),
            )
            mid = existing["membership_id"]
            action = "identity.membership.rejoin"
        else:
            mid = new_id("mem-")
            conn.execute(
                "INSERT INTO domain_memberships(membership_id, identity_id, domain_id, role, permissions, "
                "delegation_reference, membership_status, joined_at, expires_at) VALUES (?,?,?,?,?,?,?,?,?)",
                (mid, identity_id, domain_id, role, Store.dumps(permissions), delegation_reference, "active", now, expires_at),
            )
            action = "identity.membership.join"
        self.audit.record(
            actor_id,
            action,
            "membership",
            mid,
            identity_id=identity_id,
            detail={"domain_id": domain_id, "role": role},
            conn=conn,
        )
        row = conn.execute("SELECT * FROM domain_memberships WHERE membership_id=?", (mid,)).fetchone()
        out = dict(row)
        out["permissions"] = json.loads(out["permissions"])
        return out

    def transition(self, actor: dict[str, Any], identity_id: str, target: str) -> dict[str, Any]:
        if actor["identity_id"] != identity_id:
            raise Forbidden("cannot mutate other identity")
        if target not in LIFECYCLE_STATES:
            raise ValidationError("invalid lifecycle_status", target=target)
        now = utc_now()
        with self.store.tx() as conn:
            conn.execute(
                "UPDATE identities SET lifecycle_status=?, updated_at=? WHERE identity_id=?",
                (target, now, identity_id),
            )
            self.audit.record(actor["identity_id"], f"identity.{target}", "identity", identity_id, identity_id=identity_id, conn=conn)
        return self._identity(identity_id)

    def join_domain(
        self,
        actor: dict[str, Any],
        *,
        identity_id: str,
        domain_id: str,
        role: str,
        permissions: list[str] | None = None,
        delegation_reference: str | None = None,
        expires_at: str | None = None,
    ) -> dict[str, Any]:
        if self.genesis is None:
            raise ValidationError("genesis integration unavailable")
        actor_principal = Principal(actor["identity_id"], display_name=actor["identity_id"], roles=[])
        self.genesis.require_permission(actor_principal, domain_id, "administrator.manage")
        self._require_active(identity_id)
        perms = permissions or []
        with self.store.tx() as conn:
            out = self._upsert_membership(
                conn,
                actor_id=actor["identity_id"],
                identity_id=identity_id,
                domain_id=domain_id,
                role=role,
                permissions=perms,
                delegation_reference=delegation_reference,
                expires_at=expires_at,
            )
        if role in ("admin", "owner"):
            self._sync_genesis_admin_binding(identity_id, domain_id, present=True)
        return out

    def leave_domain(
        self,
        actor: dict[str, Any],
        *,
        identity_id: str,
        membership_id: str | None = None,
        domain_id: str | None = None,
    ) -> dict[str, Any]:
        if actor["identity_id"] != identity_id:
            raise Forbidden("cannot leave memberships for other identity")
        if not membership_id and not domain_id:
            raise ValidationError("membership_id or domain_id required")
        if membership_id:
            row = self.store.execute_one(
                "SELECT * FROM domain_memberships WHERE membership_id=? AND identity_id=?",
                (membership_id, identity_id),
            )
        else:
            row = self.store.execute_one(
                "SELECT * FROM domain_memberships WHERE identity_id=? AND domain_id=? AND membership_status='active' "
                "ORDER BY joined_at DESC LIMIT 1",
                (identity_id, domain_id),
            )
        if not row:
            raise NotFound("membership not found", identity_id=identity_id, membership_id=membership_id, domain_id=domain_id)
        membership = dict(row)
        if membership["membership_status"] != "active":
            raise Conflict("membership not active", membership_status=membership["membership_status"])
        now = utc_now()
        with self.store.tx() as conn:
            conn.execute(
                "UPDATE domain_memberships SET membership_status='revoked', expires_at=? WHERE membership_id=?",
                (membership.get("expires_at") or now, membership["membership_id"]),
            )
            self.audit.record(
                actor["identity_id"],
                "identity.membership.leave",
                "membership",
                membership["membership_id"],
                identity_id=identity_id,
                detail={"domain_id": membership["domain_id"], "role": membership["role"]},
                conn=conn,
            )
        if membership["role"] in ("admin", "owner"):
            self._sync_genesis_admin_binding(identity_id, membership["domain_id"], present=False)
        membership["membership_status"] = "revoked"
        membership["permissions"] = json.loads(membership["permissions"])
        membership["expires_at"] = membership.get("expires_at") or now
        return membership

    def issue_credential(
        self,
        actor: dict[str, Any],
        *,
        issuer_id: str,
        subject_id: str,
        audience: str | None,
        credential_type: str,
        claims: dict[str, Any],
        expires_at: str | None,
    ) -> dict[str, Any]:
        if actor["identity_id"] != issuer_id:
            raise Forbidden("cannot issue as another identity")
        self._require_active(issuer_id)
        self._require_active(subject_id)
        if credential_type == "domain_membership" and "domain_id" not in claims:
            raise ValidationError("domain_membership requires domain_id claim")
        cid = new_id("cred-")
        issued_at = utc_now()
        key = self.store.execute_one(
            "SELECT * FROM identity_keys WHERE identity_id=? AND key_status='active' ORDER BY created_at DESC LIMIT 1",
            (issuer_id,),
        )
        if not key:
            raise NotFound("active issuer key not found")
        private = self.keys.load_private_key(issuer_id, key["key_id"])
        payload = credential_payload(
            credential_id=cid,
            issuer_id=issuer_id,
            subject_id=subject_id,
            audience=audience,
            credential_type=credential_type,
            claims=claims,
            issued_at=issued_at,
            expires_at=expires_at,
        )
        sig = sign_bytes(private, payload)
        with self.store.tx() as conn:
            conn.execute(
                "INSERT INTO credentials(credential_id, issuer_id, subject_id, audience, credential_type, claims, issued_at, expires_at, status, signature)"
                " VALUES (?,?,?,?,?,?,?,?,?,?)",
                (cid, issuer_id, subject_id, audience, credential_type, Store.dumps(claims), issued_at, expires_at, "active", sig),
            )
            self.audit.record(issuer_id, "identity.credential.issue", "credential", cid, identity_id=subject_id, detail={"credential_type": credential_type}, conn=conn)
        return self.verify_credential(credential_id=cid)

    def verify_credential(self, *, credential_id: str | None = None, credential: dict[str, Any] | None = None) -> dict[str, Any]:
        if credential_id:
            row = self.store.execute_one("SELECT * FROM credentials WHERE credential_id=?", (credential_id,))
            if not row:
                raise NotFound("credential not found", credential_id=credential_id)
            c = dict(row)
            c["claims"] = json.loads(c["claims"])
        else:
            c = dict(credential or {})
        if c.get("status") not in CREDENTIAL_STATUSES:
            raise Forbidden("credential status invalid", status=c.get("status"))
        if c["status"] != "active":
            raise Forbidden("credential revoked", status=c["status"])
        if c.get("expires_at") and c["expires_at"] < utc_now():
            raise Forbidden("credential expired")
        key = self.store.execute_one(
            "SELECT * FROM identity_keys WHERE identity_id=? AND key_status='active' ORDER BY created_at DESC LIMIT 1",
            (c["issuer_id"],),
        )
        if not key:
            raise NotFound("issuer active key not found")
        payload = credential_payload(
            credential_id=c["credential_id"],
            issuer_id=c["issuer_id"],
            subject_id=c["subject_id"],
            audience=c.get("audience"),
            credential_type=c["credential_type"],
            claims=c["claims"],
            issued_at=c["issued_at"],
            expires_at=c.get("expires_at"),
        )
        ok = verify_bytes(key["public_key"], payload, c["signature"])
        if not ok:
            raise Forbidden("credential signature invalid")
        return {"ok": True, "credential": c, "verified_with_key_id": key["key_id"]}

    def revoke_credential(self, actor: dict[str, Any], credential_id: str) -> dict[str, Any]:
        row = self.store.execute_one("SELECT * FROM credentials WHERE credential_id=?", (credential_id,))
        if not row:
            raise NotFound("credential not found", credential_id=credential_id)
        c = dict(row)
        if actor["identity_id"] != c["issuer_id"]:
            raise Forbidden("only issuer may revoke credential")
        with self.store.tx() as conn:
            conn.execute("UPDATE credentials SET status='revoked' WHERE credential_id=?", (credential_id,))
            self.audit.record(actor["identity_id"], "identity.credential.revoke", "credential", credential_id, identity_id=c["subject_id"], conn=conn)
        return {"ok": True, "credential_id": credential_id}


    def update_metadata(self, actor: dict[str, Any], identity_id: str, metadata: dict[str, Any]) -> dict[str, Any]:
        if actor["identity_id"] != identity_id:
            raise Forbidden("cannot update other identity metadata")
        ident = self._require_active(identity_id)
        if ident["identity_type"] in ("AGENT", "DEVICE"):
            # preserve controller requirement; merge then normalize
            merged = {**(ident.get("metadata") or {}), **dict(metadata or {})}
            normalized = self._normalize_metadata(ident["identity_type"], merged)
        else:
            normalized = dict(metadata or {})
        now = utc_now()
        with self.store.tx() as conn:
            conn.execute(
                "UPDATE identities SET metadata=?, updated_at=? WHERE identity_id=?",
                (json.dumps(normalized, ensure_ascii=False), now, identity_id),
            )
            self.audit.record(
                identity_id,
                "identity.metadata.update",
                "identity",
                identity_id,
                identity_id=identity_id,
                detail={"metadata_keys": sorted(normalized.keys())},
                conn=conn,
            )
        return self.get_identity(identity_id)

    def migrate_legacy_principal(
        self,
        *,
        actor_id: str,
        legacy_principal_id: str,
        display_name: str,
        identity_type: str = "HUMAN",
        source: str = "phase1-dev-bearer",
        controller_id: str | None = None,
        metadata: dict[str, Any] | None = None,
        note: str | None = None,
    ) -> dict[str, Any]:
        legacy_principal_id = str(legacy_principal_id or "").strip()
        if not legacy_principal_id:
            raise ValidationError("legacy_principal_id required")
        if not legacy_principal_id.startswith("prin-"):
            raise ValidationError("legacy_principal_id must look like a Phase 1 principal id", legacy_principal_id=legacy_principal_id)
        existing = self.store.execute_one(
            "SELECT * FROM legacy_principal_links WHERE legacy_principal_id=?",
            (legacy_principal_id,),
        )
        if existing:
            raise Conflict("legacy principal already linked", legacy_principal_id=legacy_principal_id, identity_id=existing["identity_id"])
        meta = dict(metadata or {})
        meta.setdefault("legacy", {})
        if not isinstance(meta["legacy"], dict):
            raise ValidationError("metadata.legacy must be an object")
        meta["legacy"].update(
            {
                "principal_id": legacy_principal_id,
                "source": source,
                "elevated": False,
                "roles_inherited": False,
                "note": (note or "linked without privilege elevation").strip(),
            }
        )
        ident = self.create_identity(
            identity_type=identity_type,
            display_name=display_name,
            actor_id=actor_id,
            controller_id=controller_id,
            metadata=meta,
        )
        now = utc_now()
        link_id = new_id("leg-")
        detail = {
            "note": note or "Phase 1 principal mapped to cryptographic identity without privilege elevation",
            "elevated": False,
            "roles_inherited": False,
        }
        with self.store.tx() as conn:
            conn.execute(
                "INSERT INTO legacy_principal_links(link_id, legacy_principal_id, identity_id, source, elevated,"
                " remapped_genesis, status, created_at, activated_at, detail) VALUES (?,?,?,?,?,?,?,?,?,?)",
                (
                    link_id,
                    legacy_principal_id,
                    ident["identity_id"],
                    source,
                    0,
                    0,
                    "linked_pending",
                    now,
                    None,
                    json.dumps(detail, ensure_ascii=False),
                ),
            )
            self.audit.record(
                actor_id,
                "identity.legacy.migrate",
                "legacy_principal_link",
                link_id,
                identity_id=ident["identity_id"],
                detail={
                    "legacy_principal_id": legacy_principal_id,
                    "elevated": False,
                    "source": source,
                },
                conn=conn,
            )
        return {
            "ok": True,
            "link": self.get_legacy_link(link_id),
            "identity": self.get_identity(ident["identity_id"]),
            "elevated": False,
            "message": "legacy principal linked; cryptographic proof still required; no operator roles inherited",
        }

    def get_legacy_link(self, link_id: str) -> dict[str, Any]:
        row = self.store.execute_one("SELECT * FROM legacy_principal_links WHERE link_id=?", (link_id,))
        if not row:
            raise NotFound("legacy link not found", link_id=link_id)
        out = dict(row)
        out["detail"] = self._decode_metadata(out.get("detail"))
        out["elevated"] = bool(out.get("elevated"))
        out["remapped_genesis"] = bool(out.get("remapped_genesis"))
        return out

    def list_legacy_links(self) -> list[dict[str, Any]]:
        rows = self.store.execute("SELECT * FROM legacy_principal_links ORDER BY created_at DESC")
        out = []
        for row in rows:
            item = dict(row)
            item["detail"] = self._decode_metadata(item.get("detail"))
            item["elevated"] = bool(item.get("elevated"))
            item["remapped_genesis"] = bool(item.get("remapped_genesis"))
            out.append(item)
        return out

    def remap_legacy_genesis(self, actor: dict[str, Any], identity_id: str) -> dict[str, Any]:
        if actor["identity_id"] != identity_id:
            raise Forbidden("only the migrated identity may remap its own genesis bindings")
        ident = self._require_active(identity_id)
        link_row = self.store.execute_one(
            "SELECT * FROM legacy_principal_links WHERE identity_id=? ORDER BY created_at DESC LIMIT 1",
            (identity_id,),
        )
        if not link_row:
            raise NotFound("no legacy link for identity", identity_id=identity_id)
        link = dict(link_row)
        if link["status"] != "active":
            raise Forbidden("legacy link not active; complete challenge-response first")
        if self.genesis is None:
            raise ValidationError("genesis engine unavailable")
        legacy_id = link["legacy_principal_id"]
        now = utc_now()
        changed: list[dict[str, Any]] = []
        domains = self.genesis.store.execute("SELECT * FROM domains")
        for domain_row in domains:
            domain = self.genesis.store.row_to_domain(domain_row)
            owner_id = domain.get("owner_id")
            admins = list(domain.get("administrator_ids") or [])
            owner_changed = owner_id == legacy_id
            admin_changed = legacy_id in admins
            if not owner_changed and not admin_changed:
                continue
            new_owner = identity_id if owner_changed else owner_id
            new_admins = [identity_id if admin == legacy_id else admin for admin in admins]
            # de-dupe while preserving order
            seen = set()
            deduped = []
            for admin in new_admins:
                if admin in seen:
                    continue
                seen.add(admin)
                deduped.append(admin)
            self.genesis.store.execute(
                "UPDATE domains SET owner_id=?, administrator_ids=?, updated_at=? WHERE domain_id=?",
                (new_owner, self.genesis.store.dumps(deduped), now, domain["domain_id"]),
            )
            changed.append(
                {
                    "domain_id": domain["domain_id"],
                    "owner_remapped": owner_changed,
                    "admin_remapped": admin_changed,
                }
            )
        with self.store.tx() as conn:
            conn.execute(
                "UPDATE legacy_principal_links SET remapped_genesis=1 WHERE link_id=?",
                (link["link_id"],),
            )
            self.audit.record(
                identity_id,
                "identity.legacy.remap_genesis",
                "legacy_principal_link",
                link["link_id"],
                identity_id=identity_id,
                detail={
                    "legacy_principal_id": legacy_id,
                    "changed_domains": [c["domain_id"] for c in changed],
                    "elevated": False,
                },
                conn=conn,
            )
        return {
            "ok": True,
            "identity_id": identity_id,
            "legacy_principal_id": legacy_id,
            "changed": changed,
            "elevated": False,
            "message": "domain owner/admin id strings remapped; federation.operator roles were not inherited",
        }

    def audit_for_identity(self, identity_id: str, limit: int = 100) -> list[dict[str, Any]]:
        return self.audit.list_for_identity(identity_id, limit=limit)

    def migration_plan(self, actor: dict[str, Any], identity_id: str, target_domain_id: str | None = None) -> dict[str, Any]:
        if actor["identity_id"] != identity_id:
            raise Forbidden("cannot migrate other identity")
        ident = self._identity(identity_id)
        mems = self.store.execute(
            "SELECT * FROM domain_memberships WHERE identity_id=? ORDER BY joined_at DESC", (identity_id,)
        )
        return {
            "identity_id": identity_id,
            "retains_identity_id": True,
            "target_domain_id": target_domain_id,
            "memberships": [{**dict(r), "permissions": json.loads(r["permissions"])} for r in mems],
            "private_key_export": "not_in_phase2",
            "note": "迁移不自动继承原域管理员权限；需在目标域重新授权",
        }

    def execute_migration(
        self,
        actor: dict[str, Any],
        *,
        identity_id: str,
        target_domain_id: str,
        source_membership_id: str | None = None,
        retain_source: bool = False,
    ) -> dict[str, Any]:
        if actor["identity_id"] != identity_id:
            raise Forbidden("cannot migrate other identity")
        if not target_domain_id:
            raise ValidationError("target_domain_id required")
        self._require_active(identity_id)
        if self.genesis is None:
            raise ValidationError("genesis integration unavailable")
        actor_principal = Principal(identity_id, display_name=identity_id, roles=[])
        self.genesis.require_permission(actor_principal, target_domain_id, "administrator.manage")
        if source_membership_id:
            source_rows = self.store.execute(
                "SELECT * FROM domain_memberships WHERE identity_id=? AND membership_id=?",
                (identity_id, source_membership_id),
            )
        else:
            source_rows = self.store.execute(
                "SELECT * FROM domain_memberships WHERE identity_id=? AND membership_status='active' AND domain_id!=?",
                (identity_id, target_domain_id),
            )
        active_sources = [dict(r) for r in source_rows if r["membership_status"] == "active"]
        if not active_sources:
            raise ValidationError("no active source memberships to migrate")
        now = utc_now()
        with self.store.tx() as conn:
            target_membership = self._upsert_membership(
                conn,
                actor_id=identity_id,
                identity_id=identity_id,
                domain_id=target_domain_id,
                role="member",
                permissions=[],
                delegation_reference=f"migration:{identity_id}",
                expires_at=None,
            )
            revoked_ids: list[str] = []
            if not retain_source:
                for src in active_sources:
                    conn.execute(
                        "UPDATE domain_memberships SET membership_status='revoked', expires_at=? WHERE membership_id=?",
                        (src.get("expires_at") or now, src["membership_id"]),
                    )
                    self.audit.record(
                        identity_id,
                        "identity.membership.migrate_out",
                        "membership",
                        src["membership_id"],
                        identity_id=identity_id,
                        detail={"domain_id": src["domain_id"], "target_domain_id": target_domain_id},
                        conn=conn,
                    )
                    revoked_ids.append(src["membership_id"])
            self.audit.record(
                identity_id,
                "identity.migration.execute",
                "identity",
                identity_id,
                identity_id=identity_id,
                detail={
                    "target_domain_id": target_domain_id,
                    "source_membership_ids": [src["membership_id"] for src in active_sources],
                    "retain_source": retain_source,
                },
                conn=conn,
            )
        for src in active_sources:
            if not retain_source and src["role"] in ("admin", "owner"):
                self._sync_genesis_admin_binding(identity_id, src["domain_id"], present=False)
        return {
            "ok": True,
            "identity_id": identity_id,
            "retains_identity_id": True,
            "target_membership": target_membership,
            "revoked_source_membership_ids": revoked_ids,
            "retain_source": retain_source,
            "note": "target membership is created as member only; admin rights require separate authorization",
        }
