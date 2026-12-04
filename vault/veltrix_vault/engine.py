from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

from . import ENCRYPTION_SUITES, GOVERNANCE_MODES, KEY_TYPES, PROTOCOL_VERSION
from .audit import AuditLog
from .e2e import envelope_aad, new_message_id
from .policy import default_policy, validate_policy_snapshot
from .providers.base import StoredSecretRef
from .providers.file_provider import EncryptedFileProvider
from .providers.keychain_provider import MacOSKeychainProvider
from .providers.pkcs11_provider import HsmUnavailable, Pkcs11HsmProvider
from .security import generate_evidence_pack, hsm_status, independent_audit_baseline, validate_attestation
from .store import Store, new_id, utc_now


class VaultError(Exception):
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


class ValidationError(VaultError):
    def __init__(self, message: str, **detail):
        super().__init__("validation_error", message, http_status=400, **detail)


class NotFound(VaultError):
    def __init__(self, message: str, **detail):
        super().__init__("not_found", message, http_status=404, **detail)


class Forbidden(VaultError):
    def __init__(self, message: str, **detail):
        super().__init__("forbidden", message, http_status=403, **detail)


class VaultEngine:
    def __init__(self, store: Store, *, secure_dir: str | Path):
        self.store = store
        self.audit = AuditLog(store)
        self.secure_dir = Path(secure_dir)
        self.secure_dir.mkdir(parents=True, exist_ok=True)
        self.file_provider = EncryptedFileProvider(self.secure_dir / "provider-file")
        self.keychain_provider = MacOSKeychainProvider()
        self.hsm_provider = Pkcs11HsmProvider()

    def bootstrap_domain_vault(
        self,
        actor_id: str,
        *,
        domain_id: str,
        governance_mode: str,
        encryption_suite: str = "HPKE_X25519_HKDF_SHA256_CHACHA20POLY1305",
    ) -> dict[str, Any]:
        if governance_mode not in GOVERNANCE_MODES:
            raise ValidationError("invalid governance_mode", governance_mode=governance_mode)
        if encryption_suite not in ENCRYPTION_SUITES:
            raise ValidationError("invalid encryption_suite", encryption_suite=encryption_suite)
        policy = default_policy(governance_mode)
        now = utc_now()
        with self.store.tx() as conn:
            conn.execute(
                "INSERT OR REPLACE INTO domain_vaults(domain_id, governance_mode, encryption_suite, ipc_policy,"
                " trust_policy, recovery_policy, created_at, updated_at) VALUES (?,?,?,?,?,?,COALESCE((SELECT created_at FROM domain_vaults WHERE domain_id=?), ?), ?)",
                (
                    domain_id,
                    governance_mode,
                    encryption_suite,
                    Store.dumps({"transport": "uds", "replay_guard": True}),
                    Store.dumps(
                        {
                            "identity_binding": "fingerprint_or_credential_required",
                            "block_unconfirmed_key_change": True,
                        }
                    ),
                    Store.dumps(
                        {
                            "managed_crypto_allowed": policy.managed_crypto_allowed,
                            "server_group_state_allowed": policy.server_group_state_allowed,
                        }
                    ),
                    domain_id,
                    now,
                    now,
                ),
            )
            self.audit.record(
                actor_id,
                "vault.domain.bootstrap",
                "domain_vault",
                domain_id,
                domain_id=domain_id,
                detail={"governance_mode": governance_mode, "encryption_suite": encryption_suite},
                conn=conn,
            )
        return self.get_domain_policy(domain_id)

    def get_domain_policy(self, domain_id: str) -> dict[str, Any]:
        row = self.store.execute_one("SELECT * FROM domain_vaults WHERE domain_id=?", (domain_id,))
        if not row:
            raise NotFound("domain vault not found", domain_id=domain_id)
        out = dict(row)
        for key in ("ipc_policy", "trust_policy", "recovery_policy"):
            out[key] = self.store.dumps({}) if False else out[key]
        out["ipc_policy"] = __import__("json").loads(out["ipc_policy"])
        out["trust_policy"] = __import__("json").loads(out["trust_policy"])
        out["recovery_policy"] = __import__("json").loads(out["recovery_policy"])
        return out

    def update_domain_policy(self, actor_id: str, domain_id: str, patch: dict[str, Any]) -> dict[str, Any]:
        current = self.get_domain_policy(domain_id)
        if "governance_mode" in patch:
            current["governance_mode"] = str(patch["governance_mode"])
        validate_policy_snapshot(
            {
                "governance_mode": current["governance_mode"],
                "central_server_can_decrypt": patch.get("central_server_can_decrypt", False),
                "server_group_state_allowed": patch.get("server_group_state_allowed", False),
            }
        )
        current["ipc_policy"].update(dict(patch.get("ipc_policy") or {}))
        current["trust_policy"].update(dict(patch.get("trust_policy") or {}))
        current["recovery_policy"].update(dict(patch.get("recovery_policy") or {}))
        now = utc_now()
        with self.store.tx() as conn:
            conn.execute(
                "UPDATE domain_vaults SET governance_mode=?, ipc_policy=?, trust_policy=?, recovery_policy=?, updated_at=? WHERE domain_id=?",
                (
                    current["governance_mode"],
                    Store.dumps(current["ipc_policy"]),
                    Store.dumps(current["trust_policy"]),
                    Store.dumps(current["recovery_policy"]),
                    now,
                    domain_id,
                ),
            )
            self.audit.record(
                actor_id,
                "vault.domain.policy.update",
                "domain_vault",
                domain_id,
                domain_id=domain_id,
                detail={"patch_keys": sorted(patch.keys())},
                conn=conn,
            )
        return self.get_domain_policy(domain_id)

    def register_key(
        self,
        actor_id: str,
        *,
        owner_identity_id: str | None,
        domain_id: str | None,
        group_id: str | None,
        key_type: str,
        algorithm: str,
        key_purpose: str,
        public_key: str | None,
        secure_storage_reference: str,
        trust_binding: dict[str, Any],
    ) -> dict[str, Any]:
        if key_type not in KEY_TYPES:
            raise ValidationError("invalid key_type", key_type=key_type)
        if trust_binding and (trust_binding.get("private_key") or trust_binding.get("secret")):
            raise Forbidden("private material must not be sent to the control plane")
        if str(secure_storage_reference).startswith("server-hsm:") and domain_id:
            policy = self.get_domain_policy(domain_id)
            if policy["governance_mode"] in ("personal", "sovereign"):
                raise Forbidden("personal/sovereign keys cannot be custodied on a server HSM")
        if public_key:
            fingerprint = hashlib.sha256(public_key.encode("utf-8")).hexdigest()
            trust_binding = dict(trust_binding or {})
            existing = None
            if owner_identity_id and key_type.endswith("encryption"):
                existing = self.store.execute_one(
                    "SELECT * FROM vault_keys WHERE owner_identity_id=? AND key_type=? AND key_status='active' ORDER BY created_at DESC LIMIT 1",
                    (owner_identity_id, key_type),
                )
            if existing and existing["public_key"] != public_key:
                prev = json.loads(existing["trust_binding"] or "{}")
                if not trust_binding.get("confirmed"):
                    self.audit.record(
                        actor_id,
                        "vault.key.unconfirmed_change_blocked",
                        "vault_key",
                        existing["key_id"],
                        domain_id=domain_id,
                        detail={"old_fingerprint": prev.get("fingerprint"), "new_fingerprint": fingerprint},
                    )
                    raise Forbidden("unconfirmed public key change blocked", old_key_id=existing["key_id"])
            trust_binding.setdefault("fingerprint", fingerprint)
        key_id = new_id("vkey-")
        now = utc_now()
        with self.store.tx() as conn:
            conn.execute(
                "INSERT INTO vault_keys(key_id, owner_identity_id, domain_id, group_id, key_type, algorithm, key_purpose,"
                " public_key, secure_storage_reference, key_version, key_status, created_at, expires_at, rotated_at,"
                " revoked_at, previous_key_id, trust_binding) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (
                    key_id,
                    owner_identity_id,
                    domain_id,
                    group_id,
                    key_type,
                    algorithm,
                    key_purpose,
                    public_key,
                    secure_storage_reference,
                    1,
                    "active",
                    now,
                    None,
                    None,
                    None,
                    None,
                    Store.dumps(trust_binding),
                ),
            )
            self.audit.record(
                actor_id,
                "vault.key.register",
                "vault_key",
                key_id,
                domain_id=domain_id,
                detail={"key_type": key_type, "algorithm": algorithm, "key_purpose": key_purpose},
                conn=conn,
            )
        return self.get_key(key_id)

    def list_keys(self, *, owner_identity_id: str | None = None, domain_id: str | None = None) -> list[dict[str, Any]]:
        sql = "SELECT * FROM vault_keys"
        where: list[str] = []
        params: list[Any] = []
        if owner_identity_id:
            where.append("owner_identity_id=?")
            params.append(owner_identity_id)
        if domain_id:
            where.append("domain_id=?")
            params.append(domain_id)
        if where:
            sql += " WHERE " + " AND ".join(where)
        sql += " ORDER BY created_at DESC"
        rows = self.store.execute(sql, tuple(params))
        out = []
        for row in rows:
            item = dict(row)
            item["trust_binding"] = __import__("json").loads(item["trust_binding"])
            out.append(item)
        return out

    def get_key(self, key_id: str) -> dict[str, Any]:
        row = self.store.execute_one("SELECT * FROM vault_keys WHERE key_id=?", (key_id,))
        if not row:
            raise NotFound("vault key not found", key_id=key_id)
        out = dict(row)
        out["trust_binding"] = __import__("json").loads(out["trust_binding"])
        return out

    def rotate_key(self, actor_id: str, key_id: str, *, new_public_key: str | None = None) -> dict[str, Any]:
        current = self.get_key(key_id)
        if current["key_status"] not in ("active", "rotated"):
            raise Forbidden("key not rotatable", key_status=current["key_status"])
        new_id_value = new_id("vkey-")
        now = utc_now()
        with self.store.tx() as conn:
            conn.execute(
                "UPDATE vault_keys SET key_status='rotated', rotated_at=? WHERE key_id=?",
                (now, key_id),
            )
            conn.execute(
                "INSERT INTO vault_keys(key_id, owner_identity_id, domain_id, group_id, key_type, algorithm, key_purpose,"
                " public_key, secure_storage_reference, key_version, key_status, created_at, expires_at, rotated_at,"
                " revoked_at, previous_key_id, trust_binding) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (
                    new_id_value,
                    current["owner_identity_id"],
                    current["domain_id"],
                    current["group_id"],
                    current["key_type"],
                    current["algorithm"],
                    current["key_purpose"],
                    new_public_key or current["public_key"],
                    current["secure_storage_reference"],
                    int(current["key_version"]) + 1,
                    "active",
                    now,
                    current["expires_at"],
                    None,
                    None,
                    key_id,
                    Store.dumps(current["trust_binding"]),
                ),
            )
            self.audit.record(
                actor_id,
                "vault.key.rotate",
                "vault_key",
                new_id_value,
                domain_id=current["domain_id"],
                detail={"previous_key_id": key_id},
                conn=conn,
            )
        return self.get_key(new_id_value)

    def revoke_key(self, actor_id: str, key_id: str) -> dict[str, Any]:
        current = self.get_key(key_id)
        if current["key_status"] == "revoked":
            return current
        now = utc_now()
        with self.store.tx() as conn:
            conn.execute("UPDATE vault_keys SET key_status='revoked', revoked_at=? WHERE key_id=?", (now, key_id))
            self.audit.record(
                actor_id,
                "vault.key.revoke",
                "vault_key",
                key_id,
                domain_id=current["domain_id"],
                detail={"owner_identity_id": current["owner_identity_id"]},
                conn=conn,
            )
        return self.get_key(key_id)

    def list_audit(self, domain_id: str | None = None, limit: int = 100) -> list[dict[str, Any]]:
        if domain_id:
            rows = self.store.execute(
                "SELECT * FROM vault_audit_events WHERE domain_id=? ORDER BY ts DESC LIMIT ?",
                (domain_id, limit),
            )
        else:
            rows = self.store.execute("SELECT * FROM vault_audit_events ORDER BY ts DESC LIMIT ?", (limit,))
        return [dict(r) for r in rows]

    def public_keys_for_identity(self, identity_id: str) -> list[dict[str, Any]]:
        return [
            k
            for k in self.list_keys(owner_identity_id=identity_id)
            if k["key_status"] == "active"
        ]

    def store_envelope(self, actor_id: str, envelope: dict[str, Any]) -> dict[str, Any]:
        if envelope.get("plaintext") or envelope.get("private_key"):
            raise Forbidden("plaintext or private_key must not be submitted to the control plane")
        message_type = str(envelope.get("message_type") or "vcp.message")
        is_mls = message_type.startswith("mls.") and envelope.get("group_id")
        if is_mls:
            required = ("sender_identity_id", "source_domain_id", "target_domain_id", "ciphertext", "group_id")
        else:
            required = (
                "sender_identity_id",
                "recipient_identity_id",
                "source_domain_id",
                "target_domain_id",
                "ciphertext",
                "sender_key_id",
                "recipient_key_id",
            )
        missing = [k for k in required if not envelope.get(k)]
        if missing:
            raise ValidationError("envelope incomplete", missing=missing)
        sender_key_id = str(envelope.get("sender_key_id") or "")
        recipient_key_id = str(envelope.get("recipient_key_id") or "")
        key_version = int(envelope.get("key_version") or 1)
        if not is_mls:
            sender = self.get_key(sender_key_id)
            recipient = self.get_key(recipient_key_id)
            if sender["key_status"] != "active":
                raise Forbidden("sender key not active")
            if recipient["key_status"] != "active":
                raise Forbidden("recipient key not active")
            if sender["owner_identity_id"] != envelope["sender_identity_id"]:
                raise Forbidden("sender key binding mismatch")
            if recipient["owner_identity_id"] != envelope["recipient_identity_id"]:
                raise Forbidden("recipient key binding mismatch")
            key_version = int(envelope.get("key_version") or recipient["key_version"])
        envelope_id = new_id("env-")
        message_id = str(envelope.get("message_id") or new_message_id())
        now = utc_now()
        ciphertext = envelope["ciphertext"]
        if isinstance(ciphertext, str):
            ciphertext_bytes = ciphertext.encode("utf-8")
        else:
            ciphertext_bytes = bytes(ciphertext)
        aad = envelope_aad(
            message_id=message_id,
            sender_identity_id=str(envelope["sender_identity_id"]),
            recipient_identity_id=str(envelope.get("recipient_identity_id") or ""),
            source_domain_id=str(envelope["source_domain_id"]),
            target_domain_id=str(envelope["target_domain_id"]),
            message_type=message_type,
            created_at=str(envelope.get("created_at") or now),
            expires_at=envelope.get("expires_at"),
            sender_key_id=sender_key_id,
            recipient_key_id=recipient_key_id,
            key_version=key_version,
            group_id=envelope.get("group_id"),
            group_epoch=envelope.get("group_epoch"),
        )
        with self.store.tx() as conn:
            conn.execute(
                "INSERT INTO encrypted_envelopes(envelope_id, protocol_version, message_id, sender_identity_id,"
                " recipient_identity_id, group_id, source_domain_id, target_domain_id, message_type, encryption_suite,"
                " sender_key_id, recipient_key_id, group_epoch, key_version, encapsulated_key, nonce, ciphertext,"
                " authenticated_metadata, signature, created_at, expires_at, replay_guard, delivery_state)"
                " VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (
                    envelope_id,
                    PROTOCOL_VERSION,
                    message_id,
                    envelope["sender_identity_id"],
                    envelope.get("recipient_identity_id"),
                    envelope.get("group_id"),
                    envelope["source_domain_id"],
                    envelope["target_domain_id"],
                    message_type,
                    envelope.get("encryption_suite")
                    or (
                        "MLS_128_DHKEMX25519_CHACHA20POLY1305_SHA256_Ed25519"
                        if is_mls
                        else "HPKE_X25519_HKDF_SHA256_CHACHA20POLY1305"
                    ),
                    sender_key_id,
                    recipient_key_id or None,
                    envelope.get("group_epoch"),
                    key_version,
                    envelope.get("encapsulated_key"),
                    envelope.get("nonce") or new_id("n-"),
                    ciphertext_bytes,
                    aad.decode("utf-8"),
                    envelope.get("signature") or "",
                    envelope.get("created_at") or now,
                    envelope.get("expires_at"),
                    message_id,
                    "stored",
                ),
            )
            self.audit.record(
                actor_id,
                "vault.envelope.store",
                "encrypted_envelope",
                envelope_id,
                domain_id=envelope["target_domain_id"],
                detail={"message_id": message_id, "ciphertext_only": True},
                conn=conn,
            )
        return self.get_envelope(envelope_id)

    def get_envelope(self, envelope_id: str) -> dict[str, Any]:
        row = self.store.execute_one("SELECT * FROM encrypted_envelopes WHERE envelope_id=?", (envelope_id,))
        if not row:
            raise NotFound("envelope not found", envelope_id=envelope_id)
        out = dict(row)
        out["ciphertext"] = bytes(out["ciphertext"]).decode("utf-8") if isinstance(out["ciphertext"], (bytes, memoryview)) else out["ciphertext"]
        return out

    def server_decrypt_forbidden(self, *_args, **_kwargs) -> None:
        raise Forbidden("control plane cannot decrypt user end-to-end payloads")

    def upsert_group(
        self,
        actor_id: str,
        *,
        group_id: str,
        domain_id: str,
        epoch: int,
        member_identity_ids: list[str] | None = None,
        last_commit_message_id: str | None = None,
        state_ref: str = "sidecar-local",
    ) -> dict[str, Any]:
        if not group_id.strip():
            raise ValidationError("group_id required")
        policy = self.get_domain_policy(domain_id)
        allowed = bool((policy.get("recovery_policy") or {}).get("server_group_state_allowed"))
        if state_ref != "sidecar-local" and (
            policy["governance_mode"] in ("personal", "sovereign") or not allowed
        ):
            raise Forbidden("server MLS group state not allowed for this governance mode")
        now = utc_now()
        members = json.dumps(member_identity_ids or [], ensure_ascii=False)
        state_hash = hashlib.sha256(f"{group_id}:{epoch}:{members}".encode("utf-8")).hexdigest()
        existing = self.store.execute_one("SELECT group_id FROM vault_groups WHERE group_id=?", (group_id,))
        with self.store.tx() as conn:
            if existing:
                conn.execute(
                    "UPDATE vault_groups SET epoch=?, state_ref=?, state_hash=?, updated_at=?, last_commit_message_id=? WHERE group_id=?",
                    (epoch, state_ref, state_hash, now, last_commit_message_id, group_id),
                )
            else:
                conn.execute(
                    "INSERT INTO vault_groups(group_id, domain_id, state_ref, epoch, ciphersuite, state_hash,"
                    " created_at, updated_at, last_commit_message_id) VALUES (?,?,?,?,?,?,?,?,?)",
                    (
                        group_id,
                        domain_id,
                        state_ref,
                        epoch,
                        "MLS_128_DHKEMX25519_CHACHA20POLY1305_SHA256_Ed25519",
                        state_hash,
                        now,
                        now,
                        last_commit_message_id,
                    ),
                )
            self.audit.record(
                actor_id,
                "vault.group.upsert",
                "vault_group",
                group_id,
                domain_id=domain_id,
                detail={"epoch": epoch, "members": member_identity_ids or [], "secrets_stored": False},
                conn=conn,
            )
        return self.get_group(group_id)

    def get_group(self, group_id: str) -> dict[str, Any]:
        row = self.store.execute_one("SELECT * FROM vault_groups WHERE group_id=?", (group_id,))
        if not row:
            raise NotFound("group not found", group_id=group_id)
        return dict(row)

    def list_group_envelopes(self, group_id: str, limit: int = 100) -> list[dict[str, Any]]:
        rows = self.store.execute(
            "SELECT * FROM encrypted_envelopes WHERE group_id=? ORDER BY created_at DESC LIMIT ?",
            (group_id, limit),
        )
        out = []
        for row in rows:
            item = dict(row)
            raw = item.get("ciphertext")
            if isinstance(raw, (bytes, memoryview)):
                item["ciphertext"] = bytes(raw).decode("utf-8")
            out.append(item)
        return out

    def list_envelopes(self, *, domain_id: str | None = None, limit: int = 100) -> list[dict[str, Any]]:
        if domain_id:
            rows = self.store.execute(
                "SELECT * FROM encrypted_envelopes WHERE source_domain_id=? OR target_domain_id=? ORDER BY created_at DESC LIMIT ?",
                (domain_id, domain_id, limit),
            )
        else:
            rows = self.store.execute("SELECT * FROM encrypted_envelopes ORDER BY created_at DESC LIMIT ?", (limit,))
        out = []
        for row in rows:
            item = dict(row)
            raw = item.get("ciphertext")
            if isinstance(raw, (bytes, memoryview)):
                item["ciphertext"] = bytes(raw).decode("utf-8")
            out.append(item)
        return out

    def export_public_recovery(self, actor_id: str, domain_id: str) -> dict[str, Any]:
        policy = self.get_domain_policy(domain_id)
        keys = self.list_keys(domain_id=domain_id)
        envelopes = self.list_envelopes(domain_id=domain_id)
        bundle = {
            "protocol_version": PROTOCOL_VERSION,
            "kind": "vault-public-recovery",
            "domain_id": domain_id,
            "policy": policy,
            "keys": keys,
            "envelopes": envelopes,
            "private_keys_included": False,
            "note": "ciphertext and public keys only; sidecar secrets stay on the endpoint",
        }
        self.audit.record(
            actor_id,
            "vault.recovery.export_public",
            "domain_vault",
            domain_id,
            domain_id=domain_id,
            detail={"key_count": len(keys), "envelope_count": len(envelopes)},
        )
        return bundle

    def security_status(self, *, repo_root: Path | None = None) -> dict[str, Any]:
        attestations = [dict(r) for r in self.store.execute(
            "SELECT * FROM independent_audit_attestations ORDER BY created_at DESC"
        )]
        audit = independent_audit_baseline()
        if attestations:
            audit["status"] = "attestation_attached_pending_review"
            audit["attestation_count"] = len(attestations)
        return {
            "hsm": hsm_status(),
            "independent_audit": audit,
            "attestations": attestations,
            "production_clearance": False,
        }

    def attach_independent_audit(self, actor_id: str, payload: dict[str, Any]) -> dict[str, Any]:
        try:
            row = validate_attestation(payload)
        except ValueError as e:
            raise ValidationError(str(e)) from e
        with self.store.tx() as conn:
            conn.execute(
                "INSERT INTO independent_audit_attestations(attestation_id, auditor_org, report_sha256,"
                " report_uri, scope, verdict, created_at, actor_id) VALUES (?,?,?,?,?,?,?,?)",
                (
                    row["attestation_id"],
                    row["auditor_org"],
                    row["report_sha256"],
                    row.get("report_uri"),
                    row["scope"],
                    row["verdict"],
                    row["created_at"],
                    actor_id,
                ),
            )
            self.audit.record(
                actor_id,
                "vault.audit.attestation.attach",
                "independent_audit",
                row["attestation_id"],
                detail={"auditor_org": row["auditor_org"], "verdict": row["verdict"]},
                conn=conn,
            )
        return row

    def wrap_managed_secret(self, actor_id: str, *, domain_id: str, reference: str, secret: bytes) -> dict[str, Any]:
        policy = self.get_domain_policy(domain_id)
        if policy["governance_mode"] in ("personal", "sovereign"):
            raise Forbidden("server HSM wrap is not allowed in personal/sovereign mode")
        if not (policy.get("recovery_policy") or {}).get("managed_crypto_allowed"):
            raise Forbidden("managed crypto is not enabled")
        if not self.hsm_provider.available():
            raise Forbidden("PKCS#11 HSM module is not present")
        try:
            handle = self.hsm_provider.store_secret(
                StoredSecretRef(provider="pkcs11", reference=reference, domain_id=domain_id),
                secret,
            )
        except HsmUnavailable as e:
            raise Forbidden(str(e)) from e
        self.audit.record(
            actor_id,
            "vault.hsm.wrap",
            "hsm_secret",
            reference,
            domain_id=domain_id,
            detail={"handle": handle, "bytes": len(secret)},
        )
        return {"ok": True, "handle": handle, "hardware_hsm": self.hsm_provider.describe()["hardware_hsm"]}

    def evidence_pack(self, repo_root: Path) -> dict[str, Any]:
        return generate_evidence_pack(repo_root)

