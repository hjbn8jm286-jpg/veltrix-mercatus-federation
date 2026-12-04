"""Transactional outbox / inbox / receipts — at-least-once + idempotency."""
from __future__ import annotations
import json, uuid
from datetime import datetime, timezone, timedelta
from typing import Any, Callable
from .envelope import build_envelope, utcnow
from .errors import Conflict, Forbidden, NotFound, ValidationError
from .store import Store
from .crypto_util import digest, sign

class OutboxInbox:
    def __init__(self, store: Store):
        self.store = store

    def enqueue(self, *, treaty_id: str, target_domain_id: str, raw: dict[str, Any], origin_priv: str | None = None) -> dict[str, Any]:
        env = build_envelope({**raw, "treaty_id": treaty_id, "target_domain_id": target_domain_id})
        if origin_priv:
            env["origin_signature"] = sign(origin_priv, env["payload_digest"])
        # transactional outbox: persist before network
        for _ in self.store.transaction():
            try:
                self.store.execute(
                    """INSERT INTO outbox(outbox_id, federation_message_id, treaty_id, target_domain_id, envelope_json,
                       status, attempts, next_attempt_at, created_at, updated_at)
                       VALUES (?,?,?,?,?,?,?,?,?,?)""",
                    (f"out-{uuid.uuid4()}", env["federation_message_id"], treaty_id, target_domain_id,
                     json.dumps(env), "local_persisted", 0, utcnow(), utcnow(), utcnow()),
                )
            except Exception as e:
                raise Conflict("duplicate_outbox") from e
            self.store.execute(
                """INSERT INTO receipts(receipt_id, federation_message_id, stage, payload_digest, actor_domain_id, signature, created_at)
                   VALUES (?,?,?,?,?,?,?)""",
                (f"rcpt-{uuid.uuid4()}", env["federation_message_id"], "local_persisted", env["payload_digest"],
                 env["source_domain_id"], env.get("origin_signature") or "local", utcnow()),
            )
        return {"ok": True, "status": "local_persisted", "envelope": env}

    def pending(self, limit: int = 50) -> list[dict]:
        rows = self.store.fetchall(
            "SELECT * FROM outbox WHERE status IN ('local_persisted','failed') AND (next_attempt_at IS NULL OR next_attempt_at<=?) ORDER BY created_at LIMIT ?",
            (utcnow(), limit),
        )
        out = []
        for r in rows:
            d = dict(r); d["envelope"] = json.loads(d.pop("envelope_json")); out.append(d)
        return out

    def mark_attempt(self, federation_message_id: str, *, ok: bool, error: str | None = None, remote_stage: str | None = None) -> None:
        row = self.store.fetchone("SELECT * FROM outbox WHERE federation_message_id=?", (federation_message_id,))
        if not row:
            return
        attempts = int(row["attempts"]) + 1
        if ok:
            status = remote_stage or "remote_gateway_received"
            self.store.execute(
                "UPDATE outbox SET status=?, attempts=?, updated_at=?, last_error=NULL WHERE federation_message_id=?",
                (status, attempts, utcnow(), federation_message_id),
            )
        else:
            # exponential backoff
            delay = min(300, 2 ** min(attempts, 8))
            nxt = (datetime.now(timezone.utc) + timedelta(seconds=delay)).isoformat()
            status = "failed" if attempts < 10 else "expired"
            self.store.execute(
                "UPDATE outbox SET status=?, attempts=?, next_attempt_at=?, updated_at=?, last_error=? WHERE federation_message_id=?",
                (status, attempts, nxt, utcnow(), error, federation_message_id),
            )

    def receive(self, envelope: dict[str, Any], *, local_domain_id: str) -> dict[str, Any]:
        mid = envelope.get("federation_message_id")
        if not mid:
            raise ValidationError("federation_message_id required")
        if envelope.get("hop_count", 0) > envelope.get("hop_limit", 1):
            raise Forbidden("hop_limit_exceeded")
        # dedupe
        if self.store.fetchone("SELECT 1 FROM dedupe WHERE dedupe_key=?", (f"fmsg:{mid}",)):
            return {"ok": True, "duplicate": True, "federation_message_id": mid, "status": "remote_persisted"}
        expected = digest({"ciphertext": envelope["encrypted_payload"]})
        if expected != envelope.get("payload_digest"):
            raise Forbidden("payload_digest_mismatch")
        for _ in self.store.transaction():
            self.store.execute(
                "INSERT INTO dedupe(dedupe_key, federation_message_id, created_at) VALUES (?,?,?)",
                (f"fmsg:{mid}", mid, utcnow()),
            )
            self.store.execute(
                """INSERT INTO inbox(inbox_id, federation_message_id, treaty_id, source_domain_id, envelope_json, status, payload_digest, created_at)
                   VALUES (?,?,?,?,?,?,?,?)""",
                (f"in-{uuid.uuid4()}", mid, envelope["treaty_id"], envelope["source_domain_id"],
                 json.dumps(envelope), "remote_persisted", envelope["payload_digest"], utcnow()),
            )
            self.store.execute(
                """INSERT INTO receipts(receipt_id, federation_message_id, stage, payload_digest, actor_domain_id, signature, created_at)
                   VALUES (?,?,?,?,?,?,?)""",
                (f"rcpt-{uuid.uuid4()}", mid, "remote_persisted", envelope["payload_digest"], local_domain_id, "gateway", utcnow()),
            )
        return {"ok": True, "duplicate": False, "federation_message_id": mid, "status": "remote_persisted",
                "payload_digest": envelope["payload_digest"]}

    def add_receipt(self, *, federation_message_id: str, stage: str, payload_digest: str,
                    actor_domain_id: str, signature: str) -> dict:
        # bind to message + digest; reject reuse across messages
        row = self.store.fetchone("SELECT * FROM inbox WHERE federation_message_id=?", (federation_message_id,))
        out = self.store.fetchone("SELECT * FROM outbox WHERE federation_message_id=?", (federation_message_id,))
        src = row or out
        if not src:
            raise NotFound("message not found for receipt")
        env = json.loads(src["envelope_json"] if "envelope_json" in src.keys() else "{}")
        if env and env.get("payload_digest") and env["payload_digest"] != payload_digest:
            raise Forbidden("receipt_digest_mismatch")
        try:
            self.store.execute(
                """INSERT INTO receipts(receipt_id, federation_message_id, stage, payload_digest, actor_domain_id, signature, created_at)
                   VALUES (?,?,?,?,?,?,?)""",
                (f"rcpt-{uuid.uuid4()}", federation_message_id, stage, payload_digest, actor_domain_id, signature, utcnow()),
            )
        except Exception as e:
            raise Conflict("duplicate_receipt") from e
        return {"ok": True, "federation_message_id": federation_message_id, "stage": stage}

    def message_status(self, federation_message_id: str) -> dict:
        out = self.store.fetchone("SELECT * FROM outbox WHERE federation_message_id=?", (federation_message_id,))
        inn = self.store.fetchone("SELECT * FROM inbox WHERE federation_message_id=?", (federation_message_id,))
        rcpts = [dict(r) for r in self.store.fetchall(
            "SELECT stage, actor_domain_id, created_at FROM receipts WHERE federation_message_id=? ORDER BY created_at",
            (federation_message_id,))]
        return {
            "federation_message_id": federation_message_id,
            "outbox": dict(out) if out else None,
            "inbox": dict(inn) if inn else None,
            "receipts": rcpts,
            "delivery_note": "at_least_once_not_exactly_once",
        }
