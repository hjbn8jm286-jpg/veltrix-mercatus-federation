from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any

from .authorization import AuthzError, PulseAuthorizer
from .broker import BrokerConfig, PulseBroker
from .deduplication import DedupeIndex
from .delivery import DeliveryEngine
from .envelope import EnvelopeError, build_envelope, wire_payload
from .metrics import PulseMetrics
from .presence import PresenceService
from .queue import OfflineQueue
from .resource_guard import ResourceGuard, ResourceGuardError
from .router import DomainRouter, RouterError
from .session import SessionService
from .store import Store, new_id, utc_now
from .subscription import SubscriptionService


class PulseError(Exception):
    def __init__(self, message: str, code: str = "pulse_error", http: int = 400):
        super().__init__(message)
        self.message = message
        self.code = code
        self.http = http


class PulseEngine:
    """Pulse 0.1 control plane. Routes ciphertext only; never holds user E2E private keys."""

    def __init__(
        self,
        store: Store,
        *,
        broker: PulseBroker | None = None,
        broker_url: str | None = None,
        connect_broker: bool = True,
        identity_engine=None,
        genesis_engine=None,
        vault_engine=None,
        sovereign_engine=None,
    ):
        self.store = store
        self.identity = identity_engine
        self.genesis = genesis_engine
        self.vault = vault_engine
        self.sovereign = sovereign_engine
        self.authz = PulseAuthorizer(identity_engine=identity_engine, genesis_engine=genesis_engine)
        self.router = DomainRouter()
        self.delivery = DeliveryEngine(store)
        self.dedupe = DedupeIndex(store)
        self.presence = PresenceService(store)
        self.sessions = SessionService(store)
        self.subscriptions = SubscriptionService(store)
        self.offline = OfflineQueue(store)
        self.guard = ResourceGuard(store)
        self.metrics = PulseMetrics(store)
        self.broker = broker
        self._broker_owned = False
        self.on_published = None  # optional Callable[[dict, dict], None] for WS fanout
        if broker is None and connect_broker:
            cfg = BrokerConfig(url=broker_url or "nats://127.0.0.1:4222")
            self.broker = PulseBroker(cfg)
            self._broker_owned = True
            try:
                self.broker.start()
            except Exception as e:
                # Allow control-plane boot without broker for unit tests; health reports degraded.
                self._broker_error = str(e)
                self.broker = None
                self._broker_owned = False
            else:
                self._broker_error = None
        else:
            self._broker_error = None

    def close(self) -> None:
        if self._broker_owned and self.broker:
            self.broker.close()

    def audit(self, actor_id: str, action: str, object_type: str, object_id: str, *, domain_id: str | None = None, detail: dict | None = None) -> None:
        with self.store.tx() as conn:
            conn.execute(
                "INSERT INTO pulse_audit(event_id, ts, actor_id, action, object_type, object_id, domain_id, detail) VALUES (?,?,?,?,?,?,?,?)",
                (new_id("paud-"), utc_now(), actor_id, action, object_type, object_id, domain_id, Store.dumps(detail or {})),
            )

    def publish(self, actor_id: str, raw: dict[str, Any], *, federation_ingress_actor: str | None = None) -> dict[str, Any]:
        t0 = time.perf_counter()
        try:
            env = build_envelope(raw)
        except EnvelopeError as e:
            raise PulseError(str(e), code="envelope_invalid", http=400) from e
        try:
            if federation_ingress_actor is None:
                self.authz.assert_publish(actor_id, env)
            else:
                self.authz.require_actor(federation_ingress_actor)
                if env["source_domain_id"] != env["target_domain_id"]:
                    raise AuthzError("federation ingress must target local domain")
            if self.sovereign is not None:
                # Publish-time Sovereign check; verified Treaty ingress checks local gateway identity.
                sov_actor = federation_ingress_actor or actor_id
                self.sovereign.assert_pulse_publish(sov_actor, env["source_domain_id"])
            subject = self.router.resolve(env)
            env["subject"] = subject
            self.guard.check_message(
                identity_id=env["sender_identity_id"],
                domain_id=env["source_domain_id"],
                size_bytes=env["size_bytes"],
            )
        except (AuthzError, RouterError, ResourceGuardError, PermissionError) as e:
            raise PulseError(str(e), code="forbidden", http=403) from e
        except Exception as e:
            # Sovereign Forbidden etc.
            if e.__class__.__name__ in ("Forbidden", "DenyByDefault") or "sovereign" in type(e).__module__:
                raise PulseError(str(e), code="sovereign_denied", http=403) from e
            raise

        dedupe_key = f"msg:{env['message_id']}"
        if self.dedupe.seen(dedupe_key):
            existing = self.delivery.get(env["message_id"])
            return {"ok": True, "duplicate": True, "message": existing}
        self.dedupe.remember(dedupe_key, env["message_id"])

        try:
            self.offline.check_capacity(env)
        except RuntimeError as e:
            raise PulseError(str(e), code="offline_queue_full", http=429) from e

        # Persist ciphertext metadata locally (control-plane metadata store).
        with self.store.tx() as conn:
            conn.execute(
                "INSERT INTO pulse_messages("
                "message_id, correlation_id, causation_id, sender_identity_id, recipient_identity_id,"
                "source_domain_id, target_domain_id, group_id, channel_type, message_type, priority,"
                "created_at, expires_at, delivery_policy, sequence_number, trace_id, subject,"
                "encryption_metadata, ciphertext, signature, delivery_state, broker_seq, size_bytes"
                ") VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (
                    env["message_id"],
                    env.get("correlation_id"),
                    env.get("causation_id"),
                    env["sender_identity_id"],
                    env.get("recipient_identity_id"),
                    env["source_domain_id"],
                    env["target_domain_id"],
                    env.get("group_id"),
                    env["channel_type"],
                    env["message_type"],
                    env["priority"],
                    env["created_at"],
                    env.get("expires_at"),
                    env["delivery_policy"],
                    env.get("sequence_number"),
                    env.get("trace_id"),
                    env["subject"],
                    Store.dumps(env["encryption_metadata"]),
                    env["ciphertext"],
                    env["signature"],
                    "accepted",
                    None,
                    env["size_bytes"],
                ),
            )
        self.delivery.set_status(env["message_id"], "accepted")
        self.offline.enqueue_meta(env)

        payload = wire_payload(env)
        broker_seq = None
        if self.broker is None:
            raise PulseError(
                f"broker unavailable: {self._broker_error or 'not connected'}",
                code="broker_unavailable",
                http=503,
            )
        t_broker = time.perf_counter()
        if env["channel_type"] == "fast":
            self.broker.publish_core(env["subject"], payload)
            self.delivery.set_status(env["message_id"], "delivered")
        else:
            ack = self.broker.publish_js(env["subject"], payload, msg_id=env["message_id"])
            broker_seq = ack.get("seq")
            with self.store.tx() as conn:
                conn.execute(
                    "UPDATE pulse_messages SET broker_seq=?, delivery_state=? WHERE message_id=?",
                    (broker_seq, "persisted", env["message_id"]),
                )
            self.delivery.set_status(env["message_id"], "persisted")
        self.metrics.observe("broker_publish_ms", (time.perf_counter() - t_broker) * 1000)
        self.metrics.observe("publish_e2e_control_ms", (time.perf_counter() - t0) * 1000)
        self.metrics.incr("messages_published")
        self.audit(
            actor_id,
            "pulse.publish",
            "message",
            env["message_id"],
            domain_id=env["source_domain_id"],
            detail={"channel": env["channel_type"], "subject": env["subject"], "size": env["size_bytes"]},
        )
        status = self.delivery.get(env["message_id"])
        if self.on_published:
            try:
                self.on_published(status, env)
            except Exception:
                pass
        return {"ok": True, "duplicate": False, "message": status, "broker_seq": broker_seq}

    def message_status(self, actor_id: str, message_id: str) -> dict[str, Any]:
        self.authz.require_actor(actor_id)
        try:
            return self.delivery.get(message_id)
        except KeyError as e:
            raise PulseError("message not found", code="not_found", http=404) from e

    def ack(self, actor_id: str, message_id: str, level: str = "acknowledged") -> dict[str, Any]:
        try:
            out = self.delivery.ack(message_id, actor_id=actor_id, level=level)
        except KeyError as e:
            raise PulseError("message not found", code="not_found", http=404) from e
        except PermissionError as e:
            raise PulseError(str(e), code="forbidden", http=403) from e
        self.audit(actor_id, f"pulse.ack.{level}", "message", message_id)
        return out

    def inbox(self, actor_id: str, *, limit: int = 100) -> list[dict[str, Any]]:
        self.authz.assert_inbox(actor_id, actor_id)
        return self.offline.pending(actor_id, limit=limit)

    def open_session(self, actor_id: str, body: dict[str, Any]) -> dict[str, Any]:
        domain_id = str(body.get("domain_id") or "")
        if not domain_id:
            raise PulseError("domain_id required", code="validation", http=400)
        try:
            self.guard.check_session(domain_id)
        except ResourceGuardError as e:
            raise PulseError(str(e), code="quota", http=429) from e
        sess = self.sessions.open(
            identity_id=actor_id,
            domain_id=domain_id,
            node_id=body.get("node_id"),
            capabilities=body.get("capabilities"),
        )
        self.presence.heartbeat(actor_id, domain_id, state="online", node_id=sess["node_id"])
        self.audit(actor_id, "pulse.session.open", "session", sess["session_id"], domain_id=domain_id)
        return sess

    def close_session(self, actor_id: str, session_id: str) -> dict[str, Any]:
        sess = self.sessions.assert_open(session_id, actor_id)
        out = self.sessions.close(session_id)
        self.presence.heartbeat(actor_id, sess["domain_id"], state="offline", node_id=sess["node_id"])
        return out

    def subscribe(self, actor_id: str, body: dict[str, Any]) -> dict[str, Any]:
        domain_id = str(body.get("domain_id") or "")
        pattern = str(body.get("subject_pattern") or "")
        channel = str(body.get("channel_type") or "reliable")
        try:
            self.authz.assert_subscribe(actor_id, domain_id, pattern)
            if self.sovereign is not None:
                self.sovereign.assert_pulse_subscribe(actor_id, domain_id)
            self.guard.check_subscription(actor_id)
        except (AuthzError, ResourceGuardError) as e:
            raise PulseError(str(e), code="forbidden", http=403) from e
        sub = self.subscriptions.create(
            identity_id=actor_id,
            domain_id=domain_id,
            subject_pattern=pattern,
            channel_type=channel,
        )
        self.audit(actor_id, "pulse.subscribe", "subscription", sub["subscription_id"], domain_id=domain_id)
        return sub

    def unsubscribe(self, actor_id: str, subscription_id: str) -> None:
        sub = self.subscriptions.get(subscription_id)
        if sub["identity_id"] != actor_id and not actor_id.startswith("prin-operator"):
            raise PulseError("forbidden", code="forbidden", http=403)
        self.subscriptions.delete(subscription_id)

    def presence_list(self, actor_id: str, domain_id: str) -> list[dict[str, Any]]:
        self.authz.require_actor(actor_id)
        return self.presence.list_domain(domain_id)

    def queues(self, actor_id: str) -> dict[str, Any]:
        pending = self.offline.pending(actor_id, limit=1)
        row = self.store.execute_one(
            "SELECT COUNT(*) AS c FROM pulse_messages WHERE recipient_identity_id=? AND delivery_state IN ('accepted','persisted','delivered')",
            (actor_id,),
        )
        return {"identity_id": actor_id, "pending": int(row["c"]) if row else 0, "sample": pending}

    def health(self) -> dict[str, Any]:
        broker_h = self.broker.health() if self.broker else {"ok": False, "error": self._broker_error, "holds_user_private_keys": False}
        return {
            "ok": True,
            "service": "veltrix-pulse",
            "version": "0.1.0",
            "broker": broker_h,
            "holds_user_private_keys": False,
            "plaintext_transport": False,
            "hardware_hsm": False,
            "audit_status": "not_performed",
            "production_clearance": False,
        }

    def metrics_snapshot(self) -> dict[str, Any]:
        snap = self.metrics.snapshot()
        snap["broker"] = self.broker.health() if self.broker else {"ok": False}
        return snap

    def audit_list(self, actor_id: str, *, limit: int = 100) -> list[dict[str, Any]]:
        self.authz.require_actor(actor_id)
        # Operators see all; others see own.
        if actor_id.startswith("prin-operator") or actor_id.startswith("dev-operator"):
            rows = self.store.execute(
                "SELECT * FROM pulse_audit ORDER BY ts DESC LIMIT ?",
                (limit,),
            )
        else:
            rows = self.store.execute(
                "SELECT * FROM pulse_audit WHERE actor_id=? ORDER BY ts DESC LIMIT ?",
                (actor_id, limit),
            )
        out = []
        for r in rows:
            item = dict(r)
            item["detail"] = json.loads(item["detail"])
            out.append(item)
        return out
