from __future__ import annotations

import json
import socket
import threading
import time
from dataclasses import dataclass, field
from typing import Any, Callable
from urllib.parse import parse_qs, urlparse

from .engine import PulseEngine, PulseError
from .websocket import (
    OP_CLOSE,
    OP_PING,
    OP_PONG,
    OP_TEXT,
    encode_frame,
    encode_json,
    handshake_response,
    is_websocket_upgrade,
    read_frame,
)


@dataclass
class WsClient:
    identity_id: str
    domain_id: str
    sock: Any
    session_id: str | None = None
    subscriptions: set[str] = field(default_factory=set)
    last_pong_at: float = field(default_factory=time.time)
    send_lock: threading.Lock = field(default_factory=threading.Lock)
    closed: bool = False
    pending_out: int = 0
    max_pending: int = 256
    revoked: bool = False

    def send(self, obj: dict[str, Any]) -> None:
        if self.closed:
            return
        if self.pending_out >= self.max_pending:
            # Backpressure: drop fast/event pushes; never plaintext fallback.
            obj = {"type": "error", "error": "backpressure", "message": "client outbound queue full"}
        data = encode_json(obj, mask=False)
        with self.send_lock:
            try:
                self.sock.sendall(data)
                self.pending_out = max(0, self.pending_out - 1) if obj.get("type") != "error" else self.pending_out
                if obj.get("type") == "message":
                    self.pending_out += 1
            except OSError:
                self.closed = True

    def send_raw(self, frame: bytes) -> None:
        with self.send_lock:
            try:
                self.sock.sendall(frame)
            except OSError:
                self.closed = True


class PulseWsHub:
    """Authenticated WebSocket hub. Ciphertext envelopes only; no user private keys."""

    def __init__(
        self,
        engine: PulseEngine,
        *,
        resolve_actor: Callable[[dict[str, str]], str],
        is_revoked: Callable[[str], bool] | None = None,
    ):
        self.engine = engine
        self.resolve_actor = resolve_actor
        self.is_revoked = is_revoked or (lambda _id: False)
        self._clients: dict[str, list[WsClient]] = {}
        self._lock = threading.RLock()
        self._conn_count = 0

    def connection_count(self) -> int:
        with self._lock:
            return sum(len(v) for v in self._clients.values())

    def handle_http_upgrade(self, handler) -> bool:
        headers = {k: v for k, v in handler.headers.items()}
        parsed = urlparse(handler.path)
        if parsed.path != "/v1/pulse/ws":
            return False
        if not is_websocket_upgrade(headers):
            handler._send(400, {"ok": False, "error": "expected_websocket_upgrade"})
            return True
        key = headers.get("Sec-WebSocket-Key") or headers.get("sec-websocket-key") or ""
        # Authenticate before switching protocols when possible.
        qs = parse_qs(parsed.query or "")
        token = (qs.get("access_token") or qs.get("token") or [None])[0]
        auth_header = headers.get("Authorization") or headers.get("authorization")
        try:
            if token and not auth_header:
                actor = self.resolve_actor({"Authorization": f"Bearer {token}"})
            else:
                actor = self.resolve_actor(headers)
        except Exception as e:
            handler._send(401, {"ok": False, "error": "unauthorized", "message": str(e)})
            return True
        domain_id = (qs.get("domain_id") or [""])[0]
        if not domain_id:
            handler._send(400, {"ok": False, "error": "domain_id required"})
            return True
        if self.is_revoked(actor):
            handler._send(403, {"ok": False, "error": "identity_revoked"})
            return True

        sock = handler.connection
        sock.sendall(handshake_response(key))
        # Detach from HTTP server lifecycle for this request.
        handler.close_connection = True
        client = WsClient(identity_id=actor, domain_id=domain_id, sock=sock)
        try:
            sess = self.engine.open_session(actor, {"domain_id": domain_id, "capabilities": {"transport": "websocket"}})
            client.session_id = sess["session_id"]
        except PulseError as e:
            client.send({"type": "error", "error": e.code, "message": e.message})
            self._close(client)
            return True

        with self._lock:
            self._clients.setdefault(actor, []).append(client)
            self._conn_count += 1

        client.send(
            {
                "type": "welcome",
                "identity_id": actor,
                "domain_id": domain_id,
                "session_id": client.session_id,
                "holds_user_private_keys": False,
                "plaintext_transport": False,
            }
        )
        # Offline recovery of durable ciphertext.
        try:
            pending = self.engine.inbox(actor, limit=100)
            if pending:
                client.send({"type": "offline_batch", "messages": pending, "note": "ciphertext only"})
        except Exception:
            pass

        self._serve(client)
        return True

    def _serve(self, client: WsClient) -> None:
        sock = client.sock
        sock.settimeout(30.0)
        try:
            while not client.closed:
                if self.is_revoked(client.identity_id):
                    client.revoked = True
                    client.send({"type": "closed", "reason": "identity_revoked"})
                    break
                try:
                    opcode, payload = read_frame(sock)
                except socket.timeout:
                    try:
                        client.send_raw(encode_frame(b"ping", opcode=OP_PING))
                        continue
                    except Exception:
                        break
                except (ConnectionError, TimeoutError, OSError):
                    break
                if opcode == OP_CLOSE:
                    break
                if opcode == OP_PING:
                    client.send_raw(encode_frame(payload, opcode=OP_PONG))
                    client.last_pong_at = time.time()
                    continue
                if opcode == OP_PONG:
                    client.last_pong_at = time.time()
                    continue
                if opcode != OP_TEXT:
                    continue
                try:
                    msg = json.loads(payload.decode("utf-8"))
                except Exception:
                    client.send({"type": "error", "error": "invalid_json"})
                    continue
                self._dispatch(client, msg)
        finally:
            self._unregister(client)
            self._close(client)

    def _dispatch(self, client: WsClient, msg: dict[str, Any]) -> None:
        mtype = str(msg.get("type") or "")
        if mtype == "ping":
            client.send({"type": "pong", "ts": time.time()})
            self.engine.presence.heartbeat(client.identity_id, client.domain_id, state="online")
            return
        if mtype == "subscribe":
            pattern = str(msg.get("subject_pattern") or "")
            try:
                sub = self.engine.subscribe(
                    client.identity_id,
                    {
                        "domain_id": client.domain_id,
                        "subject_pattern": pattern,
                        "channel_type": msg.get("channel_type") or "reliable",
                    },
                )
                client.subscriptions.add(pattern)
                client.send({"type": "subscribed", "subscription": sub})
            except PulseError as e:
                client.send({"type": "error", "error": e.code, "message": e.message})
            return
        if mtype == "unsubscribe":
            sid = str(msg.get("subscription_id") or "")
            pattern = str(msg.get("subject_pattern") or "")
            try:
                if sid:
                    self.engine.unsubscribe(client.identity_id, sid)
                if pattern:
                    client.subscriptions.discard(pattern)
                client.send({"type": "unsubscribed", "subscription_id": sid, "subject_pattern": pattern})
            except PulseError as e:
                client.send({"type": "error", "error": e.code, "message": e.message})
            return
        if mtype == "publish":
            body = dict(msg.get("envelope") or msg)
            body.pop("type", None)
            if "ciphertext" not in body:
                client.send({"type": "error", "error": "ciphertext_required", "message": "plaintext forbidden"})
                return
            if "plaintext" in body or "private_key" in body:
                client.send({"type": "error", "error": "plaintext_forbidden"})
                return
            body.setdefault("sender_identity_id", client.identity_id)
            body.setdefault("source_domain_id", client.domain_id)
            body.setdefault("target_domain_id", client.domain_id)
            try:
                out = self.engine.publish(client.identity_id, body)
                # Fan-out happens via engine.on_published → hub.fanout_envelope.
                client.send({"type": "published", "result": out})
            except PulseError as e:
                client.send({"type": "error", "error": e.code, "message": e.message})
            return
        if mtype == "ack":
            mid = str(msg.get("message_id") or "")
            level = str(msg.get("level") or "acknowledged")
            try:
                st = self.engine.ack(client.identity_id, mid, level=level)
                client.send({"type": "acked", "status": st})
            except PulseError as e:
                client.send({"type": "error", "error": e.code, "message": e.message})
            return
        if mtype == "resume":
            try:
                pending = self.engine.inbox(client.identity_id, limit=int(msg.get("limit") or 100))
                client.send({"type": "offline_batch", "messages": pending})
            except PulseError as e:
                client.send({"type": "error", "error": e.code, "message": e.message})
            return
        client.send({"type": "error", "error": "unknown_type", "message": mtype})

    def fanout_envelope(self, status: dict[str, Any], raw_env: dict[str, Any]) -> None:
        subject = raw_env.get("subject") or ""
        if not subject and status:
            # rebuild from stored fields if needed
            pass
        ciphertext = raw_env.get("ciphertext")
        if not ciphertext:
            return
        push = {
            "type": "message",
            "message_id": status.get("message_id") or raw_env.get("message_id"),
            "subject": subject or raw_env.get("subject"),
            "channel_type": raw_env.get("channel_type"),
            "sender_identity_id": raw_env.get("sender_identity_id"),
            "recipient_identity_id": raw_env.get("recipient_identity_id"),
            "group_id": raw_env.get("group_id"),
            "encryption_metadata": raw_env.get("encryption_metadata") or {},
            "ciphertext": ciphertext,
            "signature": raw_env.get("signature"),
            "delivery_state": status.get("delivery_state"),
        }
        with self._lock:
            clients = [c for lst in self._clients.values() for c in lst]
        for c in clients:
            if c.closed or c.revoked:
                continue
            if self.is_revoked(c.identity_id):
                c.revoked = True
                c.send({"type": "closed", "reason": "identity_revoked"})
                continue
            if self._match(c, push):
                c.send(push)

    def _match(self, client: WsClient, push: dict[str, Any]) -> bool:
        rid = push.get("recipient_identity_id")
        if rid and rid == client.identity_id:
            return True
        subject = str(push.get("subject") or "")
        for pattern in client.subscriptions:
            if _subject_match(pattern, subject):
                return True
        # Group: recipient may be absent; match group subscription patterns.
        return False

    def _unregister(self, client: WsClient) -> None:
        with self._lock:
            lst = self._clients.get(client.identity_id) or []
            self._clients[client.identity_id] = [c for c in lst if c is not client]
            if not self._clients[client.identity_id]:
                self._clients.pop(client.identity_id, None)

    def _close(self, client: WsClient) -> None:
        client.closed = True
        try:
            if client.session_id:
                try:
                    self.engine.close_session(client.identity_id, client.session_id)
                except Exception:
                    pass
            client.sock.close()
        except Exception:
            pass


def _subject_match(pattern: str, subject: str) -> bool:
    if pattern == subject:
        return True
    # Limited NATS-style: only single-token * , no residual > for clients.
    if ">" in pattern:
        return False
    pp = pattern.split(".")
    ss = subject.split(".")
    if len(pp) != len(ss):
        return False
    for a, b in zip(pp, ss):
        if a == "*":
            continue
        if a != b:
            return False
    return True
