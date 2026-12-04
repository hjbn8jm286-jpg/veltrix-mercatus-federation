"""Real WebSocket Pulse tests (stdlib RFC6455 client)."""
from __future__ import annotations

import json
import os
import socket
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / p) for p in ("core", "genesis", "identity", "vault", "pulse")]

from veltrix_federation_core.config import load_config  # noqa: E402
from veltrix_federation_core.server import create_server  # noqa: E402
from veltrix_pulse.websocket import (  # noqa: E402
    OP_CLOSE,
    OP_PING,
    OP_PONG,
    OP_TEXT,
    accept_key,
    encode_frame,
    read_frame,
)


class _WsConn:
    def __init__(self, sock: socket.socket, buf: bytes = b""):
        self.sock = sock
        self.buf = buf

    def _fill(self, n: int, timeout: float) -> None:
        self.sock.settimeout(timeout)
        while len(self.buf) < n:
            chunk = self.sock.recv(max(4096, n - len(self.buf)))
            if not chunk:
                raise ConnectionError("websocket closed")
            self.buf += chunk

    def read_frame(self, timeout: float = 5.0):
        # Parse from local buffer first (welcome may share TCP segment with HTTP 101).
        self.sock.settimeout(timeout)
        while True:
            if len(self.buf) < 2:
                self._fill(2, timeout)
            hdr0, hdr1 = self.buf[0], self.buf[1]
            opcode = hdr0 & 0x0F
            masked = bool(hdr1 & 0x80)
            length = hdr1 & 0x7F
            offset = 2
            if length == 126:
                self._fill(offset + 2, timeout)
                length = int.from_bytes(self.buf[offset : offset + 2], "big")
                offset += 2
            elif length == 127:
                self._fill(offset + 8, timeout)
                length = int.from_bytes(self.buf[offset : offset + 8], "big")
                offset += 8
            if masked:
                self._fill(offset + 4 + length, timeout)
                mask_key = self.buf[offset : offset + 4]
                offset += 4
                payload = bytes(
                    b ^ mask_key[i % 4]
                    for i, b in enumerate(self.buf[offset : offset + length])
                )
                offset += length
            else:
                self._fill(offset + length, timeout)
                payload = self.buf[offset : offset + length]
                offset += length
            self.buf = self.buf[offset:]
            return opcode, payload


def _ws_connect(host: str, port: int, path: str, token: str, domain_id: str) -> _WsConn:
    key = "dGhlIHNhbXBsZSBub25jZQ=="
    sock = socket.create_connection((host, port), timeout=5)
    req = (
        f"GET {path}?domain_id={domain_id}&access_token={token} HTTP/1.1\r\n"
        f"Host: {host}:{port}\r\n"
        "Upgrade: websocket\r\n"
        "Connection: Upgrade\r\n"
        f"Sec-WebSocket-Key: {key}\r\n"
        "Sec-WebSocket-Version: 13\r\n"
        f"Authorization: Bearer {token}\r\n"
        "\r\n"
    )
    sock.sendall(req.encode())
    buf = b""
    while b"\r\n\r\n" not in buf:
        chunk = sock.recv(4096)
        if not chunk:
            raise RuntimeError("no handshake response")
        buf += chunk
    head, _, rest = buf.partition(b"\r\n\r\n")
    if b"101" not in head.split(b"\r\n", 1)[0]:
        raise RuntimeError(head.decode("utf-8", errors="replace"))
    expected = accept_key(key)
    if expected.encode() not in head:
        raise RuntimeError("bad accept key")
    return _WsConn(sock, rest)


def _recv_json(conn: _WsConn, timeout=5.0):
    while True:
        opcode, payload = conn.read_frame(timeout=timeout)
        if opcode == OP_PING:
            conn.sock.sendall(encode_frame(payload, opcode=OP_PONG, mask=True))
            continue
        if opcode == OP_CLOSE:
            return {"type": "closed"}
        if opcode == OP_TEXT:
            return json.loads(payload.decode("utf-8"))


def _send_json(conn: _WsConn, obj):
    conn.sock.sendall(encode_frame(json.dumps(obj).encode("utf-8"), opcode=OP_TEXT, mask=True))


@unittest.skipUnless(os.environ.get("VF_PULSE_NATS_TEST", "1") == "1", "nats optional")
class TestPulseWebSocket(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        os.environ.pop("VF_CONFIG", None)
        cls.tmp = tempfile.TemporaryDirectory()
        cfg = load_config()
        cfg["server"] = {"host": "127.0.0.1", "port": 8799, "bind_public": False}
        cfg["genesis"] = {"data_dir": cls.tmp.name}
        cfg["pulse"] = {
            "connect_broker": True,
            "broker_url": os.environ.get("VF_NATS_URL", "nats://127.0.0.1:4222"),
        }
        try:
            cls.httpd = create_server(cfg)
        except Exception as e:
            cls.tmp.cleanup()
            raise unittest.SkipTest(f"server/broker unavailable: {e}") from e
        cls.thread = threading.Thread(target=cls.httpd.serve_forever, daemon=True)
        cls.thread.start()
        time.sleep(0.4)
        # Verify broker
        with urllib.request.urlopen("http://127.0.0.1:8799/v1/pulse/health", timeout=5) as resp:
            health = json.loads(resp.read().decode())
        if not health.get("broker", {}).get("ok"):
            cls.httpd.shutdown()
            cls.tmp.cleanup()
            raise unittest.SkipTest("broker not connected")

    @classmethod
    def tearDownClass(cls):
        try:
            cls.httpd.shutdown()
            cls.httpd.server_close()
        except Exception:
            pass
        cls.tmp.cleanup()

    def test_ws_welcome_subscribe_publish_push(self):
        conn_b = _ws_connect("127.0.0.1", 8799, "/v1/pulse/ws", "dev-operator-b-token", "dom-ws")
        welcome = _recv_json(conn_b)
        # offline_batch may precede or follow; drain until welcome
        while welcome.get("type") == "offline_batch":
            welcome = _recv_json(conn_b)
        self.assertEqual(welcome.get("type"), "welcome")
        self.assertFalse(welcome.get("plaintext_transport"))
        self.assertFalse(welcome.get("holds_user_private_keys"))
        _send_json(
            conn_b,
            {
                "type": "subscribe",
                "subject_pattern": "vf.v1.dom-ws.direct.prin-operator-b",
                "channel_type": "reliable",
            },
        )
        sub = _recv_json(conn_b)
        while sub.get("type") == "offline_batch":
            sub = _recv_json(conn_b)
        self.assertEqual(sub.get("type"), "subscribed")

        conn_a = _ws_connect("127.0.0.1", 8799, "/v1/pulse/ws", "dev-operator-a-token", "dom-ws")
        welcome_a = _recv_json(conn_a)
        while welcome_a.get("type") == "offline_batch":
            welcome_a = _recv_json(conn_a)
        self.assertEqual(welcome_a.get("type"), "welcome")
        _send_json(
            conn_a,
            {
                "type": "publish",
                "envelope": {
                    "sender_identity_id": "prin-operator-a",
                    "recipient_identity_id": "prin-operator-b",
                    "source_domain_id": "dom-ws",
                    "target_domain_id": "dom-ws",
                    "channel_type": "reliable",
                    "ciphertext": "ws-cipher-aabbcc",
                    "encryption_metadata": {"alg": "opaque-test"},
                },
            },
        )
        pub = _recv_json(conn_a)
        while pub.get("type") == "offline_batch":
            pub = _recv_json(conn_a)
        self.assertEqual(pub.get("type"), "published")
        self.assertTrue(pub.get("result", {}).get("ok"))

        deadline = time.time() + 5
        pushed = None
        while time.time() < deadline:
            msg = _recv_json(conn_b, timeout=2)
            if msg.get("type") == "message":
                pushed = msg
                break
            if msg.get("type") in ("offline_batch", "subscribed"):
                continue
        self.assertIsNotNone(pushed)
        self.assertEqual(pushed["ciphertext"], "ws-cipher-aabbcc")
        self.assertNotIn("plaintext", pushed)

        _send_json(
            conn_a,
            {
                "type": "publish",
                "envelope": {
                    "sender_identity_id": "prin-operator-a",
                    "recipient_identity_id": "prin-operator-b",
                    "source_domain_id": "dom-ws",
                    "target_domain_id": "dom-ws",
                    "ciphertext": "x",
                    "plaintext": "nope",
                },
            },
        )
        err = _recv_json(conn_a)
        self.assertEqual(err.get("type"), "error")

        _send_json(conn_a, {"type": "ping"})
        pong = _recv_json(conn_a)
        self.assertEqual(pong.get("type"), "pong")

        conn_a.sock.sendall(encode_frame(b"", opcode=OP_CLOSE, mask=True))
        conn_b.sock.sendall(encode_frame(b"", opcode=OP_CLOSE, mask=True))
        conn_a.sock.close()
        conn_b.sock.close()

    def test_ws_rejects_http_get_without_upgrade(self):
        req = urllib.request.Request("http://127.0.0.1:8799/v1/pulse/ws?domain_id=dom-ws")
        try:
            urllib.request.urlopen(req, timeout=3)
            self.fail("expected error")
        except urllib.error.HTTPError as e:
            self.assertIn(e.code, (400, 401))


if __name__ == "__main__":
    unittest.main()
