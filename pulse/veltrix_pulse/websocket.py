from __future__ import annotations

import base64
import hashlib
import json
import struct
from typing import Any


GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
OP_CONT = 0x0
OP_TEXT = 0x1
OP_BINARY = 0x2
OP_CLOSE = 0x8
OP_PING = 0x9
OP_PONG = 0xA


def accept_key(sec_websocket_key: str) -> str:
    digest = hashlib.sha1((sec_websocket_key.strip() + GUID).encode("utf-8")).digest()
    return base64.b64encode(digest).decode("ascii")


def is_websocket_upgrade(headers: dict[str, str]) -> bool:
    upgrade = (headers.get("Upgrade") or headers.get("upgrade") or "").lower()
    connection = (headers.get("Connection") or headers.get("connection") or "").lower()
    key = headers.get("Sec-WebSocket-Key") or headers.get("sec-websocket-key")
    return upgrade == "websocket" and "upgrade" in connection and bool(key)


def handshake_response(sec_websocket_key: str) -> bytes:
    ack = accept_key(sec_websocket_key)
    return (
        "HTTP/1.1 101 Switching Protocols\r\n"
        "Upgrade: websocket\r\n"
        "Connection: Upgrade\r\n"
        f"Sec-WebSocket-Accept: {ack}\r\n"
        "\r\n"
    ).encode("utf-8")


def encode_frame(payload: bytes, *, opcode: int = OP_TEXT, mask: bool = False) -> bytes:
    fin_opcode = 0x80 | (opcode & 0x0F)
    length = len(payload)
    header = bytes([fin_opcode])
    if length < 126:
        header += bytes([(0x80 if mask else 0x00) | length])
    elif length < 65536:
        header += bytes([(0x80 if mask else 0x00) | 126]) + struct.pack("!H", length)
    else:
        header += bytes([(0x80 if mask else 0x00) | 127]) + struct.pack("!Q", length)
    if mask:
        import os

        key = os.urandom(4)
        masked = bytes(b ^ key[i % 4] for i, b in enumerate(payload))
        return header + key + masked
    return header + payload


def encode_json(obj: Any, *, mask: bool = False) -> bytes:
    return encode_frame(json.dumps(obj, ensure_ascii=False, separators=(",", ":")).encode("utf-8"), mask=mask)


def _read_exact(sock, n: int) -> bytes:
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("websocket closed")
        buf += chunk
    return buf


def read_frame(sock) -> tuple[int, bytes]:
    hdr = _read_exact(sock, 2)
    opcode = hdr[0] & 0x0F
    masked = bool(hdr[1] & 0x80)
    length = hdr[1] & 0x7F
    if length == 126:
        length = struct.unpack("!H", _read_exact(sock, 2))[0]
    elif length == 127:
        length = struct.unpack("!Q", _read_exact(sock, 8))[0]
    mask_key = _read_exact(sock, 4) if masked else b""
    payload = _read_exact(sock, length) if length else b""
    if masked:
        payload = bytes(b ^ mask_key[i % 4] for i, b in enumerate(payload))
    return opcode, payload
