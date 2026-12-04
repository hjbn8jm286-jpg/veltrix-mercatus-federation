from __future__ import annotations

import hmac
import json
import os
import secrets
import socket
import subprocess
import time
from pathlib import Path
from typing import Any

from .store import new_id


class SidecarError(RuntimeError):
    pass


class EndpointSidecar:
    """Client for a local Endpoint Crypto Sidecar over a Unix domain socket."""

    def __init__(self, socket_path: str | Path, token: str):
        self.socket_path = Path(socket_path)
        self.token = token

    def call(self, op: str, payload: dict[str, Any] | None = None) -> dict[str, Any]:
        req_id = new_id("sid-")
        nonce = secrets.token_hex(16)
        ts = str(int(time.time()))
        payload_s = json.dumps(payload or {}, ensure_ascii=False, separators=(",", ":"), sort_keys=True)
        mac = hmac.new(
            self.token.encode("utf-8"),
            f"{req_id}\n{op}\n{nonce}\n{ts}\n{payload_s}".encode("utf-8"),
            "sha256",
        ).hexdigest()
        body = json.dumps(
            {"id": req_id, "op": op, "nonce": nonce, "ts": ts, "payload": payload_s, "mac": mac},
            separators=(",", ":"),
        )
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            sock.settimeout(15)
            sock.connect(str(self.socket_path))
            sock.sendall((body + "\n").encode("utf-8"))
            raw = b""
            while not raw.endswith(b"\n"):
                chunk = sock.recv(65536)
                if not chunk:
                    break
                raw += chunk
        finally:
            sock.close()
        if not raw:
            raise SidecarError("empty sidecar response")
        data = json.loads(raw.decode("utf-8"))
        if not data.get("ok"):
            raise SidecarError(str(data.get("error") or data))
        return data.get("result") or {}


def spawn_endpoint_sidecar(*, socket_path: Path, token: str, state_dir: Path) -> subprocess.Popen:
    root = Path(__file__).resolve().parents[2]
    binary = root / "vault-sidecar" / "target" / "debug" / "vault-sidecar"
    if not binary.is_file():
        subprocess.run(["cargo", "build"], cwd=root / "vault-sidecar", check=True)
    socket_path.parent.mkdir(parents=True, exist_ok=True)
    state_dir.mkdir(parents=True, exist_ok=True)
    if socket_path.exists():
        socket_path.unlink()
    proc = subprocess.Popen(
        [
            str(binary),
            "--listen",
            str(socket_path),
            "--token",
            token,
            "--state-dir",
            str(state_dir),
        ],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    deadline = time.time() + 8
    while time.time() < deadline:
        if socket_path.exists():
            return proc
        if proc.poll() is not None:
            err = (proc.stderr.read() if proc.stderr else b"").decode("utf-8", errors="replace")
            raise SidecarError(f"sidecar exited: {err}")
        time.sleep(0.05)
    proc.terminate()
    raise SidecarError("sidecar socket did not appear")
