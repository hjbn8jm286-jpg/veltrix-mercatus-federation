from __future__ import annotations

import os
import secrets
import subprocess
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from .crypto import keygen


class KeyStore:
    def __init__(self, base_dir: str | Path, *, service: str = "veltrix-federation.identity"):
        self.base_dir = Path(base_dir)
        self.base_dir.mkdir(parents=True, exist_ok=True)
        self.service = service
        self.backend = os.environ.get("VF_IDENTITY_KEY_BACKEND") or (
            "keychain" if os.uname().sysname == "Darwin" else "file"
        )

    def _key_path(self, identity_id: str, key_id: str) -> Path:
        p = self.base_dir / identity_id
        p.mkdir(parents=True, exist_ok=True)
        return p / f"{key_id}.pem"

    def _store_passphrase(self, key_id: str, passphrase: str) -> None:
        if self.backend == "keychain":
            subprocess.run(
                [
                    "security",
                    "add-generic-password",
                    "-U",
                    "-a",
                    key_id,
                    "-s",
                    self.service,
                    "-w",
                    passphrase,
                ],
                check=True,
                capture_output=True,
                text=True,
            )
            return
        fp = self.base_dir / ".passphrases"
        fp.mkdir(parents=True, exist_ok=True)
        path = fp / f"{key_id}.txt"
        path.write_text(passphrase, encoding="utf-8")
        path.chmod(0o600)

    def _load_passphrase(self, key_id: str) -> str:
        if self.backend == "keychain":
            res = subprocess.run(
                ["security", "find-generic-password", "-a", key_id, "-s", self.service, "-w"],
                check=True,
                capture_output=True,
                text=True,
            )
            return res.stdout.strip()
        path = self.base_dir / ".passphrases" / f"{key_id}.txt"
        return path.read_text(encoding="utf-8").strip()

    def generate_identity_key(self, identity_id: str, key_id: str) -> tuple[str, str]:
        private, public_b64 = keygen()
        passphrase = secrets.token_urlsafe(24)
        pem = private.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.BestAvailableEncryption(passphrase.encode("utf-8")),
        )
        path = self._key_path(identity_id, key_id)
        path.write_bytes(pem)
        path.chmod(0o600)
        self._store_passphrase(key_id, passphrase)
        return str(path), public_b64

    def load_private_key(self, identity_id: str, key_id: str) -> Ed25519PrivateKey:
        path = self._key_path(identity_id, key_id)
        pem = path.read_bytes()
        passphrase = self._load_passphrase(key_id).encode("utf-8")
        key = serialization.load_pem_private_key(pem, password=passphrase)
        assert isinstance(key, Ed25519PrivateKey)
        return key
