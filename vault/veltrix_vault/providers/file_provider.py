from __future__ import annotations

import hashlib
from pathlib import Path

from .base import SecureKeyProvider, StoredSecretRef


class EncryptedFileProvider(SecureKeyProvider):
    provider_name = "encrypted-file"

    def __init__(self, base_dir: str | Path):
        self.base_dir = Path(base_dir)
        self.base_dir.mkdir(parents=True, exist_ok=True)

    def _path(self, reference: str) -> Path:
        digest = hashlib.sha256(reference.encode("utf-8")).hexdigest()
        return self.base_dir / f"{digest}.bin"

    def store_secret(self, reference: StoredSecretRef, secret: bytes) -> str:
        path = self._path(reference.reference)
        path.write_bytes(secret)
        path.chmod(0o600)
        return reference.reference

    def load_secret(self, reference: str) -> bytes:
        return self._path(reference).read_bytes()

    def delete_secret(self, reference: str) -> None:
        path = self._path(reference)
        if path.exists():
            path.unlink()
