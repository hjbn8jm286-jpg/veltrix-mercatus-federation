from __future__ import annotations

import subprocess

from .base import SecureKeyProvider, StoredSecretRef


class MacOSKeychainProvider(SecureKeyProvider):
    provider_name = "macos-keychain"

    def __init__(self, *, service: str = "veltrix-federation.vault"):
        self.service = service

    def store_secret(self, reference: StoredSecretRef, secret: bytes) -> str:
        value = secret.hex()
        subprocess.run(
            [
                "security",
                "add-generic-password",
                "-U",
                "-a",
                reference.reference,
                "-s",
                self.service,
                "-w",
                value,
            ],
            check=True,
            capture_output=True,
            text=True,
        )
        return reference.reference

    def load_secret(self, reference: str) -> bytes:
        res = subprocess.run(
            ["security", "find-generic-password", "-a", reference, "-s", self.service, "-w"],
            check=True,
            capture_output=True,
            text=True,
        )
        return bytes.fromhex(res.stdout.strip())

    def delete_secret(self, reference: str) -> None:
        subprocess.run(
            ["security", "delete-generic-password", "-a", reference, "-s", self.service],
            check=True,
            capture_output=True,
            text=True,
        )
