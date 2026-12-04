from __future__ import annotations

from dataclasses import dataclass
from typing import Protocol


@dataclass(frozen=True)
class StoredSecretRef:
    provider: str
    reference: str
    owner_identity_id: str | None = None
    domain_id: str | None = None
    group_id: str | None = None


class SecureKeyProvider(Protocol):
    provider_name: str

    def store_secret(self, reference: StoredSecretRef, secret: bytes) -> str: ...

    def load_secret(self, reference: str) -> bytes: ...

    def delete_secret(self, reference: str) -> None: ...
