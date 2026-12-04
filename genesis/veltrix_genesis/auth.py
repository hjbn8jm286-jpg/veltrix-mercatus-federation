"""Phase 1 local bearer auth — NOT Identity Phase 2 cryptography."""
from __future__ import annotations

from typing import Any

from .errors import Unauthorized


class Principal:
    __slots__ = ("principal_id", "display_name", "roles", "token_id")

    def __init__(
        self,
        principal_id: str,
        display_name: str = "",
        roles: list[str] | None = None,
        token_id: str = "",
    ):
        self.principal_id = principal_id
        self.display_name = display_name or principal_id
        self.roles = list(roles or [])
        self.token_id = token_id

    @property
    def is_operator(self) -> bool:
        return "federation.operator" in self.roles


class AuthRegistry:
    """Maps opaque bearer tokens to principals from config.

    Phase 2 will replace this with cryptographic identity verification.
    Marked: identity_crypto = unimplemented.
    """

    def __init__(self, tokens: dict[str, Any] | None = None, require_auth: bool = True, identity_engine=None):
        self.require_auth = require_auth
        self.identity_engine = identity_engine
        self._tokens: dict[str, Principal] = {}
        for token, meta in (tokens or {}).items():
            if isinstance(meta, str):
                meta = {"principal_id": meta}
            pid = str(meta.get("principal_id") or "")
            if not pid:
                continue
            self._tokens[token] = Principal(
                principal_id=pid,
                display_name=str(meta.get("display_name") or pid),
                roles=list(meta.get("roles") or []),
                token_id=token[:8],
            )

    def authenticate(self, authorization_header: str | None) -> Principal:
        if not authorization_header:
            if self.require_auth:
                raise Unauthorized()
            return Principal("anonymous", roles=[])
        parts = authorization_header.strip().split(None, 1)
        if len(parts) != 2 or parts[0].lower() != "bearer":
            raise Unauthorized("expected Bearer token")
        token = parts[1].strip()
        if self.identity_engine is not None:
            sess = self.identity_engine.resolve_session(token)
            if sess:
                return Principal(
                    principal_id=sess["identity_id"],
                    display_name=sess.get("display_name") or sess["identity_id"],
                    roles=list(sess.get("roles") or []),
                    token_id=token[:8],
                )
        prin = self._tokens.get(token)
        if not prin:
            raise Unauthorized("invalid token")
        return prin
