from __future__ import annotations

from typing import Any


class AuthzError(PermissionError):
    def __init__(self, message: str, **detail):
        super().__init__(message)
        self.message = message
        self.detail = detail


class PulseAuthorizer:
    """Subject and domain authorization. Complements NATS account ACLs; does not replace them."""

    def __init__(self, *, identity_engine=None, genesis_engine=None):
        self.identity = identity_engine
        self.genesis = genesis_engine

    def require_actor(self, actor_id: str) -> str:
        if not actor_id or not str(actor_id).strip():
            raise AuthzError("actor required")
        return str(actor_id).strip()

    def assert_publish(self, actor_id: str, envelope: dict[str, Any]) -> None:
        actor = self.require_actor(actor_id)
        if envelope["sender_identity_id"] != actor and not self._is_operator(actor):
            raise AuthzError("sender_identity_id must match authenticated actor", actor=actor)
        if envelope["source_domain_id"] != envelope["target_domain_id"]:
            raise AuthzError("cross-domain routing requires Phase 6 treaty; refused")
        subject = envelope["subject"]
        if subject == ">" or subject.startswith(">"):
            raise AuthzError("global wildcard publish forbidden")
        if ">" in subject.split(".")[-1] or subject.endswith(".>"):
            raise AuthzError("residual wildcard publish forbidden")

    def assert_subscribe(self, actor_id: str, domain_id: str, pattern: str) -> None:
        self.require_actor(actor_id)
        if not domain_id:
            raise AuthzError("domain_id required")
        if pattern in (">", "*.>", "*") or pattern.startswith(">"):
            raise AuthzError("global wildcard subscribe forbidden")
        if ">" in pattern:
            raise AuthzError("full residual wildcard subscribe forbidden for clients")
        if not pattern.startswith(f"vf.v1.{domain_id}."):
            raise AuthzError("subscribe pattern outside domain namespace", pattern=pattern)

    def assert_inbox(self, actor_id: str, recipient_identity_id: str | None) -> None:
        actor = self.require_actor(actor_id)
        if recipient_identity_id and recipient_identity_id != actor and not self._is_operator(actor):
            raise AuthzError("cannot read another identity inbox")

    def _is_operator(self, actor_id: str) -> bool:
        return actor_id.startswith("prin-operator") or actor_id.startswith("dev-operator")
