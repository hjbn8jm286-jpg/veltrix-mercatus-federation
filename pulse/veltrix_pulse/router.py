from __future__ import annotations

from typing import Any

from .envelope import subject_for


class RouterError(ValueError):
    pass


class DomainRouter:
    """Pulse Domain Router — immutable domain/identity IDs, no Phase 6 cross-domain."""

    def resolve(self, envelope: dict[str, Any]) -> str:
        if envelope["source_domain_id"] != envelope["target_domain_id"]:
            raise RouterError("cross-domain federation routing deferred to Phase 6")
        subject = envelope.get("subject") or subject_for(envelope)
        if not subject.startswith(f"vf.v1.{envelope['target_domain_id']}."):
            raise RouterError("subject escapes domain namespace")
        return subject

    def inbox_subject(self, domain_id: str, identity_id: str) -> str:
        return f"vf.v1.{domain_id}.direct.{identity_id}"

    def group_subject(self, domain_id: str, group_id: str) -> str:
        return f"vf.v1.{domain_id}.group.{group_id}"
