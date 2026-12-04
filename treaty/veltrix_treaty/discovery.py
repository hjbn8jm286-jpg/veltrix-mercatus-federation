"""Federation Discovery — discovery ≠ trust ≠ treaty."""
from __future__ import annotations
import json, uuid
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urlparse
from .crypto_util import canonical_json, digest, fingerprint, sign, verify
from .errors import Forbidden, ValidationError
from .store import Store

PROTOCOL_VERSIONS = ["0.1"]

def _utcnow():
    return datetime.now(timezone.utc).isoformat()

def _validate_endpoint(url: str, *, allow_private: bool = True) -> None:
    p = urlparse(url)
    if p.scheme not in ("http", "https"):
        raise ValidationError("endpoint must be http/https")
    host = (p.hostname or "").lower()
    if not host:
        raise ValidationError("endpoint host required")
    private_like = host in ("localhost", "127.0.0.1", "::1") or host.startswith("192.168.") or host.startswith("10.")
    if private_like and not allow_private:
        raise Forbidden("private_endpoint_not_allowed")
    # SSRF: block obvious metadata endpoints
    if host in ("169.254.169.254", "metadata.google.internal"):
        raise Forbidden("ssrf_blocked_host")

class Discovery:
    def __init__(self, store: Store, *, allow_private_endpoints: bool = True):
        self.store = store
        self.allow_private = allow_private_endpoints

    def build_descriptor(self, node: dict[str, Any], priv_key: str) -> dict[str, Any]:
        body = {
            "domain_id": node["domain_id"],
            "domain_name": node["domain_name"],
            "gateway_endpoint": node["gateway_endpoint"],
            "federation_public_key": node["federation_public_key"],
            "identity_reference": node["identity_id"],
            "supported_protocol_versions": PROTOCOL_VERSIONS,
            "supported_capabilities": node.get("capabilities") or [
                "federation.message.send","federation.message.receive","federation.treaty.negotiate"
            ],
            "certificate_fingerprint": node["certificate_fingerprint"],
            "descriptor_version": 1,
            "issued_at": _utcnow(),
            "expires_at": node.get("expires_at"),
        }
        body["signature"] = sign(priv_key, canonical_json({k: body[k] for k in body if k != "signature"}))
        return body

    def import_descriptor(self, descriptor: dict[str, Any], *, auto_trust: bool = False) -> dict[str, Any]:
        for k in ("domain_id","domain_name","gateway_endpoint","federation_public_key","identity_reference",
                  "supported_protocol_versions","certificate_fingerprint","descriptor_version","issued_at","signature"):
            if k not in descriptor:
                raise ValidationError(f"descriptor missing {k}")
        _validate_endpoint(descriptor["gateway_endpoint"], allow_private=self.allow_private)
        unsigned = {k: descriptor[k] for k in descriptor if k != "signature"}
        if not verify(descriptor["federation_public_key"], canonical_json(unsigned), descriptor["signature"]):
            raise Forbidden("descriptor_signature_invalid")
        # key change detection vs trusted
        existing_trust = self.store.fetchone(
            "SELECT public_key_fingerprint FROM trust_anchors WHERE domain_id=? AND status='active' LIMIT 1",
            (descriptor["domain_id"],),
        )
        if existing_trust and existing_trust["public_key_fingerprint"] != fingerprint(descriptor["federation_public_key"]):
            raise Forbidden("anomalous_public_key_change")
        peer_id = f"peer-{uuid.uuid4()}"
        now = _utcnow()
        self.store.execute(
            """INSERT INTO peers(peer_id, domain_id, domain_name, gateway_endpoint, federation_public_key,
               identity_reference, supported_protocol_versions, supported_capabilities, certificate_fingerprint,
               descriptor_version, issued_at, expires_at, signature, trust_status, created_at, updated_at)
               VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
               ON CONFLICT(domain_id) DO UPDATE SET
                 domain_name=excluded.domain_name, gateway_endpoint=excluded.gateway_endpoint,
                 federation_public_key=excluded.federation_public_key, identity_reference=excluded.identity_reference,
                 supported_protocol_versions=excluded.supported_protocol_versions,
                 supported_capabilities=excluded.supported_capabilities,
                 certificate_fingerprint=excluded.certificate_fingerprint, descriptor_version=excluded.descriptor_version,
                 issued_at=excluded.issued_at, expires_at=excluded.expires_at, signature=excluded.signature,
                 updated_at=excluded.updated_at""",
            (peer_id, descriptor["domain_id"], descriptor["domain_name"], descriptor["gateway_endpoint"],
             descriptor["federation_public_key"], descriptor["identity_reference"],
             json.dumps(descriptor["supported_protocol_versions"]),
             json.dumps(descriptor.get("supported_capabilities") or []),
             descriptor["certificate_fingerprint"], int(descriptor["descriptor_version"]),
             descriptor["issued_at"], descriptor.get("expires_at"), descriptor["signature"],
             "trusted" if auto_trust else "untrusted", now, now),
        )
        return {"ok": True, "domain_id": descriptor["domain_id"], "trusted": bool(auto_trust),
                "note": "discovery_does_not_imply_trust_or_treaty"}

    def list_peers(self) -> list[dict]:
        return [dict(r) for r in self.store.fetchall("SELECT * FROM peers ORDER BY domain_name")]

    def get_peer(self, domain_id: str) -> dict | None:
        row = self.store.fetchone("SELECT * FROM peers WHERE domain_id=?", (domain_id,))
        return dict(row) if row else None
