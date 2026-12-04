"""Trust Engine — no transitive trust by default."""
from __future__ import annotations
import uuid
from datetime import datetime, timezone
from typing import Any
from .crypto_util import fingerprint, verify
from .errors import Forbidden, ValidationError
from .store import Store

def _utcnow():
    return datetime.now(timezone.utc).isoformat()

class TrustEngine:
    def __init__(self, store: Store):
        self.store = store

    def grant(self, domain_id: str, public_key: str) -> dict[str, Any]:
        fp = fingerprint(public_key)
        aid = f"tanch-{uuid.uuid4()}"
        self.store.execute(
            """INSERT INTO trust_anchors(anchor_id, domain_id, public_key_fingerprint, public_key, status, created_at)
               VALUES (?,?,?,?,?,?)
               ON CONFLICT(domain_id, public_key_fingerprint) DO UPDATE SET status='active', revoked_at=NULL""",
            (aid, domain_id, fp, public_key, "active", _utcnow()),
        )
        self.store.execute("UPDATE peers SET trust_status='trusted', updated_at=? WHERE domain_id=?", (_utcnow(), domain_id))
        return {"anchor_id": aid, "domain_id": domain_id, "fingerprint": fp, "status": "active"}

    def revoke(self, domain_id: str, reason: str = "") -> dict[str, Any]:
        self.store.execute(
            "UPDATE trust_anchors SET status='revoked', revoked_at=? WHERE domain_id=? AND status='active'",
            (_utcnow(), domain_id),
        )
        self.store.execute("UPDATE peers SET trust_status='revoked', updated_at=? WHERE domain_id=?", (_utcnow(), domain_id))
        self.store.execute(
            "INSERT INTO revocations(revocation_id, object_type, object_id, domain_id, reason, created_at) VALUES (?,?,?,?,?,?)",
            (f"trev-{uuid.uuid4()}", "trust", domain_id, domain_id, reason, _utcnow()),
        )
        return {"domain_id": domain_id, "status": "revoked"}

    def is_trusted(self, domain_id: str) -> bool:
        row = self.store.fetchone(
            "SELECT 1 FROM trust_anchors WHERE domain_id=? AND status='active' LIMIT 1", (domain_id,)
        )
        return bool(row)

    def assert_trusted(self, domain_id: str) -> None:
        if not self.is_trusted(domain_id):
            raise Forbidden("peer_not_trusted", domain_id=domain_id)

    def verify_peer_signature(self, domain_id: str, message: str, signature: str) -> bool:
        row = self.store.fetchone(
            "SELECT public_key FROM trust_anchors WHERE domain_id=? AND status='active' ORDER BY created_at DESC LIMIT 1",
            (domain_id,),
        )
        if not row:
            return False
        return verify(row["public_key"], message, signature)

    def detect_key_change(self, domain_id: str, new_public_key: str) -> bool:
        """True if anomalous key change vs active anchor."""
        row = self.store.fetchone(
            "SELECT public_key_fingerprint FROM trust_anchors WHERE domain_id=? AND status='active' LIMIT 1",
            (domain_id,),
        )
        if not row:
            return False
        return row["public_key_fingerprint"] != fingerprint(new_public_key)
