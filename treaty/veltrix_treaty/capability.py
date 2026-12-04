from __future__ import annotations
from datetime import datetime, timezone
from .store import Store

def _utcnow():
    return datetime.now(timezone.utc).isoformat()

class FederationCapabilities:
    def __init__(self, store: Store):
        self.store = store

    def allows(self, *, treaty_id: str, holder_domain_id: str, target_domain_id: str, action: str) -> bool:
        treaty = self.store.fetchone("SELECT status, expires_at FROM treaties WHERE treaty_id=?", (treaty_id,))
        if not treaty or treaty["status"] != "active":
            return False
        if treaty["expires_at"] and treaty["expires_at"] < _utcnow():
            return False
        rows = self.store.fetchall(
            """SELECT * FROM capabilities WHERE treaty_id=? AND revocation_status='active'
               AND (target_domain_id=? OR target_domain_id='*')""",
            (treaty_id, target_domain_id),
        )
        for r in rows:
            if r["expires_at"] and r["expires_at"] < _utcnow():
                continue
            # holder encoded as domain:ID or identity
            if r["holder_identity_id"] not in (f"domain:{holder_domain_id}", holder_domain_id) and r["holder_identity_id"] != "*":
                # also allow any holder under treaty participants
                if not str(r["holder_identity_id"]).startswith("domain:"):
                    continue
            if r["action_scope"] in (action, "*", "federation.message.send" if action.startswith("federation.message") else action):
                return True
            if r["action_scope"] == action:
                return True
        # fallback: active treaty grants listed in body
        body_row = self.store.fetchone("SELECT body_json FROM treaties WHERE treaty_id=?", (treaty_id,))
        if body_row:
            import json
            body = json.loads(body_row["body_json"])
            if action in (body.get("granted_capabilities") or []):
                parts = body.get("participant_domain_ids") or []
                if holder_domain_id in parts and target_domain_id in parts:
                    return True
        return False
