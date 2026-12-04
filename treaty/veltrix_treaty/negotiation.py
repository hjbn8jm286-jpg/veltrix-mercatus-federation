"""Treaty negotiation — bilateral signing of identical canonical digest."""
from __future__ import annotations
import json, uuid
from datetime import datetime, timezone
from typing import Any
from .crypto_util import canonical_json, digest, sign, verify
from .errors import Conflict, Forbidden, NotFound, ValidationError
from .store import Store

TREATY_TYPES = {
    "communication","collaboration","resource","agent","infrastructure","multiparty"
}
# multiparty marked partial in docs; bilateral fully implemented

STATUSES = {
    "draft","proposed","negotiating","awaiting_approval","signed","active",
    "suspended","expired","rejected","revoked","terminated"
}

def _utcnow():
    return datetime.now(timezone.utc).isoformat()

DEFAULT_BODY = {
    "granted_capabilities": ["federation.message.send","federation.message.receive"],
    "allowed_message_types": ["vcp.federated","task.request","task.result"],
    "allowed_data_classes": ["PUBLIC","INTERNAL"],
    "allowed_recipients": ["*"],
    "resource_limits": {"max_message_rate": 1000, "max_message_bytes": 65536, "max_queue": 10000},
    "routing_constraints": {"hop_limit": 1, "allow_relay": False},
    "approval_requirements": {},
    "retention_policy": {"days": 30},
    "revocation_policy": {"unilateral_stop_accept": True},
    "dispute_policy": {"note": "local_sovereign_rules_prevail"},
}

class Negotiation:
    def __init__(self, store: Store):
        self.store = store

    def import_signed_proposal(self, *, proposal_id: str | None, treaty_id: str, from_domain_id: str,
                               to_domain_id: str, proposer_identity_id: str, treaty_type: str,
                               body: dict[str, Any], canonical_digest: str) -> dict[str, Any]:
        """Import a remote proposal preserving treaty_id and canonical digest (no regeneration)."""
        if digest(body) != canonical_digest:
            raise Forbidden("canonical_digest_mismatch")
        pid = proposal_id or f"tprop-{uuid.uuid4()}"
        now = _utcnow()
        existing = self.store.fetchone("SELECT treaty_id FROM treaties WHERE treaty_id=?", (treaty_id,))
        if existing:
            return self.get_proposal(pid) if self.store.fetchone("SELECT 1 FROM proposals WHERE proposal_id=?", (pid,)) else {
                "proposal_id": pid, "treaty_id": treaty_id, "canonical_digest": canonical_digest, "status": "proposed", "body": body
            }
        self.store.execute(
            """INSERT INTO proposals(proposal_id, treaty_id, from_domain_id, to_domain_id, proposer_identity_id,
               treaty_type, body_json, canonical_digest, status, created_at, updated_at)
               VALUES (?,?,?,?,?,?,?,?,?,?,?)""",
            (pid, treaty_id, from_domain_id, to_domain_id, proposer_identity_id, treaty_type,
             json.dumps(body), canonical_digest, "proposed", now, now),
        )
        self.store.execute(
            """INSERT INTO treaties(treaty_id, treaty_version, treaty_type, participant_domain_ids,
               participant_identity_ids, body_json, canonical_digest, status, created_at, updated_at)
               VALUES (?,?,?,?,?,?,?,?,?,?)""",
            (treaty_id, int(body.get("treaty_version") or 1), treaty_type, json.dumps(body["participant_domain_ids"]),
             json.dumps(body.get("participant_identity_ids") or []), json.dumps(body), canonical_digest, "proposed", now, now),
        )
        self.store.execute(
            "INSERT INTO treaty_versions(treaty_id, version, body_json, canonical_digest, created_at) VALUES (?,?,?,?,?)",
            (treaty_id, int(body.get("treaty_version") or 1), json.dumps(body), canonical_digest, now),
        )
        return {"proposal_id": pid, "treaty_id": treaty_id, "canonical_digest": canonical_digest, "status": "proposed", "body": body}

    def create_proposal(self, *, from_domain_id: str, to_domain_id: str, proposer_identity_id: str,
                        treaty_type: str = "communication", body: dict | None = None) -> dict[str, Any]:
        if treaty_type not in TREATY_TYPES:
            raise ValidationError("unknown treaty_type")
        if from_domain_id == to_domain_id:
            raise ValidationError("cannot_federate_with_self")
        treaty_id = f"trty-{uuid.uuid4()}"
        proposal_id = f"tprop-{uuid.uuid4()}"
        payload = {
            "treaty_id": treaty_id,
            "treaty_version": 1,
            "treaty_type": treaty_type,
            "participant_domain_ids": sorted([from_domain_id, to_domain_id]),
            "participant_identity_ids": [proposer_identity_id],
            **DEFAULT_BODY,
            **(body or {}),
        }
        # multiparty partial: only 2 domains fully supported for activation
        if len(payload["participant_domain_ids"]) > 2 and treaty_type != "multiparty":
            raise ValidationError("use multiparty type for >2 domains")
        dig = digest(payload)
        now = _utcnow()
        self.store.execute(
            """INSERT INTO proposals(proposal_id, treaty_id, from_domain_id, to_domain_id, proposer_identity_id,
               treaty_type, body_json, canonical_digest, status, created_at, updated_at)
               VALUES (?,?,?,?,?,?,?,?,?,?,?)""",
            (proposal_id, treaty_id, from_domain_id, to_domain_id, proposer_identity_id, treaty_type,
             json.dumps(payload), dig, "proposed", now, now),
        )
        self.store.execute(
            """INSERT INTO treaties(treaty_id, treaty_version, treaty_type, participant_domain_ids,
               participant_identity_ids, body_json, canonical_digest, status, created_at, updated_at)
               VALUES (?,?,?,?,?,?,?,?,?,?)""",
            (treaty_id, 1, treaty_type, json.dumps(payload["participant_domain_ids"]),
             json.dumps(payload["participant_identity_ids"]), json.dumps(payload), dig, "proposed", now, now),
        )
        self.store.execute(
            "INSERT INTO treaty_versions(treaty_id, version, body_json, canonical_digest, created_at) VALUES (?,?,?,?,?)",
            (treaty_id, 1, json.dumps(payload), dig, now),
        )
        return {"proposal_id": proposal_id, "treaty_id": treaty_id, "canonical_digest": dig, "status": "proposed", "body": payload}

    def get_proposal(self, proposal_id: str) -> dict:
        row = self.store.fetchone("SELECT * FROM proposals WHERE proposal_id=?", (proposal_id,))
        if not row:
            raise NotFound("proposal not found")
        d = dict(row); d["body"] = json.loads(d.pop("body_json")); return d

    def counter(self, proposal_id: str, actor_domain_id: str, body: dict) -> dict:
        prop = self.get_proposal(proposal_id)
        if actor_domain_id not in (prop["from_domain_id"], prop["to_domain_id"]):
            raise Forbidden("not_participant")
        payload = {**prop["body"], **body, "treaty_version": int(prop["body"]["treaty_version"]) + 1}
        dig = digest(payload)
        self.store.execute(
            "UPDATE proposals SET body_json=?, canonical_digest=?, status='negotiating', updated_at=? WHERE proposal_id=?",
            (json.dumps(payload), dig, _utcnow(), proposal_id),
        )
        self.store.execute(
            "UPDATE treaties SET treaty_version=?, body_json=?, canonical_digest=?, status='negotiating', updated_at=? WHERE treaty_id=?",
            (payload["treaty_version"], json.dumps(payload), dig, _utcnow(), prop["treaty_id"]),
        )
        self.store.execute(
            "INSERT INTO treaty_versions(treaty_id, version, body_json, canonical_digest, created_at) VALUES (?,?,?,?,?)",
            (prop["treaty_id"], payload["treaty_version"], json.dumps(payload), dig, _utcnow()),
        )
        return {"proposal_id": proposal_id, "canonical_digest": dig, "status": "negotiating", "body": payload}

    def reject(self, proposal_id: str, actor_domain_id: str) -> dict:
        prop = self.get_proposal(proposal_id)
        if actor_domain_id not in (prop["from_domain_id"], prop["to_domain_id"]):
            raise Forbidden("not_participant")
        self.store.execute("UPDATE proposals SET status='rejected', updated_at=? WHERE proposal_id=?", (_utcnow(), proposal_id))
        self.store.execute("UPDATE treaties SET status='rejected', updated_at=? WHERE treaty_id=?", (_utcnow(), prop["treaty_id"]))
        return {"proposal_id": proposal_id, "status": "rejected"}

    def accept(self, proposal_id: str, actor_domain_id: str) -> dict:
        prop = self.get_proposal(proposal_id)
        if actor_domain_id not in (prop["from_domain_id"], prop["to_domain_id"]):
            raise Forbidden("not_participant")
        self.store.execute("UPDATE proposals SET status='awaiting_approval', updated_at=? WHERE proposal_id=?", (_utcnow(), proposal_id))
        self.store.execute("UPDATE treaties SET status='awaiting_approval', updated_at=? WHERE treaty_id=?", (_utcnow(), prop["treaty_id"]))
        return {"proposal_id": proposal_id, "status": "awaiting_approval", "canonical_digest": prop["canonical_digest"]}

    def sign(self, proposal_id: str, *, domain_id: str, identity_id: str, public_key: str, private_key: str) -> dict:
        prop = self.get_proposal(proposal_id)
        if domain_id not in (prop["from_domain_id"], prop["to_domain_id"]):
            raise Forbidden("not_participant")
        dig = prop["canonical_digest"]
        # must sign the same digest
        sig = sign(private_key, dig)
        if not verify(public_key, dig, sig):
            raise Forbidden("bad_signature")
        tid = prop["treaty_id"]
        ver = int(prop["body"]["treaty_version"])
        try:
            self.store.execute(
                """INSERT INTO treaty_signatures(signature_id, treaty_id, treaty_version, domain_id, identity_id,
                   canonical_digest, signature, signed_at) VALUES (?,?,?,?,?,?,?,?)""",
                (f"tsig-{uuid.uuid4()}", tid, ver, domain_id, identity_id, dig, sig, _utcnow()),
            )
        except Exception as e:
            raise Conflict("already_signed") from e
        sigs = self.store.fetchall(
            "SELECT * FROM treaty_signatures WHERE treaty_id=? AND treaty_version=? AND canonical_digest=?",
            (tid, ver, dig),
        )
        participants = set(prop["body"]["participant_domain_ids"])
        signed_domains = {s["domain_id"] for s in sigs}
        status = "signed" if participants <= signed_domains else "awaiting_approval"
        # bilateral activation when both signed same digest
        if status == "signed" and len(participants) == 2:
            status = "active"
        self.store.execute("UPDATE treaties SET status=?, updated_at=? WHERE treaty_id=?", (status, _utcnow(), tid))
        self.store.execute("UPDATE proposals SET status=?, updated_at=? WHERE proposal_id=?", (status, _utcnow(), proposal_id))
        if status == "active":
            # create route + session
            a, b = sorted(participants)
            for src, dst in ((a, b), (b, a)):
                self.store.execute(
                    """INSERT INTO routes(route_id, treaty_id, source_domain_id, target_domain_id, hop_limit, allow_relay, status, created_at)
                       VALUES (?,?,?,?,?,?,?,?)""",
                    (f"route-{uuid.uuid4()}", tid, src, dst, int(prop["body"].get("routing_constraints",{}).get("hop_limit",1)),
                     1 if prop["body"].get("routing_constraints",{}).get("allow_relay") else 0, "active", _utcnow()),
                )
            for peer in participants:
                if peer != domain_id:
                    # session for each remote — create both sides locally as known
                    pass
            for peer in participants:
                self.store.execute(
                    """INSERT OR REPLACE INTO sessions(session_id, treaty_id, peer_domain_id, status, established_at, expires_at, last_seen_at)
                       VALUES (?,?,?,?,?,?,?)""",
                    (f"tsess-{uuid.uuid4()}", tid, peer, "active", _utcnow(), prop["body"].get("expires_at"), _utcnow()),
                )
            # capabilities for participants
            for action in prop["body"].get("granted_capabilities") or []:
                for holder_dom in participants:
                    self.store.execute(
                        """INSERT INTO capabilities(capability_id, treaty_id, issuer_domain_id, holder_identity_id,
                           target_domain_id, action_scope, resource_scope, audience, valid_from, expires_at, signature, revocation_status, created_at)
                           VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                        (f"tcap-{uuid.uuid4()}", tid, domain_id, f"domain:{holder_dom}", 
                         [x for x in participants if x != holder_dom][0] if len(participants)==2 else "*",
                         action, "*", "*", _utcnow(), prop["body"].get("expires_at"), sig, "active", _utcnow()),
                    )
            limits = prop["body"].get("resource_limits") or {}
            for rt, lim in (("max_message_rate", limits.get("max_message_rate",1000)),
                            ("max_message_bytes", limits.get("max_message_bytes",65536)),
                            ("max_queue", limits.get("max_queue",10000))):
                self.store.execute(
                    """INSERT OR REPLACE INTO quotas(quota_id, treaty_id, resource_type, hard_limit, used) VALUES (?,?,?,?,0)""",
                    (f"tq-{uuid.uuid4()}", tid, rt, float(lim)),
                )
        return {"proposal_id": proposal_id, "treaty_id": tid, "status": status, "signatures": len(sigs), "canonical_digest": dig}

    def get_treaty(self, treaty_id: str) -> dict:
        row = self.store.fetchone("SELECT * FROM treaties WHERE treaty_id=?", (treaty_id,))
        if not row:
            raise NotFound("treaty not found")
        d = dict(row); d["body"] = json.loads(d.pop("body_json"))
        d["participant_domain_ids"] = json.loads(d["participant_domain_ids"])
        d["signatures"] = [dict(r) for r in self.store.fetchall(
            "SELECT * FROM treaty_signatures WHERE treaty_id=? AND treaty_version=?",
            (treaty_id, d["treaty_version"]))]
        return d

    def list_treaties(self) -> list[dict]:
        return [dict(r) for r in self.store.fetchall("SELECT treaty_id, treaty_version, treaty_type, status, canonical_digest, created_at FROM treaties ORDER BY created_at DESC")]

    def suspend(self, treaty_id: str) -> dict:
        self.store.execute("UPDATE treaties SET status='suspended', updated_at=? WHERE treaty_id=?", (_utcnow(), treaty_id))
        self.store.execute("UPDATE routes SET status='suspended' WHERE treaty_id=?", (treaty_id,))
        self.store.execute("UPDATE sessions SET status='suspended' WHERE treaty_id=?", (treaty_id,))
        return {"treaty_id": treaty_id, "status": "suspended"}

    def terminate(self, treaty_id: str) -> dict:
        self.store.execute("UPDATE treaties SET status='terminated', updated_at=? WHERE treaty_id=?", (_utcnow(), treaty_id))
        self.store.execute("UPDATE routes SET status='terminated' WHERE treaty_id=?", (treaty_id,))
        self.store.execute("UPDATE sessions SET status='terminated' WHERE treaty_id=?", (treaty_id,))
        self.store.execute("UPDATE capabilities SET revocation_status='revoked' WHERE treaty_id=?", (treaty_id,))
        return {"treaty_id": treaty_id, "status": "terminated"}
