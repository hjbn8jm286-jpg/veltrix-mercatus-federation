"""Governance modes, proposals, and voting."""
from __future__ import annotations

import hashlib
import json
import uuid
from datetime import datetime, timezone, timedelta
from typing import Any

from .errors import Conflict, Forbidden, NotFound, ValidationError
from .store import Store

PROPOSAL_TYPES = {
    "charter.amend", "admin.appoint", "admin.revoke", "resource.adjust",
    "agent.permissions", "emergency.activate", "independence.start", "federation.propose",
}


def _utcnow() -> str:
    return datetime.now(timezone.utc).isoformat()


def content_digest(body: dict[str, Any]) -> str:
    return hashlib.sha256(json.dumps(body, sort_keys=True).encode()).hexdigest()


class GovernanceEngine:
    def __init__(self, store: Store):
        self.store = store

    def set_mode(self, domain_id: str, mode: str, owner_identity_id: str) -> dict[str, Any]:
        if mode not in ("owner", "administrative", "council", "hybrid"):
            raise ValidationError("invalid mode")
        now = _utcnow()
        row = self.store.fetchone("SELECT * FROM domain_governance WHERE domain_id=?", (domain_id,))
        if row:
            self.store.execute(
                "UPDATE domain_governance SET governance_mode=?, updated_at=? WHERE domain_id=?",
                (mode, now, domain_id),
            )
        else:
            self.store.execute(
                """INSERT INTO domain_governance(domain_id, governance_mode, owner_identity_id, status, independence_state, created_at, updated_at)
                   VALUES (?,?,?,?,?,?,?)""",
                (domain_id, mode, owner_identity_id, "active", "dependent", now, now),
            )
        return {"domain_id": domain_id, "governance_mode": mode, "owner_identity_id": owner_identity_id}

    def get_domain(self, domain_id: str) -> dict[str, Any]:
        row = self.store.fetchone("SELECT * FROM domain_governance WHERE domain_id=?", (domain_id,))
        if not row:
            raise NotFound("domain governance not found", domain_id=domain_id)
        return dict(row)

    def add_role(self, domain_id: str, identity_id: str, role_name: str) -> dict[str, Any]:
        rid = f"grole-{uuid.uuid4()}"
        self.store.execute(
            """INSERT INTO governance_roles(role_id, domain_id, identity_id, role_name, created_at)
               VALUES (?,?,?,?,?)""",
            (rid, domain_id, identity_id, role_name, _utcnow()),
        )
        return {"role_id": rid, "domain_id": domain_id, "identity_id": identity_id, "role_name": role_name}

    def create_proposal(
        self,
        *,
        domain_id: str,
        proposer_identity_id: str,
        proposal_type: str,
        title: str,
        body: dict[str, Any],
        policy_version: int,
        quorum: int = 1,
        threshold: float = 1.0,
        closes_in_seconds: int = 3600,
        signature: str | None = None,
    ) -> dict[str, Any]:
        if proposal_type not in PROPOSAL_TYPES:
            raise ValidationError("unknown proposal_type")
        pid = f"prop-{uuid.uuid4()}"
        digest = content_digest(body)
        closes = (datetime.now(timezone.utc) + timedelta(seconds=closes_in_seconds)).isoformat()
        self.store.execute(
            """INSERT INTO proposals(
                proposal_id, domain_id, proposer_identity_id, proposal_type, title, body_json,
                content_digest, policy_version, status, quorum, threshold, opens_at, closes_at, created_at, signature
            ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            (pid, domain_id, proposer_identity_id, proposal_type, title, json.dumps(body), digest,
             policy_version, "open", quorum, threshold, _utcnow(), closes, _utcnow(), signature),
        )
        return {"proposal_id": pid, "content_digest": digest, "status": "open", "closes_at": closes}

    def vote(self, proposal_id: str, voter_identity_id: str, choice: str, *, eligible: bool = True) -> dict[str, Any]:
        if choice not in ("aye", "nay", "abstain"):
            raise ValidationError("invalid choice")
        if not eligible:
            raise Forbidden("voter_not_eligible")
        prop = self.store.fetchone("SELECT * FROM proposals WHERE proposal_id=?", (proposal_id,))
        if not prop:
            raise NotFound("proposal not found")
        if prop["status"] != "open":
            raise Conflict("proposal_not_open")
        if prop["closes_at"] and prop["closes_at"] < _utcnow():
            self.store.execute("UPDATE proposals SET status='closed' WHERE proposal_id=?", (proposal_id,))
            raise Forbidden("proposal_closed")
        try:
            self.store.execute(
                """INSERT INTO votes(vote_id, proposal_id, voter_identity_id, choice, content_digest, policy_version, created_at)
                   VALUES (?,?,?,?,?,?,?)""",
                (f"vote-{uuid.uuid4()}", proposal_id, voter_identity_id, choice, prop["content_digest"],
                 prop["policy_version"], _utcnow()),
            )
        except Exception as e:
            raise Conflict("duplicate_vote") from e
        return self.tally(proposal_id)

    def tally(self, proposal_id: str) -> dict[str, Any]:
        prop = self.store.fetchone("SELECT * FROM proposals WHERE proposal_id=?", (proposal_id,))
        if not prop:
            raise NotFound("proposal not found")
        votes = self.store.fetchall("SELECT * FROM votes WHERE proposal_id=?", (proposal_id,))
        aye = sum(1 for v in votes if v["choice"] == "aye")
        nay = sum(1 for v in votes if v["choice"] == "nay")
        abstain = sum(1 for v in votes if v["choice"] == "abstain")
        cast = len(votes)
        quorum_met = cast >= int(prop["quorum"])
        ratio = (aye / cast) if cast else 0.0
        passed = quorum_met and ratio >= float(prop["threshold"]) and aye > nay
        status = prop["status"]
        if passed and status == "open":
            status = "passed"
            self.store.execute("UPDATE proposals SET status='passed' WHERE proposal_id=?", (proposal_id,))
        return {
            "proposal_id": proposal_id,
            "aye": aye, "nay": nay, "abstain": abstain, "cast": cast,
            "quorum_met": quorum_met, "passed": passed, "status": status,
            "content_digest": prop["content_digest"],
        }

    def execute_proposal(self, proposal_id: str) -> dict[str, Any]:
        prop = self.store.fetchone("SELECT * FROM proposals WHERE proposal_id=?", (proposal_id,))
        if not prop:
            raise NotFound("proposal not found")
        tall = self.tally(proposal_id)
        if not tall["passed"] and prop["status"] != "passed":
            raise Forbidden("proposal_not_passed")
        self.store.execute("UPDATE proposals SET status='executed' WHERE proposal_id=?", (proposal_id,))
        return {"proposal_id": proposal_id, "status": "executed", "body": json.loads(prop["body_json"])}
