"""Sovereign HTTP API — /v1/sovereign/*"""
from __future__ import annotations

import json
from typing import Any, Callable
from urllib.parse import parse_qs

from .errors import Forbidden, NotFound, SovereignError, ValidationError
from .engine import SovereignEngine


class SovereignAPI:
    def __init__(self, engine: SovereignEngine, resolve_actor: Callable[[dict[str, str]], str]):
        self.engine = engine
        self.resolve_actor = resolve_actor

    def handle(self, method: str, path: str, headers: dict[str, str], body: bytes | dict, query: str = "") -> tuple[int, dict[str, Any]]:
        try:
            actor = self.resolve_actor(headers)
            data = body if isinstance(body, dict) else (json.loads(body.decode("utf-8") or "{}") if body else {})
            qs = {k: v[0] for k, v in parse_qs(query).items()}
            return self._route(method, path, actor, data, qs)
        except Forbidden as e:
            return 403, {"ok": False, "error": "forbidden", "message": e.message, **e.ctx}
        except NotFound as e:
            return 404, {"ok": False, "error": "not_found", "message": e.message, **e.ctx}
        except ValidationError as e:
            return 400, {"ok": False, "error": "validation_error", "message": e.message, **e.ctx}
        except SovereignError as e:
            return 400, {"ok": False, "error": "sovereign_error", "message": e.message, **e.ctx}
        except Exception as e:
            return 500, {"ok": False, "error": "internal", "message": str(e)}

    def _route(self, method: str, path: str, actor: str, data: dict, qs: dict) -> tuple[int, dict[str, Any]]:
        eng = self.engine
        parts = [p for p in path.strip("/").split("/") if p]
        # v1 sovereign ...
        if len(parts) < 2 or parts[0] != "v1" or parts[1] != "sovereign":
            return 404, {"ok": False, "error": "not_found"}

        rest = parts[2:]
        if method == "GET" and rest == ["health"]:
            return 200, {"ok": True, **eng.health()}

        if method == "GET" and len(rest) == 2 and rest[0] == "domains":
            return 200, {"ok": True, **eng.get_domain(rest[1])}

        if method == "GET" and len(rest) == 3 and rest[0] == "domains" and rest[2] == "charter":
            return 200, {"ok": True, **eng.get_charter(rest[1])}

        if method == "POST" and len(rest) == 4 and rest[0] == "domains" and rest[2] == "charter" and rest[3] == "validate":
            return 200, {"ok": True, **eng.validate_charter_body(rest[1], data.get("charter") or data)}

        if method == "POST" and len(rest) == 4 and rest[0] == "domains" and rest[2] == "charter" and rest[3] == "propose":
            return 200, {"ok": True, **eng.propose_charter(actor, rest[1], data.get("charter") or data)}

        if method == "POST" and len(rest) == 4 and rest[0] == "domains" and rest[2] == "charter" and rest[3] == "publish":
            return 200, {"ok": True, **eng.publish_charter(actor, rest[1], data.get("version"), data.get("approval_id"))}

        if method == "POST" and rest == ["policy", "evaluate"]:
            return 200, {"ok": True, "result": eng.evaluate(data)}

        if method == "POST" and rest == ["policy", "simulate"]:
            viewer = data.get("viewer_domain_id") or data.get("source_domain_id")
            return 200, {"ok": True, "result": eng.simulate(data, viewer_domain=viewer)}

        if method == "POST" and rest == ["capabilities", "grant"]:
            eng._require(actor, data["domain_scope"], "domain.delegate")
            out = eng.capabilities.grant(
                issuer_identity_id=actor,
                holder_identity_id=data["holder_identity_id"],
                domain_scope=data["domain_scope"],
                action_scope=data["action_scope"],
                resource_scope=data.get("resource_scope") or "*",
                delegable=bool(data.get("delegable")),
                max_delegation_depth=int(data.get("max_delegation_depth") or 0),
                expires_at=data.get("expires_at"),
                parent_grant_id=data.get("parent_grant_id"),
            )
            eng.audit.append(actor_identity_id=actor, domain_id=data["domain_scope"], action="capability.grant", result="ok", target=out["grant_id"])
            eng.policy.invalidate_cache(data["domain_scope"])
            return 200, {"ok": True, "grant": out}

        if method == "POST" and rest == ["capabilities", "revoke"]:
            out = eng.capabilities.revoke(data["grant_id"], cascade=data.get("cascade", True))
            eng.policy.invalidate_cache()
            eng.audit.append(actor_identity_id=actor, domain_id=data.get("domain_id") or "unknown", action="capability.revoke", result="ok", target=data["grant_id"])
            return 200, {"ok": True, **out}

        if method == "GET" and len(rest) == 2 and rest[0] == "capabilities":
            return 200, {"ok": True, "grant": eng.capabilities.get(rest[1])}

        if method == "POST" and rest == ["proposals"]:
            eng._require(actor, data["domain_id"], "governance.vote")
            out = eng.governance.create_proposal(
                domain_id=data["domain_id"],
                proposer_identity_id=actor,
                proposal_type=data["proposal_type"],
                title=data.get("title") or data["proposal_type"],
                body=data.get("body") or {},
                policy_version=int(data.get("policy_version") or 1),
                quorum=int(data.get("quorum") or 1),
                threshold=float(data.get("threshold") or 1.0),
            )
            return 200, {"ok": True, "proposal": out}

        if method == "POST" and len(rest) == 3 and rest[0] == "proposals" and rest[2] == "vote":
            out = eng.governance.vote(rest[1], actor, data.get("choice") or "aye", eligible=True)
            return 200, {"ok": True, **out}

        if method == "POST" and len(rest) == 3 and rest[0] == "proposals" and rest[2] == "execute":
            out = eng.governance.execute_proposal(rest[1])
            return 200, {"ok": True, **out}

        if method == "POST" and rest == ["approvals"]:
            out = eng.approvals.create(
                domain_id=data["domain_id"],
                requester_identity_id=actor,
                action=data["action"],
                target_resource=data["target_resource"],
                params=data.get("params") or {},
                policy_version=int(data.get("policy_version") or 1),
                m=int(data.get("m") or 1),
                n=int(data.get("n") or 1),
                humans_only=bool(data.get("humans_only", True)),
            )
            return 200, {"ok": True, "approval": out}

        if method == "POST" and len(rest) == 3 and rest[0] == "approvals" and rest[2] == "approve":
            st = data.get("subject_type") or "human"
            out = eng.approvals.decide(rest[1], actor, "approve", subject_type=st)
            return 200, {"ok": True, **out}

        if method == "POST" and len(rest) == 3 and rest[0] == "approvals" and rest[2] == "reject":
            out = eng.approvals.decide(rest[1], actor, "reject", subject_type=data.get("subject_type") or "human")
            return 200, {"ok": True, **out}

        if method == "GET" and len(rest) == 2 and rest[0] == "resources":
            return 200, {"ok": True, **eng.treasury.inspect_domain(rest[1])}

        if method == "POST" and rest == ["resources", "allocate"]:
            eng._require(actor, data["domain_id"], "resource.allocate")
            acct = data.get("account_id") or eng.treasury.ensure_account(data["domain_id"])
            out = eng.treasury.allocate(acct, data["resource_type"], float(data["hard_limit"]), data.get("soft_limit"))
            return 200, {"ok": True, **out}

        if method == "POST" and rest == ["resources", "reserve"]:
            eng._require(actor, data.get("domain_id") or "unknown", "budget.reserve")
            out = eng.treasury.reserve(data["account_id"], data["resource_type"], float(data["amount"]))
            return 200, {"ok": True, **out}

        if method == "POST" and rest == ["resources", "release"]:
            out = eng.treasury.release(data["reservation_id"])
            return 200, {"ok": True, **out}

        if method == "POST" and rest == ["agents", "mandates"]:
            eng._require(actor, data["authorized_domain_id"], "agent.authorize")
            out = eng.agents.authorize(
                agent_identity_id=data["agent_identity_id"],
                responsible_human_id=actor,
                domain_id=data["authorized_domain_id"],
                body=data.get("mandate") or data.get("body"),
                expires_at=data.get("expires_at"),
            )
            return 200, {"ok": True, "mandate": out}

        if method == "POST" and len(rest) == 4 and rest[0] == "agents" and rest[1] == "mandates" and rest[3] == "revoke":
            out = eng.agents.revoke(rest[2])
            eng.policy.invalidate_cache()
            return 200, {"ok": True, **out}

        if method == "POST" and rest == ["emergency", "activate"]:
            eng._require(actor, data["domain_id"], "emergency.activate", approval_id=data.get("approval_id"))
            out = eng.emergency.activate(
                domain_id=data["domain_id"],
                activator_identity_id=actor,
                reason=data.get("reason") or "unspecified",
                scope=data.get("scope") or {"block_cross_domain": True},
                duration_seconds=int(data.get("duration_seconds") or 3600),
                approval_id=data.get("approval_id"),
            )
            eng.policy.invalidate_cache(data["domain_id"])
            eng.audit.append(actor_identity_id=actor, domain_id=data["domain_id"], action="emergency.activate", result="ok", target=out["action_id"])
            return 200, {"ok": True, **out}

        if method == "POST" and rest == ["emergency", "deactivate"]:
            out = eng.emergency.deactivate(data["action_id"])
            eng.policy.invalidate_cache()
            return 200, {"ok": True, **out}

        if method == "POST" and rest == ["independence", "request"]:
            eng._require(actor, data["domain_id"], "independence.request")
            out = eng.independence.plan(data["domain_id"], data.get("mode") or "independence", actor, data.get("context"))
            return 200, {"ok": True, **out}

        if method == "POST" and rest == ["independence", "plan"]:
            out = eng.independence.plan(data["domain_id"], data.get("mode") or "independence", actor, data.get("context"))
            return 200, {"ok": True, **out}

        if method == "GET" and rest == ["audit"]:
            domain_id = qs.get("domain_id")
            return 200, {"ok": True, "events": eng.audit.list_events(domain_id), "chain": eng.audit.verify_chain()}

        if method == "POST" and rest == ["bootstrap"]:
            out = eng.bootstrap_domain(data["domain_id"], data.get("owner_identity_id") or actor, mode=data.get("mode") or "owner", charter=data.get("charter"))
            return 200, {"ok": True, **out}

        return 404, {"ok": False, "error": "not_found", "path": path}
