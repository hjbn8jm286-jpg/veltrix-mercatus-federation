"""Treaty management API (/v1/treaty/*) and federation gateway (/federation/v1/*)."""
from __future__ import annotations

import json
from typing import Any, Callable
from urllib.parse import parse_qs

from .engine import TreatyEngine
from .errors import Forbidden, NotFound, TreatyError, ValidationError


class TreatyAPI:
    def __init__(self, engine: TreatyEngine, resolve_actor: Callable[[dict[str, str]], str]):
        self.engine = engine
        self.resolve_actor = resolve_actor

    def handle(self, method: str, path: str, headers: dict[str, str], body: bytes | dict, query: str = "") -> tuple[int, dict[str, Any]]:
        try:
            data = body if isinstance(body, dict) else (json.loads(body.decode("utf-8") or "{}") if body else {})
            qs = {k: v[0] for k, v in parse_qs(query).items()}
            if path.startswith("/federation/v1"):
                return self._federation(method, path, data, headers)
            actor = self.resolve_actor(headers)
            return self._manage(method, path, actor, data, qs)
        except Forbidden as e:
            return 403, {"ok": False, "error": "forbidden", "message": e.message, **e.ctx}
        except NotFound as e:
            return 404, {"ok": False, "error": "not_found", "message": e.message, **e.ctx}
        except ValidationError as e:
            return 400, {"ok": False, "error": "validation_error", "message": e.message, **e.ctx}
        except TreatyError as e:
            return 400, {"ok": False, "error": "treaty_error", "message": e.message, **e.ctx}
        except Exception as e:
            return 500, {"ok": False, "error": "internal", "message": str(e)}

    def _federation(self, method: str, path: str, data: dict, headers: dict) -> tuple[int, dict[str, Any]]:
        # External peer boundary — no local admin tokens required; trust + signatures enforce.
        eng = self.engine
        parts = [p for p in path.strip("/").split("/") if p]
        # federation v1 ...
        rest = parts[2:] if len(parts) >= 2 else []
        if method == "GET" and rest == ["descriptor"]:
            return 200, {"ok": True, "descriptor": eng.descriptor()}
        if method == "POST" and rest == ["handshake"]:
            if data.get("response"):
                return 200, {"ok": True, **eng.handshake_verify(data["challenge"], data["response"])}
            if data.get("challenge"):
                return 200, eng.handshake_respond(data["challenge"])
            return 400, {"ok": False, "error": "challenge_or_response_required"}
        if method == "POST" and rest == ["proposals"]:
            return 200, {"ok": True, **eng.ingest_proposal(data)}
        if method == "POST" and rest == ["signatures"]:
            return 200, eng.ingest_signature(data)
        if method == "POST" and rest == ["messages"]:
            return 200, eng.receive_federation_message(data.get("envelope") or data)
        if method == "POST" and rest == ["receipts"]:
            return 200, eng.outbox.add_receipt(
                federation_message_id=data["federation_message_id"],
                stage=data["stage"],
                payload_digest=data["payload_digest"],
                actor_domain_id=data["actor_domain_id"],
                signature=data.get("signature") or "peer",
            )
        if method == "POST" and rest == ["revocations"]:
            eng.trust.revoke(data["domain_id"], reason=data.get("reason") or "remote_revocation")
            return 200, {"ok": True, "revoked": data["domain_id"]}
        return 404, {"ok": False, "error": "not_found", "path": path}

    def _manage(self, method: str, path: str, actor: str, data: dict, qs: dict) -> tuple[int, dict[str, Any]]:
        eng = self.engine
        parts = [p for p in path.strip("/").split("/") if p]
        rest = parts[2:] if len(parts) >= 2 and parts[0] == "v1" and parts[1] == "treaty" else []

        if method == "GET" and rest in (["health"], ["status"]):
            return 200, {"ok": True, **eng.health()}
        if method == "GET" and rest == ["peers"]:
            return 200, {"ok": True, "peers": eng.discovery.list_peers()}
        if method == "POST" and rest == ["peers", "import"]:
            return 200, {"ok": True, **eng.import_peer(data.get("descriptor") or data, actor=actor, auto_trust=bool(data.get("auto_trust")))}
        if method == "POST" and rest == ["peers", "verify"]:
            return 200, {"ok": True, **eng.verify_peer(data["domain_id"])}
        if method == "POST" and rest == ["trust", "grant"]:
            return 200, {"ok": True, **eng.grant_trust(actor, data["domain_id"])}
        if method == "POST" and rest == ["trust", "revoke"]:
            return 200, {"ok": True, **eng.revoke_trust(actor, data["domain_id"])}
        if method == "POST" and rest == ["bootstrap"]:
            return 200, {"ok": True, **eng.bootstrap_node(
                domain_id=data["domain_id"], domain_name=data.get("domain_name") or data["domain_id"],
                identity_id=data.get("identity_id") or actor, gateway_endpoint=data["gateway_endpoint"],
            )}
        if method == "POST" and rest == ["proposals"]:
            out = eng.propose(actor, data["to_domain_id"], data.get("treaty_type") or "communication", data.get("body"))
            if data.get("push", True):
                try:
                    out["remote"] = eng.push_proposal_to_peer(out["proposal_id"])
                except Exception as e:
                    out["remote_error"] = str(e)
            return 200, {"ok": True, **out}
        if method == "GET" and len(rest) == 2 and rest[0] == "proposals":
            return 200, {"ok": True, "proposal": eng.negotiation.get_proposal(rest[1])}
        if method == "POST" and len(rest) == 3 and rest[0] == "proposals" and rest[2] == "accept":
            return 200, {"ok": True, **eng.accept_proposal(actor, rest[1])}
        if method == "POST" and len(rest) == 3 and rest[0] == "proposals" and rest[2] == "reject":
            return 200, {"ok": True, **eng.reject_proposal(actor, rest[1])}
        if method == "POST" and len(rest) == 3 and rest[0] == "proposals" and rest[2] == "counter":
            return 200, {"ok": True, **eng.counter_proposal(actor, rest[1], data.get("body") or data)}
        if method == "POST" and len(rest) == 3 and rest[0] == "proposals" and rest[2] == "sign":
            return 200, {"ok": True, **eng.sign_proposal(actor, rest[1])}
        if method == "GET" and rest == ["agreements"]:
            return 200, {"ok": True, "agreements": eng.negotiation.list_treaties()}
        if method == "GET" and len(rest) == 2 and rest[0] == "agreements":
            return 200, {"ok": True, "agreement": eng.negotiation.get_treaty(rest[1])}
        if method == "POST" and len(rest) == 3 and rest[0] == "agreements" and rest[2] == "suspend":
            return 200, {"ok": True, **eng.suspend_treaty(actor, rest[1])}
        if method == "POST" and len(rest) == 3 and rest[0] == "agreements" and rest[2] == "terminate":
            return 200, {"ok": True, **eng.terminate_treaty(actor, rest[1])}
        if method == "POST" and rest == ["messages"]:
            return 200, {"ok": True, **eng.send_message(
                actor, treaty_id=data["treaty_id"], recipient_identity_id=data["recipient_identity_id"],
                encrypted_payload=data["encrypted_payload"], message_type=data.get("message_type") or "vcp.federated",
                encryption_metadata=data.get("encryption_metadata"), deliver=bool(data.get("deliver", True)),
            )}
        if method == "GET" and len(rest) == 3 and rest[0] == "messages" and rest[2] == "status":
            return 200, {"ok": True, **eng.outbox.message_status(rest[1])}
        if method == "GET" and rest == ["routes"]:
            return 200, {"ok": True, "routes": [dict(r) for r in eng.store.fetchall("SELECT * FROM routes")]}
        if method == "GET" and rest == ["queues"]:
            return 200, {"ok": True, **eng.queues()}
        if method == "GET" and rest == ["metrics"]:
            return 200, {"ok": True, **eng.metrics()}
        if method == "GET" and rest == ["audit"]:
            return 200, {"ok": True, "events": eng.audit.list_events()}
        if method == "GET" and rest == ["descriptor"]:
            return 200, {"ok": True, "descriptor": eng.descriptor()}
        return 404, {"ok": False, "error": "not_found", "path": path}
