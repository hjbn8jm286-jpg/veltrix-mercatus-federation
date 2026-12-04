"""Treaty Engine — federated-by-consent control plane."""
from __future__ import annotations

import json
import sqlite3
import time
import uuid
from datetime import datetime, timezone
from typing import Any

from .audit import AuditLog
from .capability import FederationCapabilities
from .crypto_util import fingerprint, generate_keypair
from .discovery import Discovery
from .envelope import PROTOCOL, utcnow
from .errors import Forbidden, NotFound, ValidationError
from .negotiation import Negotiation
from .outbox import OutboxInbox
from .resilience import CircuitBreaker
from .store import Store
from .transport import FederationTransport
from .trust import TrustEngine


class TreatyEngine:
    def __init__(
        self,
        store: Store,
        *,
        sovereign_engine=None,
        pulse_engine=None,
        vault_engine=None,
        transport: FederationTransport | None = None,
        allow_private_endpoints: bool = True,
    ):
        self.store = store
        self.sovereign = sovereign_engine
        self.pulse = pulse_engine
        self.vault = vault_engine
        self.audit = AuditLog(store)
        self.trust = TrustEngine(store)
        self.discovery = Discovery(store, allow_private_endpoints=allow_private_endpoints)
        self.negotiation = Negotiation(store)
        self.outbox = OutboxInbox(store)
        self.caps = FederationCapabilities(store)
        self.circuit = CircuitBreaker(store)
        # max_message_rate is a fixed window (messages per window), not a lifetime cap
        self.rate_window_s = 60.0
        self.transport = transport or FederationTransport(
            verify_tls=False, allow_private_endpoints=allow_private_endpoints
        )
        self._priv: str | None = None
        self._pub: str | None = None
        self.mail_ingress_hook = None

    # ----- local node -----
    def bootstrap_node(
        self,
        *,
        domain_id: str,
        domain_name: str,
        identity_id: str,
        gateway_endpoint: str,
    ) -> dict[str, Any]:
        priv, pub = generate_keypair()
        self._priv, self._pub = priv, pub
        fp = fingerprint(pub)
        self.store.execute(
            """INSERT OR REPLACE INTO local_node(flag, domain_id, domain_name, identity_id, gateway_endpoint,
               federation_public_key, federation_private_key_ref, certificate_fingerprint)
               VALUES (1,?,?,?,?,?,?,?)""",
            (domain_id, domain_name, identity_id, gateway_endpoint, pub, "memory:session", fp),
        )
        # store priv in process only for 0.1; not user E2E keys
        self.store.execute(
            # keep ref only in memory attribute; never write raw priv to audit
            "SELECT 1"
        )
        desc = self.discovery.build_descriptor(
            {
                "domain_id": domain_id,
                "domain_name": domain_name,
                "gateway_endpoint": gateway_endpoint,
                "federation_public_key": pub,
                "identity_id": identity_id,
                "certificate_fingerprint": fp,
            },
            priv,
        )
        self.audit.append(
            actor_identity_id=identity_id,
            domain_id=domain_id,
            action="node.bootstrap",
            result="ok",
            target=domain_id,
        )
        return {"node": self.local_node(), "descriptor": desc, "hardware_hsm": False}

    def local_node(self) -> dict[str, Any]:
        row = self.store.fetchone("SELECT * FROM local_node WHERE flag=1")
        if not row:
            raise NotFound("local node not bootstrapped")
        d = dict(row)
        d.pop("federation_private_key_ref", None)
        return d

    def _require_priv(self) -> str:
        if not self._priv:
            raise ValidationError("node private key not in process; bootstrap required this session")
        return self._priv

    def descriptor(self) -> dict[str, Any]:
        node = self.local_node()
        return self.discovery.build_descriptor(
            {
                "domain_id": node["domain_id"],
                "domain_name": node["domain_name"],
                "gateway_endpoint": node["gateway_endpoint"],
                "federation_public_key": node["federation_public_key"],
                "identity_id": node["identity_id"],
                "certificate_fingerprint": node["certificate_fingerprint"],
            },
            self._require_priv(),
        )

    def _sovereign_allow(self, actor: str, domain_id: str, action: str) -> None:
        if self.sovereign is None:
            return
        # map federation actions into sovereign evaluate
        req = {
            "subject_identity_id": actor,
            "source_domain_id": domain_id,
            "target_domain_id": domain_id,
            "requested_action": action if action.startswith(("domain.", "charter.", "agent.", "federation.")) else f"federation.{action}",
        }
        # federation.* may not be in sovereign KNOWN — use domain.manage / charter for governance-sensitive
        mapped = {
            "treaty.propose": "federation.propose",
            "treaty.sign": "federation.propose",
            "treaty.terminate": "federation.propose",
            "trust.grant": "domain.manage",
            "message.send": "pulse.publish",
        }.get(action, "domain.manage")
        req["requested_action"] = mapped
        out = self.sovereign.evaluate(req)
        if out.get("decision") == "deny":
            raise Forbidden("sovereign_denied", reason=out.get("reason_code"), decision_id=out.get("decision_id"))

    # ----- peers / trust -----
    def import_peer(self, descriptor: dict[str, Any], *, actor: str, auto_trust: bool = False) -> dict[str, Any]:
        local = self.local_node()
        self._sovereign_allow(actor, local["domain_id"], "trust.grant" if auto_trust else "domain.manage")
        out = self.discovery.import_descriptor(descriptor, auto_trust=False)
        if auto_trust:
            self.trust.grant(descriptor["domain_id"], descriptor["federation_public_key"])
            out["trusted"] = True
        self.audit.append(actor_identity_id=actor, domain_id=local["domain_id"], action="peer.import", result="ok", target=descriptor["domain_id"])
        return out

    def verify_peer(self, domain_id: str) -> dict[str, Any]:
        peer = self.discovery.get_peer(domain_id)
        if not peer:
            raise NotFound("peer not found")
        trusted = self.trust.is_trusted(domain_id)
        return {"domain_id": domain_id, "discovered": True, "trusted": trusted, "endpoint": peer["gateway_endpoint"]}

    def grant_trust(self, actor: str, domain_id: str) -> dict[str, Any]:
        local = self.local_node()
        self._sovereign_allow(actor, local["domain_id"], "trust.grant")
        peer = self.discovery.get_peer(domain_id)
        if not peer:
            raise NotFound("import peer descriptor first")
        out = self.trust.grant(domain_id, peer["federation_public_key"])
        self.audit.append(actor_identity_id=actor, domain_id=local["domain_id"], action="trust.grant", result="ok", target=domain_id)
        return out

    def revoke_trust(self, actor: str, domain_id: str) -> dict[str, Any]:
        local = self.local_node()
        self._sovereign_allow(actor, local["domain_id"], "trust.grant")
        out = self.trust.revoke(domain_id, reason="operator_revoke")
        self.audit.append(actor_identity_id=actor, domain_id=local["domain_id"], action="trust.revoke", result="ok", target=domain_id)
        return out

    # ----- handshake -----
    def handshake_challenge(self, peer_domain_id: str) -> dict[str, Any]:
        self.trust.assert_trusted(peer_domain_id)
        nonce = f"nonce-{uuid.uuid4()}"
        local = self.local_node()
        return {
            "protocol_version": "0.1",
            "from_domain_id": local["domain_id"],
            "to_domain_id": peer_domain_id,
            "nonce": nonce,
            "timestamp": utcnow(),
        }

    def handshake_respond(self, challenge: dict[str, Any]) -> dict[str, Any]:
        local = self.local_node()
        if challenge.get("to_domain_id") != local["domain_id"]:
            raise Forbidden("handshake_wrong_target")
        msg = f"{challenge['nonce']}:{challenge['from_domain_id']}:{local['domain_id']}"
        from .crypto_util import sign

        return {
            "ok": True,
            "from_domain_id": local["domain_id"],
            "nonce": challenge["nonce"],
            "signature": sign(self._require_priv(), msg),
            "public_key": local["federation_public_key"],
        }

    def handshake_verify(self, challenge: dict[str, Any], response: dict[str, Any]) -> dict[str, Any]:
        peer = response["from_domain_id"]
        self.trust.assert_trusted(peer)
        if self.trust.detect_key_change(peer, response["public_key"]):
            self.audit.append(
                actor_identity_id="system",
                domain_id=self.local_node()["domain_id"],
                action="trust.key_change",
                result="denied",
                target=peer,
            )
            raise Forbidden("anomalous_public_key_change")
        msg = f"{challenge['nonce']}:{challenge['from_domain_id']}:{challenge['to_domain_id']}"
        if not self.trust.verify_peer_signature(peer, msg, response["signature"]):
            # also try response public key if newly trusted same
            from .crypto_util import verify

            if not verify(response["public_key"], msg, response["signature"]):
                raise Forbidden("handshake_signature_invalid")
        # freshness: challenge must be recent (5 min window)
        try:
            issued = datetime.fromisoformat(str(challenge["timestamp"]))
        except (KeyError, ValueError):
            raise Forbidden("handshake_challenge_invalid")
        age = (datetime.now(timezone.utc) - issued).total_seconds()
        if age > 300 or age < -60:
            raise Forbidden("handshake_challenge_stale")
        # single use: a nonce may complete exactly one handshake (replay protection)
        try:
            self.store.execute(
                "INSERT INTO handshake_nonces(nonce, peer_domain_id, consumed_at) VALUES(?,?,?)",
                (challenge["nonce"], peer, utcnow()),
            )
        except sqlite3.IntegrityError:
            raise Forbidden("handshake_replay")
        return {"ok": True, "peer_domain_id": peer, "session": "established"}

    # ----- negotiation -----
    def propose(self, actor: str, to_domain_id: str, treaty_type: str = "communication", body: dict | None = None) -> dict[str, Any]:
        local = self.local_node()
        self._sovereign_allow(actor, local["domain_id"], "treaty.propose")
        self.trust.assert_trusted(to_domain_id)
        out = self.negotiation.create_proposal(
            from_domain_id=local["domain_id"],
            to_domain_id=to_domain_id,
            proposer_identity_id=actor,
            treaty_type=treaty_type,
            body=body,
        )
        self.audit.append(actor_identity_id=actor, domain_id=local["domain_id"], action="treaty.propose", result="ok", target=out["treaty_id"])
        return out

    def ingest_proposal(self, proposal_payload: dict[str, Any]) -> dict[str, Any]:
        """Remote proposal ingestion via gateway — verify trust; preserve digest."""
        from_dom = proposal_payload["from_domain_id"]
        self.trust.assert_trusted(from_dom)
        body = proposal_payload["body"]
        return self.negotiation.import_signed_proposal(
            proposal_id=proposal_payload.get("proposal_id"),
            treaty_id=proposal_payload["treaty_id"],
            from_domain_id=from_dom,
            to_domain_id=proposal_payload["to_domain_id"],
            proposer_identity_id=proposal_payload.get("proposer_identity_id") or from_dom,
            treaty_type=proposal_payload.get("treaty_type") or body.get("treaty_type") or "communication",
            body=body,
            canonical_digest=proposal_payload["canonical_digest"],
        )

    def push_proposal_to_peer(self, proposal_id: str) -> dict[str, Any]:
        prop = self.negotiation.get_proposal(proposal_id)
        peer = self.discovery.get_peer(prop["to_domain_id"])
        if not peer:
            raise NotFound("peer endpoint missing")
        payload = {
            "proposal_id": prop["proposal_id"],
            "treaty_id": prop["treaty_id"],
            "from_domain_id": prop["from_domain_id"],
            "to_domain_id": prop["to_domain_id"],
            "proposer_identity_id": prop["proposer_identity_id"],
            "treaty_type": prop["treaty_type"],
            "body": prop["body"],
            "canonical_digest": prop["canonical_digest"],
        }
        url = peer["gateway_endpoint"].rstrip("/") + "/federation/v1/proposals"
        return self.transport.post(url, payload)

    def push_signature_to_peer(self, treaty_id: str, peer_domain_id: str, signature_row: dict[str, Any]) -> dict[str, Any]:
        peer = self.discovery.get_peer(peer_domain_id)
        if not peer:
            raise NotFound("peer endpoint missing")
        url = peer["gateway_endpoint"].rstrip("/") + "/federation/v1/signatures"
        return self.transport.post(url, {"treaty_id": treaty_id, "signature": signature_row})

    def ingest_signature(self, payload: dict[str, Any]) -> dict[str, Any]:
        """Accept remote signature only if digest matches local treaty body."""
        tid = payload["treaty_id"]
        sig = payload["signature"]
        treaty = self.negotiation.get_treaty(tid)
        if sig.get("canonical_digest") != treaty["canonical_digest"]:
            raise Forbidden("signature_digest_mismatch")
        from_dom = sig["domain_id"]
        self.trust.assert_trusted(from_dom)
        try:
            self.store.execute(
                """INSERT INTO treaty_signatures(signature_id, treaty_id, treaty_version, domain_id, identity_id,
                   canonical_digest, signature, signed_at) VALUES (?,?,?,?,?,?,?,?)""",
                (sig.get("signature_id") or f"tsig-{uuid.uuid4()}", tid, int(sig["treaty_version"]),
                 sig["domain_id"], sig["identity_id"], sig["canonical_digest"], sig["signature"], sig.get("signed_at") or utcnow()),
            )
        except Exception:
            pass
        # re-evaluate activation
        parts = set(treaty["participant_domain_ids"])
        sigs = self.store.fetchall(
            "SELECT domain_id FROM treaty_signatures WHERE treaty_id=? AND treaty_version=? AND canonical_digest=?",
            (tid, treaty["treaty_version"], treaty["canonical_digest"]),
        )
        signed = {s["domain_id"] for s in sigs}
        if parts <= signed and len(parts) == 2:
            # activate via local sign path side effects: call suspend/terminate reverse — use negotiate activate
            prop = self.store.fetchone("SELECT proposal_id FROM proposals WHERE treaty_id=? ORDER BY created_at DESC LIMIT 1", (tid,))
            if prop:
                # force status active + routes if missing
                self.store.execute("UPDATE treaties SET status='active', updated_at=? WHERE treaty_id=?", (utcnow(), tid))
                self.store.execute("UPDATE proposals SET status='active', updated_at=? WHERE proposal_id=?", (utcnow(), prop["proposal_id"]))
                existing_routes = self.store.fetchone("SELECT 1 FROM routes WHERE treaty_id=? LIMIT 1", (tid,))
                if not existing_routes:
                    a, b = sorted(parts)
                    for src, dst in ((a, b), (b, a)):
                        self.store.execute(
                            """INSERT INTO routes(route_id, treaty_id, source_domain_id, target_domain_id, hop_limit, allow_relay, status, created_at)
                               VALUES (?,?,?,?,?,?,?,?)""",
                            (f"route-{uuid.uuid4()}", tid, src, dst, 1, 0, "active", utcnow()),
                        )
                    for action in treaty["body"].get("granted_capabilities") or []:
                        for holder in parts:
                            other = [x for x in parts if x != holder][0]
                            self.store.execute(
                                """INSERT INTO capabilities(capability_id, treaty_id, issuer_domain_id, holder_identity_id,
                                   target_domain_id, action_scope, resource_scope, audience, valid_from, expires_at, signature, revocation_status, created_at)
                                   VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                                (f"tcap-{uuid.uuid4()}", tid, holder, f"domain:{holder}", other, action, "*", "*", utcnow(), None, "imported", "active", utcnow()),
                            )
                    for rt, lim in (("max_message_rate", 1000), ("max_message_bytes", 65536), ("max_queue", 10000)):
                        self.store.execute(
                            "INSERT OR IGNORE INTO quotas(quota_id, treaty_id, resource_type, hard_limit, used, window_started) VALUES (?,?,?,?,0,?)",
                            (f"tq-{uuid.uuid4()}", tid, rt, float(lim), time.time()),
                        )
            return {"ok": True, "status": "active", "treaty_id": tid}
        return {"ok": True, "status": treaty["status"], "treaty_id": tid, "signed": list(signed)}

    def sign_proposal(self, actor: str, proposal_id: str) -> dict[str, Any]:
        local = self.local_node()
        self._sovereign_allow(actor, local["domain_id"], "treaty.sign")
        out = self.negotiation.sign(
            proposal_id,
            domain_id=local["domain_id"],
            identity_id=actor,
            public_key=local["federation_public_key"],
            private_key=self._require_priv(),
        )
        # push signature to counterpart so both sides can activate
        prop = self.negotiation.get_proposal(proposal_id)
        peer_dom = prop["to_domain_id"] if prop["from_domain_id"] == local["domain_id"] else prop["from_domain_id"]
        sigs = self.store.fetchall(
            "SELECT * FROM treaty_signatures WHERE treaty_id=? AND domain_id=? ORDER BY signed_at DESC LIMIT 1",
            (out["treaty_id"], local["domain_id"]),
        )
        if sigs:
            try:
                out["peer_push"] = self.push_signature_to_peer(out["treaty_id"], peer_dom, dict(sigs[0]))
            except Exception as e:
                out["peer_push_error"] = str(e)
        self.audit.append(actor_identity_id=actor, domain_id=local["domain_id"], action="treaty.sign", result=out["status"], target=out["treaty_id"])
        return out

    def accept_proposal(self, actor: str, proposal_id: str) -> dict[str, Any]:
        local = self.local_node()
        self._sovereign_allow(actor, local["domain_id"], "treaty.sign")
        return self.negotiation.accept(proposal_id, local["domain_id"])

    def reject_proposal(self, actor: str, proposal_id: str) -> dict[str, Any]:
        local = self.local_node()
        return self.negotiation.reject(proposal_id, local["domain_id"])

    def counter_proposal(self, actor: str, proposal_id: str, body: dict) -> dict[str, Any]:
        local = self.local_node()
        self._sovereign_allow(actor, local["domain_id"], "treaty.propose")
        return self.negotiation.counter(proposal_id, local["domain_id"], body)

    def suspend_treaty(self, actor: str, treaty_id: str) -> dict[str, Any]:
        local = self.local_node()
        self._sovereign_allow(actor, local["domain_id"], "treaty.terminate")
        out = self.negotiation.suspend(treaty_id)
        self.audit.append(actor_identity_id=actor, domain_id=local["domain_id"], action="treaty.suspend", result="ok", target=treaty_id)
        return out

    def terminate_treaty(self, actor: str, treaty_id: str) -> dict[str, Any]:
        local = self.local_node()
        self._sovereign_allow(actor, local["domain_id"], "treaty.terminate")
        out = self.negotiation.terminate(treaty_id)
        # exit request record
        self.store.execute(
            """INSERT INTO exit_requests(exit_id, treaty_id, domain_id, identity_id, status, created_at)
               VALUES (?,?,?,?,?,?)""",
            (f"texit-{uuid.uuid4()}", treaty_id, local["domain_id"], actor, "completed", utcnow()),
        )
        self.audit.append(actor_identity_id=actor, domain_id=local["domain_id"], action="treaty.terminate", result="ok", target=treaty_id)
        return out

    # ----- messaging -----
    def send_message(self, actor: str, *, treaty_id: str, recipient_identity_id: str, encrypted_payload: str, message_type: str = "vcp.federated", encryption_metadata: dict | None = None, deliver: bool = True) -> dict[str, Any]:
        local = self.local_node()
        self._sovereign_allow(actor, local["domain_id"], "message.send")
        treaty = self.negotiation.get_treaty(treaty_id)
        if treaty["status"] != "active":
            raise Forbidden("treaty_not_active", status=treaty["status"])
        parts = treaty["participant_domain_ids"]
        target = [p for p in parts if p != local["domain_id"]]
        if not target:
            raise ValidationError("no remote participant")
        target_domain_id = target[0]
        if not self.caps.allows(treaty_id=treaty_id, holder_domain_id=local["domain_id"], target_domain_id=target_domain_id, action="federation.message.send"):
            raise Forbidden("capability_denied")
        if not self.circuit.allow(target_domain_id):
            raise Forbidden("peer_circuit_open", domain_id=target_domain_id)
        # quota
        q = self.store.fetchone("SELECT * FROM quotas WHERE treaty_id=? AND resource_type='max_message_rate'", (treaty_id,))
        if q and time.time() - float(q["window_started"] or 0) >= self.rate_window_s:
            self.store.execute("UPDATE quotas SET used=0, window_started=? WHERE quota_id=?", (time.time(), q["quota_id"]))
            q = self.store.fetchone("SELECT * FROM quotas WHERE quota_id=?", (q["quota_id"],))
        if q and float(q["used"]) >= float(q["hard_limit"]):
            raise Forbidden("federation_quota_exceeded")
        raw = {
            "source_domain_id": local["domain_id"],
            "sender_identity_id": actor,
            "recipient_identity_id": recipient_identity_id,
            "encrypted_payload": encrypted_payload,
            "message_type": message_type,
            "encryption_metadata": encryption_metadata or {},
            "treaty_version": treaty["treaty_version"],
            "hop_limit": int(treaty["body"].get("routing_constraints", {}).get("hop_limit", 1)),
        }
        queued = self.outbox.enqueue(treaty_id=treaty_id, target_domain_id=target_domain_id, raw=raw, origin_priv=self._require_priv())
        if q:
            self.store.execute("UPDATE quotas SET used=used+1 WHERE quota_id=?", (q["quota_id"],))
        result = {"queued": queued}
        if deliver:
            result["delivery"] = self.flush_one(queued["envelope"]["federation_message_id"])
        self.audit.append(actor_identity_id=actor, domain_id=local["domain_id"], action="federation.message.send", result="ok", target=queued["envelope"]["federation_message_id"])
        return result

    def flush_one(self, federation_message_id: str) -> dict[str, Any]:
        row = self.store.fetchone("SELECT * FROM outbox WHERE federation_message_id=?", (federation_message_id,))
        if not row:
            raise NotFound("outbox message missing")
        env = json.loads(row["envelope_json"])
        peer = self.discovery.get_peer(row["target_domain_id"])
        if not peer:
            self.outbox.mark_attempt(federation_message_id, ok=False, error="peer_unknown")
            self.circuit.record_failure(row["target_domain_id"])
            return {"ok": False, "error": "peer_unknown"}
        if not self.circuit.allow(row["target_domain_id"]):
            return {"ok": False, "error": "circuit_open"}
        url = peer["gateway_endpoint"].rstrip("/") + "/federation/v1/messages"
        try:
            resp = self.transport.post(url, {"envelope": env})
            if resp.get("ok"):
                self.outbox.mark_attempt(federation_message_id, ok=True, remote_stage=resp.get("status") or "remote_gateway_received")
                self.circuit.record_success(row["target_domain_id"])
                # optional local pulse mirror of ciphertext for enrolled domains
                if self.pulse is not None:
                    try:
                        self.pulse.publish(
                            env["sender_identity_id"],
                            {
                                "message_id": env["federation_message_id"],
                                "sender_identity_id": env["sender_identity_id"],
                                "recipient_identity_id": env["recipient_identity_id"],
                                "source_domain_id": env["source_domain_id"],
                                "target_domain_id": env["source_domain_id"],  # local mirror only
                                "channel_type": "reliable",
                                "ciphertext": env["encrypted_payload"],
                                "encryption_metadata": {**(env.get("encryption_metadata") or {}), "federation": True},
                            },
                        )
                    except Exception:
                        pass
                return {"ok": True, "remote": resp}
            self.outbox.mark_attempt(federation_message_id, ok=False, error=str(resp.get("error") or resp))
            self.circuit.record_failure(row["target_domain_id"])
            return {"ok": False, "remote": resp}
        except Exception as e:
            self.outbox.mark_attempt(federation_message_id, ok=False, error=str(e))
            self.circuit.record_failure(row["target_domain_id"])
            return {"ok": False, "error": str(e)}

    def receive_federation_message(self, envelope: dict[str, Any]) -> dict[str, Any]:
        local = self.local_node()
        if envelope.get("protocol_version") != PROTOCOL:
            raise Forbidden("protocol_version_mismatch", got=envelope.get("protocol_version"), expected=PROTOCOL)
        exp = envelope.get("expires_at")
        try:
            expired = not exp or datetime.fromisoformat(str(exp)) <= datetime.now(timezone.utc)
        except ValueError:
            expired = True
        if expired:
            raise Forbidden("message_expired")
        src = envelope.get("source_domain_id")
        # loop protection: a message must never arrive claiming to originate from this node
        if src == local["domain_id"]:
            raise Forbidden("loop_detected")
        self.trust.assert_trusted(src)
        treaty_id = envelope.get("treaty_id")
        treaty = self.negotiation.get_treaty(treaty_id)
        if treaty["status"] != "active":
            raise Forbidden("treaty_not_active")
        if local["domain_id"] not in treaty["participant_domain_ids"]:
            raise Forbidden("not_participant")
        if not self.caps.allows(
            treaty_id=treaty_id,
            holder_domain_id=src,
            target_domain_id=local["domain_id"],
            action="federation.message.send",
        ):
            raise Forbidden("capability_denied")
        # relay denied unless allowed; hop budget enforced
        hops = int(envelope.get("hop_count") or 0)
        if hops > 0 and not treaty["body"].get("routing_constraints", {}).get("allow_relay"):
            raise Forbidden("relay_not_authorized")
        if hops > int(envelope.get("hop_limit") or 1):
            raise Forbidden("hop_limit_exceeded")
        out = self.outbox.receive(envelope, local_domain_id=local["domain_id"])
        # deliver ciphertext into local pulse inbox path if available
        if self.pulse is not None and not out.get("duplicate"):
            try:
                self.pulse.publish(
                    envelope["sender_identity_id"],
                    {
                        "message_id": envelope["federation_message_id"],
                        "sender_identity_id": envelope["sender_identity_id"],
                        "recipient_identity_id": envelope["recipient_identity_id"],
                        "source_domain_id": local["domain_id"],
                        "target_domain_id": local["domain_id"],
                        "channel_type": "reliable",
                        "ciphertext": envelope["encrypted_payload"],
                        "encryption_metadata": {
                            **(envelope.get("encryption_metadata") or {}),
                            "federation_ingress": True,
                            "source_domain_id": src,
                            "treaty_id": treaty_id,
                        },
                    },
                    federation_ingress_actor=local["identity_id"],
                )
                out["status"] = "remote_delivered"
            except Exception as e:
                out["pulse_error"] = str(e)
        if (
            self.mail_ingress_hook is not None
            and not out.get("duplicate")
            and envelope.get("message_type") == "vmail.hpke.v1"
        ):
            try:
                self.mail_ingress_hook(envelope)
            except Exception as e:
                out["mail_error"] = str(e)
        self.audit.append(
            actor_identity_id=envelope.get("sender_identity_id") or "remote",
            domain_id=local["domain_id"],
            action="federation.message.receive",
            result="ok" if out.get("ok") else "fail",
            target=envelope.get("federation_message_id"),
        )
        return out

    def health(self) -> dict[str, Any]:
        try:
            node = self.local_node()
            bootstrapped = True
        except NotFound:
            node = None
            bootstrapped = False
        return {
            "ok": True,
            "module": "treaty",
            "version": "0.1.0",
            "bootstrapped": bootstrapped,
            "domain_id": (node or {}).get("domain_id"),
            "peers": len(self.discovery.list_peers()),
            "treaties": len(self.negotiation.list_treaties()),
            "holds_user_private_keys": False,
            "hardware_hsm": False,
            "audit_status": "not_performed",
            "production_clearance": False,
            "official_server_required": False,
            "multiparty_status": "partial",
            "tls_note": "transport_tls_not_user_e2e",
        }

    def metrics(self) -> dict[str, Any]:
        out_n = self.store.fetchone("SELECT COUNT(*) AS c FROM outbox")["c"]
        in_n = self.store.fetchone("SELECT COUNT(*) AS c FROM inbox")["c"]
        fail_n = self.store.fetchone("SELECT COUNT(*) AS c FROM outbox WHERE status='failed'")["c"]
        return {"outbox": out_n, "inbox": in_n, "outbox_failed": fail_n, "peers": len(self.discovery.list_peers())}

    def queues(self) -> dict[str, Any]:
        return {
            "outbox_pending": self.outbox.pending(100),
            "inbox_recent": [dict(r) for r in self.store.fetchall("SELECT federation_message_id, status, source_domain_id, created_at FROM inbox ORDER BY created_at DESC LIMIT 50")],
        }
