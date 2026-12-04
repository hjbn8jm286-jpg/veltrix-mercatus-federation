"""Sovereign 0.1.0 — governance, policy, capability, treasury, agent, dual-root tests."""
from __future__ import annotations

import sys
import tempfile
import threading
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / p) for p in ("sovereign", "core", "genesis", "pulse")]

from veltrix_sovereign.charter import PROTOCOL_INVARIANTS, default_charter, validate_charter  # noqa: E402
from veltrix_sovereign.engine import SovereignEngine  # noqa: E402
from veltrix_sovereign.errors import Forbidden, ValidationError  # noqa: E402
from veltrix_sovereign.store import Store  # noqa: E402


class SovereignCoreTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.eng = SovereignEngine(Store(Path(self.tmp.name) / "s.sqlite3"))
        self.eng.bootstrap_domain("dom-a", "id-owner-a", mode="owner")
        self.eng.bootstrap_domain("dom-b", "id-owner-b", mode="owner")

    def tearDown(self):
        self.eng.store.close()
        self.tmp.cleanup()

    def test_illegal_charter_invariant_disabled(self):
        bad = default_charter()
        bad["protocol_invariants"] = {**PROTOCOL_INVARIANTS, "forbid_central_decrypt_backdoor": False}
        with self.assertRaises(ValidationError):
            validate_charter(bad)

    def test_charter_conflict_and_publish(self):
        body = default_charter(governance_mode="council")
        prop = self.eng.propose_charter("id-owner-a", "dom-a", body)
        self.assertIn("proposal", prop)
        pub = self.eng.publish_charter("id-owner-a", "dom-a", prop["version"])
        self.assertEqual(pub["charter"]["governance_mode"], "council")

    def test_protocol_deny_decrypt(self):
        d = self.eng.evaluate({
            "subject_identity_id": "id-owner-a",
            "source_domain_id": "dom-a",
            "target_domain_id": "dom-a",
            "requested_action": "vault.decrypt_e2e",
        })
        self.assertEqual(d["decision"], "deny")

    def test_peer_domain_cannot_manage(self):
        d = self.eng.evaluate({
            "subject_identity_id": "id-owner-a",
            "source_domain_id": "dom-a",
            "target_domain_id": "dom-b",
            "requested_action": "charter.publish",
        })
        self.assertEqual(d["decision"], "deny")

    def test_capability_no_amplification_and_revoke_cascade(self):
        parent = self.eng.capabilities.grant(
            issuer_identity_id="id-owner-a",
            holder_identity_id="id-admin",
            domain_scope="dom-a",
            action_scope="pulse.publish",
            delegable=True,
            max_delegation_depth=2,
        )
        with self.assertRaises(Forbidden):
            self.eng.capabilities.grant(
                issuer_identity_id="id-admin",
                holder_identity_id="id-child",
                domain_scope="dom-a",
                action_scope="*",
                parent_grant_id=parent["grant_id"],
            )
        child = self.eng.capabilities.grant(
            issuer_identity_id="id-admin",
            holder_identity_id="id-child",
            domain_scope="dom-a",
            action_scope="pulse.publish",
            parent_grant_id=parent["grant_id"],
            max_delegation_depth=2,
        )
        self.assertTrue(self.eng.capabilities.holder_allows("id-child", "dom-a", "pulse.publish"))
        self.eng.capabilities.revoke(parent["grant_id"], cascade=True)
        self.assertFalse(self.eng.capabilities.holder_allows("id-child", "dom-a", "pulse.publish"))
        self.assertEqual(self.eng.capabilities.get(child["grant_id"])["revocation_status"], "revoked")

    def test_expired_capability_denied(self):
        self.eng.capabilities.grant(
            issuer_identity_id="id-owner-a",
            holder_identity_id="id-temp",
            domain_scope="dom-a",
            action_scope="pulse.publish",
            expires_at="2000-01-01T00:00:00+00:00",
        )
        self.assertFalse(self.eng.capabilities.holder_allows("id-temp", "dom-a", "pulse.publish"))

    def test_governance_modes_vote_and_duplicate(self):
        self.eng.governance.set_mode("dom-a", "council", "id-owner-a")
        prop = self.eng.governance.create_proposal(
            domain_id="dom-a",
            proposer_identity_id="id-owner-a",
            proposal_type="admin.appoint",
            title="appoint",
            body={"identity_id": "id-admin"},
            policy_version=1,
            quorum=2,
            threshold=0.5,
        )
        self.eng.governance.vote(prop["proposal_id"], "id-owner-a", "aye")
        with self.assertRaises(Exception):
            self.eng.governance.vote(prop["proposal_id"], "id-owner-a", "aye")
        tall = self.eng.governance.vote(prop["proposal_id"], "id-admin", "aye")
        self.assertTrue(tall["passed"])

    def test_m_of_n_approval_and_mismatch(self):
        ap = self.eng.approvals.create(
            domain_id="dom-a",
            requester_identity_id="id-owner-a",
            action="agent.authorize",
            target_resource="agent-1",
            params={"x": 1},
            policy_version=1,
            m=2,
            n=2,
        )
        r1 = self.eng.approvals.decide(ap["approval_id"], "id-a1", "approve")
        self.assertEqual(r1["status"], "pending")
        r2 = self.eng.approvals.decide(ap["approval_id"], "id-a2", "approve")
        self.assertEqual(r2["status"], "approved")
        with self.assertRaises(Forbidden):
            self.eng.approvals.assert_usable(
                ap["approval_id"],
                action="other.action",
                target="agent-1",
                params={"x": 1},
                policy_version=1,
            )

    def test_agent_cannot_self_approve_or_elevate(self):
        d = self.eng.evaluate({
            "subject_identity_id": "agent-1",
            "subject_type": "agent",
            "source_domain_id": "dom-a",
            "target_domain_id": "dom-a",
            "requested_action": "agent.self_elevate",
        })
        self.assertEqual(d["decision"], "deny")
        ap = self.eng.approvals.create(
            domain_id="dom-a",
            requester_identity_id="agent-1",
            action="resource.allocate",
            target_resource="dom-a",
            params={},
            policy_version=1,
        )
        with self.assertRaises(Forbidden):
            self.eng.approvals.decide(ap["approval_id"], "agent-1", "approve", subject_type="agent")

    def test_treasury_hard_limit_and_concurrent_reserve(self):
        acct = self.eng.treasury.ensure_account("dom-a")
        self.eng.treasury.allocate(acct, "pulse_messages_per_min", 10)
        self.eng.treasury.reserve(acct, "pulse_messages_per_min", 6)
        errors = []

        def try_reserve():
            try:
                self.eng.treasury.reserve(acct, "pulse_messages_per_min", 6)
            except Exception as e:
                errors.append(e)

        threads = [threading.Thread(target=try_reserve) for _ in range(4)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertTrue(errors)
        info = self.eng.treasury.inspect_account(acct)
        alloc = next(a for a in info["allocations"] if a["resource_type"] == "pulse_messages_per_min")
        self.assertLessEqual(float(alloc["reserved"]) + float(alloc["used"]), 10.0 + 1e-9)

    def test_data_egress_restricted(self):
        d = self.eng.evaluate({
            "subject_identity_id": "id-owner-a",
            "source_domain_id": "dom-a",
            "target_domain_id": "dom-a",
            "requested_action": "data.egress",
            "session_context": {"data_class": "RESTRICTED", "egress_dest": "external_model"},
        })
        self.assertEqual(d["decision"], "deny")

    def test_emergency_auto_expire_and_no_decrypt(self):
        with self.assertRaises(Forbidden):
            self.eng.emergency.activate(
                domain_id="dom-a",
                activator_identity_id="id-owner-a",
                reason="test",
                scope={"grant_decrypt": True},
            )
        em = self.eng.emergency.activate(
            domain_id="dom-a",
            activator_identity_id="id-owner-a",
            reason="test",
            scope={"block_cross_domain": True},
            duration_seconds=1,
        )
        # force expire
        self.eng.store.execute(
            "UPDATE emergency_actions SET expires_at='2000-01-01T00:00:00+00:00' WHERE action_id=?",
            (em["action_id"],),
        )
        n = self.eng.emergency.expire_due()
        self.assertGreaterEqual(n, 1)

    def test_independence_plan_no_key_copy(self):
        plan = self.eng.independence.plan("dom-a", "independence", "id-owner-a")
        self.assertIn("no_active_private_key_duplication", plan["plan"]["identity_migration_impact"])
        self.assertIn("copy_active_private_keys", plan["plan"]["forbids"])

    def test_policy_unavailable_fail_closed(self):
        self.eng.policy.set_unavailable(True)
        d = self.eng.evaluate({
            "subject_identity_id": "id-owner-a",
            "source_domain_id": "dom-a",
            "target_domain_id": "dom-a",
            "requested_action": "charter.publish",
        })
        self.assertEqual(d["decision"], "deny")
        self.assertEqual(d["reason_code"], "policy_service_unavailable")
        self.eng.policy.set_unavailable(False)

    def test_audit_no_secrets_and_chain(self):
        self.eng.audit.append(
            actor_identity_id="id-owner-a",
            domain_id="dom-a",
            action="test",
            result="ok",
            detail={"private_key": "SECRET", "ok": 1},
        )
        events = self.eng.audit.list_events("dom-a", limit=1)
        self.assertEqual(events[0]["detail_json"].count("SECRET"), 0)
        self.assertTrue(self.eng.audit.verify_chain()["ok"])

    def test_dual_independent_roots(self):
        a = SovereignEngine(Store(Path(self.tmp.name) / "a.sqlite3"))
        b = SovereignEngine(Store(Path(self.tmp.name) / "b.sqlite3"))
        a.bootstrap_domain("root-a", "owner-a")
        b.bootstrap_domain("root-b", "owner-b")
        a.propose_charter("owner-a", "root-a", default_charter(max_children=50))
        # A cannot mutate B
        d = a.evaluate({
            "subject_identity_id": "owner-a",
            "source_domain_id": "root-a",
            "target_domain_id": "root-b",
            "requested_action": "charter.publish",
        })
        self.assertEqual(d["decision"], "deny")
        # B local governance without A
        a.store.close()
        ch = b.get_charter("root-b")
        self.assertEqual(ch["status"], "published")
        b.store.close()


class SovereignPerfSmoke(unittest.TestCase):
    def test_policy_p95_budget_smoke(self):
        tmp = tempfile.TemporaryDirectory()
        eng = SovereignEngine(Store(Path(tmp.name) / "p.sqlite3"))
        eng.bootstrap_domain("dom-p", "id-p")
        import time
        samples = []
        for i in range(200):
            t0 = time.perf_counter()
            eng.evaluate({
                "subject_identity_id": "id-p",
                "source_domain_id": "dom-p",
                "target_domain_id": "dom-p",
                "requested_action": "pulse.publish",
            },)
            samples.append((time.perf_counter() - t0) * 1000)
        samples.sort()
        p95 = samples[int(len(samples) * 0.95) - 1]
        # Soft smoke: report only; hard CI gate loose for laptop variance
        self.assertLess(p95, 50.0, f"p95={p95}")
        eng.store.close()
        tmp.cleanup()


if __name__ == "__main__":
    unittest.main()
