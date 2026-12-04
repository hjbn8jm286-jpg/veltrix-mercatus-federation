"""Sovereign SQLite store — governance entities with Domain ID binding."""
from __future__ import annotations

import sqlite3
from pathlib import Path
from typing import Any, Iterator


SCHEMA = """
PRAGMA journal_mode=WAL;
PRAGMA foreign_keys=ON;

CREATE TABLE IF NOT EXISTS domain_governance (
  domain_id TEXT PRIMARY KEY,
  governance_mode TEXT NOT NULL DEFAULT 'owner',
  owner_identity_id TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'active',
  independence_state TEXT NOT NULL DEFAULT 'dependent',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS charters (
  domain_id TEXT NOT NULL,
  version INTEGER NOT NULL,
  status TEXT NOT NULL, -- draft|proposed|published|rolled_back
  body_json TEXT NOT NULL,
  schema_version TEXT NOT NULL,
  created_by TEXT NOT NULL,
  created_at TEXT NOT NULL,
  published_at TEXT,
  signature TEXT,
  proposal_id TEXT,
  PRIMARY KEY (domain_id, version)
);
CREATE INDEX IF NOT EXISTS idx_charters_status ON charters(domain_id, status);

CREATE TABLE IF NOT EXISTS policy_versions (
  domain_id TEXT NOT NULL,
  version INTEGER NOT NULL,
  charter_version INTEGER NOT NULL,
  body_json TEXT NOT NULL,
  created_at TEXT NOT NULL,
  PRIMARY KEY (domain_id, version)
);

CREATE TABLE IF NOT EXISTS governance_roles (
  role_id TEXT PRIMARY KEY,
  domain_id TEXT NOT NULL,
  identity_id TEXT NOT NULL,
  role_name TEXT NOT NULL,
  created_at TEXT NOT NULL,
  revoked_at TEXT,
  UNIQUE(domain_id, identity_id, role_name)
);

CREATE TABLE IF NOT EXISTS capability_grants (
  grant_id TEXT PRIMARY KEY,
  issuer_identity_id TEXT NOT NULL,
  holder_identity_id TEXT NOT NULL,
  domain_scope TEXT NOT NULL,
  action_scope TEXT NOT NULL,
  resource_scope TEXT NOT NULL DEFAULT '*',
  delegation_depth INTEGER NOT NULL DEFAULT 0,
  max_delegation_depth INTEGER NOT NULL DEFAULT 0,
  delegable INTEGER NOT NULL DEFAULT 0,
  valid_from TEXT NOT NULL,
  expires_at TEXT,
  quota_constraints_json TEXT NOT NULL DEFAULT '{}',
  approval_requirements_json TEXT NOT NULL DEFAULT '{}',
  revocation_status TEXT NOT NULL DEFAULT 'active',
  parent_grant_id TEXT,
  signature TEXT NOT NULL,
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_cap_holder ON capability_grants(holder_identity_id, domain_scope, revocation_status);

CREATE TABLE IF NOT EXISTS delegation_chains (
  chain_id TEXT PRIMARY KEY,
  root_grant_id TEXT NOT NULL,
  grant_ids_json TEXT NOT NULL,
  domain_id TEXT NOT NULL,
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS proposals (
  proposal_id TEXT PRIMARY KEY,
  domain_id TEXT NOT NULL,
  proposer_identity_id TEXT NOT NULL,
  proposal_type TEXT NOT NULL,
  title TEXT NOT NULL,
  body_json TEXT NOT NULL,
  content_digest TEXT NOT NULL,
  policy_version INTEGER NOT NULL,
  status TEXT NOT NULL,
  quorum INTEGER NOT NULL DEFAULT 1,
  threshold REAL NOT NULL DEFAULT 1.0,
  opens_at TEXT NOT NULL,
  closes_at TEXT,
  created_at TEXT NOT NULL,
  signature TEXT
);

CREATE TABLE IF NOT EXISTS votes (
  vote_id TEXT PRIMARY KEY,
  proposal_id TEXT NOT NULL,
  voter_identity_id TEXT NOT NULL,
  choice TEXT NOT NULL, -- aye|nay|abstain
  content_digest TEXT NOT NULL,
  policy_version INTEGER NOT NULL,
  created_at TEXT NOT NULL,
  UNIQUE(proposal_id, voter_identity_id)
);

CREATE TABLE IF NOT EXISTS approvals (
  approval_id TEXT PRIMARY KEY,
  domain_id TEXT NOT NULL,
  requester_identity_id TEXT NOT NULL,
  action TEXT NOT NULL,
  target_resource TEXT NOT NULL,
  params_digest TEXT NOT NULL,
  policy_version INTEGER NOT NULL,
  required_m INTEGER NOT NULL,
  required_n INTEGER NOT NULL,
  role_constraint TEXT,
  humans_only INTEGER NOT NULL DEFAULT 1,
  status TEXT NOT NULL,
  expires_at TEXT NOT NULL,
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS approval_decisions (
  decision_id TEXT PRIMARY KEY,
  approval_id TEXT NOT NULL,
  identity_id TEXT NOT NULL,
  decision TEXT NOT NULL, -- approve|reject
  created_at TEXT NOT NULL,
  UNIQUE(approval_id, identity_id)
);

CREATE TABLE IF NOT EXISTS resource_accounts (
  account_id TEXT PRIMARY KEY,
  domain_id TEXT NOT NULL,
  account_type TEXT NOT NULL, -- root|domain|project|agent|device
  parent_account_id TEXT,
  owner_identity_id TEXT,
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS resource_allocations (
  allocation_id TEXT PRIMARY KEY,
  account_id TEXT NOT NULL,
  resource_type TEXT NOT NULL,
  hard_limit REAL NOT NULL,
  soft_limit REAL NOT NULL,
  reserved REAL NOT NULL DEFAULT 0,
  used REAL NOT NULL DEFAULT 0,
  updated_at TEXT NOT NULL,
  UNIQUE(account_id, resource_type)
);

CREATE TABLE IF NOT EXISTS budget_reservations (
  reservation_id TEXT PRIMARY KEY,
  account_id TEXT NOT NULL,
  resource_type TEXT NOT NULL,
  amount REAL NOT NULL,
  status TEXT NOT NULL, -- held|committed|released
  created_at TEXT NOT NULL,
  released_at TEXT
);

CREATE TABLE IF NOT EXISTS usage_records (
  usage_id TEXT PRIMARY KEY,
  account_id TEXT NOT NULL,
  resource_type TEXT NOT NULL,
  amount REAL NOT NULL,
  actor_identity_id TEXT NOT NULL,
  created_at TEXT NOT NULL,
  meta_json TEXT NOT NULL DEFAULT '{}'
);

CREATE TABLE IF NOT EXISTS agent_mandates (
  mandate_id TEXT PRIMARY KEY,
  agent_identity_id TEXT NOT NULL,
  responsible_human_id TEXT NOT NULL,
  authorized_domain_id TEXT NOT NULL,
  body_json TEXT NOT NULL,
  revocation_status TEXT NOT NULL DEFAULT 'active',
  valid_from TEXT NOT NULL,
  expires_at TEXT,
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS emergency_actions (
  action_id TEXT PRIMARY KEY,
  domain_id TEXT NOT NULL,
  activator_identity_id TEXT NOT NULL,
  scope_json TEXT NOT NULL,
  reason TEXT NOT NULL,
  status TEXT NOT NULL,
  activated_at TEXT NOT NULL,
  expires_at TEXT NOT NULL,
  deactivated_at TEXT,
  approval_id TEXT
);

CREATE TABLE IF NOT EXISTS independence_requests (
  request_id TEXT PRIMARY KEY,
  domain_id TEXT NOT NULL,
  requester_identity_id TEXT NOT NULL,
  mode TEXT NOT NULL, -- fork|migration|independence
  plan_json TEXT NOT NULL,
  status TEXT NOT NULL,
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS audit_events (
  event_id TEXT PRIMARY KEY,
  seq INTEGER NOT NULL,
  actor_identity_id TEXT NOT NULL,
  domain_id TEXT NOT NULL,
  action TEXT NOT NULL,
  target TEXT,
  policy_version INTEGER,
  decision_id TEXT,
  result TEXT NOT NULL,
  timestamp TEXT NOT NULL,
  correlation_id TEXT,
  prev_hash TEXT,
  integrity_hash TEXT NOT NULL,
  detail_json TEXT NOT NULL DEFAULT '{}'
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_audit_seq ON audit_events(seq);

CREATE TABLE IF NOT EXISTS decision_cache (
  cache_key TEXT PRIMARY KEY,
  decision_json TEXT NOT NULL,
  expires_at TEXT NOT NULL,
  policy_version INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS policy_unavailable (
  flag INTEGER PRIMARY KEY CHECK(flag=1),
  unavailable INTEGER NOT NULL DEFAULT 0
);
INSERT OR IGNORE INTO policy_unavailable(flag, unavailable) VALUES (1, 0);
"""


class Store:
    def __init__(self, path: Path | str):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(str(self.path), check_same_thread=False, isolation_level=None)
        self._conn.row_factory = sqlite3.Row
        self._conn.execute("PRAGMA busy_timeout=5000")
        self._conn.executescript(SCHEMA)

    def close(self) -> None:
        self._conn.close()

    def execute(self, sql: str, params: tuple | list = ()) -> sqlite3.Cursor:
        return self._conn.execute(sql, params)

    def executemany(self, sql: str, seq: Any) -> sqlite3.Cursor:
        return self._conn.executemany(sql, seq)

    def fetchone(self, sql: str, params: tuple | list = ()) -> sqlite3.Row | None:
        return self.execute(sql, params).fetchone()

    def fetchall(self, sql: str, params: tuple | list = ()) -> list[sqlite3.Row]:
        return list(self.execute(sql, params).fetchall())

    def transaction(self) -> Iterator[sqlite3.Connection]:
        self._conn.execute("BEGIN IMMEDIATE")
        try:
            yield self._conn
            self._conn.execute("COMMIT")
        except Exception:
            self._conn.execute("ROLLBACK")
            raise
