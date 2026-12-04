"""Treaty SQLite store — federation entities bound to Domain ID + Identity ID."""
from __future__ import annotations
import sqlite3
from pathlib import Path
from typing import Any, Iterator

SCHEMA = """
PRAGMA journal_mode=WAL;
PRAGMA foreign_keys=ON;

CREATE TABLE IF NOT EXISTS peers (
  peer_id TEXT PRIMARY KEY,
  domain_id TEXT NOT NULL UNIQUE,
  domain_name TEXT NOT NULL,
  gateway_endpoint TEXT NOT NULL,
  federation_public_key TEXT NOT NULL,
  identity_reference TEXT NOT NULL,
  supported_protocol_versions TEXT NOT NULL,
  supported_capabilities TEXT NOT NULL,
  certificate_fingerprint TEXT NOT NULL,
  descriptor_version INTEGER NOT NULL,
  issued_at TEXT NOT NULL,
  expires_at TEXT,
  signature TEXT NOT NULL,
  trust_status TEXT NOT NULL DEFAULT 'untrusted',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS trust_anchors (
  anchor_id TEXT PRIMARY KEY,
  domain_id TEXT NOT NULL,
  public_key_fingerprint TEXT NOT NULL,
  public_key TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'active',
  created_at TEXT NOT NULL,
  revoked_at TEXT,
  UNIQUE(domain_id, public_key_fingerprint)
);

CREATE TABLE IF NOT EXISTS treaties (
  treaty_id TEXT PRIMARY KEY,
  treaty_version INTEGER NOT NULL,
  treaty_type TEXT NOT NULL,
  participant_domain_ids TEXT NOT NULL,
  participant_identity_ids TEXT NOT NULL,
  body_json TEXT NOT NULL,
  canonical_digest TEXT NOT NULL,
  status TEXT NOT NULL,
  valid_from TEXT,
  expires_at TEXT,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS treaty_versions (
  treaty_id TEXT NOT NULL,
  version INTEGER NOT NULL,
  body_json TEXT NOT NULL,
  canonical_digest TEXT NOT NULL,
  created_at TEXT NOT NULL,
  PRIMARY KEY(treaty_id, version)
);

CREATE TABLE IF NOT EXISTS proposals (
  proposal_id TEXT PRIMARY KEY,
  treaty_id TEXT,
  from_domain_id TEXT NOT NULL,
  to_domain_id TEXT NOT NULL,
  proposer_identity_id TEXT NOT NULL,
  treaty_type TEXT NOT NULL,
  body_json TEXT NOT NULL,
  canonical_digest TEXT NOT NULL,
  status TEXT NOT NULL,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS treaty_signatures (
  signature_id TEXT PRIMARY KEY,
  treaty_id TEXT NOT NULL,
  treaty_version INTEGER NOT NULL,
  domain_id TEXT NOT NULL,
  identity_id TEXT NOT NULL,
  canonical_digest TEXT NOT NULL,
  signature TEXT NOT NULL,
  signed_at TEXT NOT NULL,
  UNIQUE(treaty_id, treaty_version, domain_id)
);

CREATE TABLE IF NOT EXISTS capabilities (
  capability_id TEXT PRIMARY KEY,
  treaty_id TEXT NOT NULL,
  issuer_domain_id TEXT NOT NULL,
  holder_identity_id TEXT NOT NULL,
  target_domain_id TEXT NOT NULL,
  action_scope TEXT NOT NULL,
  resource_scope TEXT NOT NULL DEFAULT '*',
  audience TEXT NOT NULL DEFAULT '*',
  quota_constraints_json TEXT NOT NULL DEFAULT '{}',
  valid_from TEXT NOT NULL,
  expires_at TEXT,
  signature TEXT NOT NULL,
  revocation_status TEXT NOT NULL DEFAULT 'active',
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS routes (
  route_id TEXT PRIMARY KEY,
  treaty_id TEXT NOT NULL,
  source_domain_id TEXT NOT NULL,
  target_domain_id TEXT NOT NULL,
  hop_limit INTEGER NOT NULL DEFAULT 1,
  allow_relay INTEGER NOT NULL DEFAULT 0,
  status TEXT NOT NULL DEFAULT 'active',
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS sessions (
  session_id TEXT PRIMARY KEY,
  treaty_id TEXT NOT NULL,
  peer_domain_id TEXT NOT NULL,
  status TEXT NOT NULL,
  established_at TEXT NOT NULL,
  expires_at TEXT,
  last_seen_at TEXT
);

CREATE TABLE IF NOT EXISTS outbox (
  outbox_id TEXT PRIMARY KEY,
  federation_message_id TEXT NOT NULL UNIQUE,
  treaty_id TEXT NOT NULL,
  target_domain_id TEXT NOT NULL,
  envelope_json TEXT NOT NULL,
  status TEXT NOT NULL,
  attempts INTEGER NOT NULL DEFAULT 0,
  next_attempt_at TEXT,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  last_error TEXT
);

CREATE TABLE IF NOT EXISTS inbox (
  inbox_id TEXT PRIMARY KEY,
  federation_message_id TEXT NOT NULL UNIQUE,
  treaty_id TEXT NOT NULL,
  source_domain_id TEXT NOT NULL,
  envelope_json TEXT NOT NULL,
  status TEXT NOT NULL,
  payload_digest TEXT NOT NULL,
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS receipts (
  receipt_id TEXT PRIMARY KEY,
  federation_message_id TEXT NOT NULL,
  stage TEXT NOT NULL,
  payload_digest TEXT NOT NULL,
  actor_domain_id TEXT NOT NULL,
  signature TEXT NOT NULL,
  created_at TEXT NOT NULL,
  UNIQUE(federation_message_id, stage, actor_domain_id)
);

CREATE TABLE IF NOT EXISTS handshake_nonces (
  nonce TEXT PRIMARY KEY,
  peer_domain_id TEXT NOT NULL,
  consumed_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS dedupe (
  dedupe_key TEXT PRIMARY KEY,
  federation_message_id TEXT NOT NULL,
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS quotas (
  quota_id TEXT PRIMARY KEY,
  treaty_id TEXT NOT NULL,
  resource_type TEXT NOT NULL,
  hard_limit REAL NOT NULL,
  used REAL NOT NULL DEFAULT 0,
  window_started REAL NOT NULL DEFAULT 0,
  UNIQUE(treaty_id, resource_type)
);

CREATE TABLE IF NOT EXISTS revocations (
  revocation_id TEXT PRIMARY KEY,
  object_type TEXT NOT NULL,
  object_id TEXT NOT NULL,
  domain_id TEXT NOT NULL,
  reason TEXT,
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS exit_requests (
  exit_id TEXT PRIMARY KEY,
  treaty_id TEXT NOT NULL,
  domain_id TEXT NOT NULL,
  identity_id TEXT NOT NULL,
  status TEXT NOT NULL,
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS audit_events (
  event_id TEXT PRIMARY KEY,
  seq INTEGER NOT NULL UNIQUE,
  actor_identity_id TEXT NOT NULL,
  domain_id TEXT NOT NULL,
  action TEXT NOT NULL,
  target TEXT,
  result TEXT NOT NULL,
  timestamp TEXT NOT NULL,
  prev_hash TEXT,
  integrity_hash TEXT NOT NULL,
  detail_json TEXT NOT NULL DEFAULT '{}'
);

CREATE TABLE IF NOT EXISTS peer_circuit (
  domain_id TEXT PRIMARY KEY,
  state TEXT NOT NULL DEFAULT 'closed', -- closed|open|half_open
  failures INTEGER NOT NULL DEFAULT 0,
  opened_at TEXT,
  updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS local_node (
  flag INTEGER PRIMARY KEY CHECK(flag=1),
  domain_id TEXT NOT NULL,
  domain_name TEXT NOT NULL,
  identity_id TEXT NOT NULL,
  gateway_endpoint TEXT NOT NULL,
  federation_public_key TEXT NOT NULL,
  federation_private_key_ref TEXT NOT NULL,
  certificate_fingerprint TEXT NOT NULL
);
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
