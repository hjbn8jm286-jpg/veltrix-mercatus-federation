from __future__ import annotations

import json
import secrets
import sqlite3
import threading
import time
import uuid
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterator

from . import SCHEMA_VERSION

_SCHEMA = """
PRAGMA journal_mode=WAL;
PRAGMA foreign_keys=ON;

CREATE TABLE IF NOT EXISTS vault_keys (
  key_id TEXT PRIMARY KEY,
  owner_identity_id TEXT,
  domain_id TEXT,
  group_id TEXT,
  key_type TEXT NOT NULL,
  algorithm TEXT NOT NULL,
  key_purpose TEXT NOT NULL,
  public_key TEXT,
  secure_storage_reference TEXT NOT NULL,
  key_version INTEGER NOT NULL,
  key_status TEXT NOT NULL,
  created_at TEXT NOT NULL,
  expires_at TEXT,
  rotated_at TEXT,
  revoked_at TEXT,
  previous_key_id TEXT,
  trust_binding TEXT NOT NULL,
  FOREIGN KEY(previous_key_id) REFERENCES vault_keys(key_id)
);
CREATE INDEX IF NOT EXISTS idx_vault_keys_owner ON vault_keys(owner_identity_id, key_status);
CREATE INDEX IF NOT EXISTS idx_vault_keys_domain ON vault_keys(domain_id, key_status);

CREATE TABLE IF NOT EXISTS domain_vaults (
  domain_id TEXT PRIMARY KEY,
  governance_mode TEXT NOT NULL,
  encryption_suite TEXT NOT NULL,
  ipc_policy TEXT NOT NULL,
  trust_policy TEXT NOT NULL,
  recovery_policy TEXT NOT NULL,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS encrypted_envelopes (
  envelope_id TEXT PRIMARY KEY,
  protocol_version TEXT NOT NULL,
  message_id TEXT NOT NULL UNIQUE,
  sender_identity_id TEXT NOT NULL,
  recipient_identity_id TEXT,
  group_id TEXT,
  source_domain_id TEXT NOT NULL,
  target_domain_id TEXT NOT NULL,
  message_type TEXT NOT NULL,
  encryption_suite TEXT NOT NULL,
  sender_key_id TEXT NOT NULL,
  recipient_key_id TEXT,
  group_epoch INTEGER,
  key_version INTEGER NOT NULL,
  encapsulated_key TEXT,
  nonce TEXT NOT NULL,
  ciphertext BLOB NOT NULL,
  authenticated_metadata TEXT NOT NULL,
  signature TEXT NOT NULL,
  created_at TEXT NOT NULL,
  expires_at TEXT,
  replay_guard TEXT NOT NULL,
  delivery_state TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_envelopes_recipient ON encrypted_envelopes(recipient_identity_id, created_at);
CREATE INDEX IF NOT EXISTS idx_envelopes_group ON encrypted_envelopes(group_id, group_epoch);

CREATE TABLE IF NOT EXISTS vault_groups (
  group_id TEXT PRIMARY KEY,
  domain_id TEXT NOT NULL,
  state_ref TEXT NOT NULL,
  epoch INTEGER NOT NULL,
  ciphersuite TEXT NOT NULL,
  state_hash TEXT NOT NULL,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  last_commit_message_id TEXT
);

CREATE TABLE IF NOT EXISTS vault_backups (
  backup_id TEXT PRIMARY KEY,
  scope_type TEXT NOT NULL,
  scope_id TEXT NOT NULL,
  storage_ref TEXT NOT NULL,
  wrapped_by_key_id TEXT NOT NULL,
  backup_hash TEXT NOT NULL,
  created_at TEXT NOT NULL,
  restored_at TEXT,
  status TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS recovery_preparations (
  recovery_id TEXT PRIMARY KEY,
  owner_identity_id TEXT,
  domain_id TEXT,
  recovery_key_id TEXT NOT NULL,
  credential_hint TEXT NOT NULL,
  policy_snapshot TEXT NOT NULL,
  created_at TEXT NOT NULL,
  used_at TEXT,
  status TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS independent_audit_attestations (
  attestation_id TEXT PRIMARY KEY,
  auditor_org TEXT NOT NULL,
  report_sha256 TEXT NOT NULL,
  report_uri TEXT,
  scope TEXT NOT NULL,
  verdict TEXT NOT NULL,
  created_at TEXT NOT NULL,
  actor_id TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS vault_audit_events (
  event_id TEXT PRIMARY KEY,
  ts TEXT NOT NULL,
  actor_id TEXT NOT NULL,
  action TEXT NOT NULL,
  object_type TEXT NOT NULL,
  object_id TEXT NOT NULL,
  domain_id TEXT,
  detail TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_vault_audit_domain ON vault_audit_events(domain_id, ts DESC);

CREATE TABLE IF NOT EXISTS meta (
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL
);
"""


def utc_now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def new_id(prefix: str = "") -> str:
    return prefix + str(uuid.uuid4()) if prefix else str(uuid.uuid4())


def new_token(prefix: str) -> str:
    return prefix + secrets.token_urlsafe(24)


class Store:
    def __init__(self, db_path: str | Path):
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._init()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), timeout=30, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys=ON")
        return conn

    def _init(self) -> None:
        with self._lock:
            conn = self._connect()
            try:
                conn.executescript(_SCHEMA)
                conn.execute(
                    "INSERT OR IGNORE INTO meta(key, value) VALUES(?, ?)",
                    ("schema_version", SCHEMA_VERSION),
                )
                conn.commit()
            finally:
                conn.close()

    @contextmanager
    def tx(self) -> Iterator[sqlite3.Connection]:
        with self._lock:
            conn = self._connect()
            try:
                yield conn
                conn.commit()
            except Exception:
                conn.rollback()
                raise
            finally:
                conn.close()

    def execute(self, sql: str, params: tuple | list = ()) -> list[sqlite3.Row]:
        with self.tx() as conn:
            cur = conn.execute(sql, params)
            return list(cur.fetchall()) if cur.description else []

    def execute_one(self, sql: str, params: tuple | list = ()) -> sqlite3.Row | None:
        rows = self.execute(sql, params)
        return rows[0] if rows else None

    @staticmethod
    def dumps(obj: Any) -> str:
        return json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
