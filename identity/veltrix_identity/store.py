from __future__ import annotations

import base64
import hashlib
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

CREATE TABLE IF NOT EXISTS identities (
  identity_id TEXT PRIMARY KEY,
  identity_type TEXT NOT NULL,
  display_name TEXT NOT NULL,
  controller_id TEXT,
  lifecycle_status TEXT NOT NULL,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  schema_version TEXT NOT NULL,
  metadata TEXT NOT NULL DEFAULT '{}'
);
CREATE INDEX IF NOT EXISTS idx_identity_type ON identities(identity_type, lifecycle_status);

CREATE TABLE IF NOT EXISTS legacy_principal_links (
  link_id TEXT PRIMARY KEY,
  legacy_principal_id TEXT NOT NULL UNIQUE,
  identity_id TEXT NOT NULL,
  source TEXT NOT NULL,
  elevated INTEGER NOT NULL DEFAULT 0,
  remapped_genesis INTEGER NOT NULL DEFAULT 0,
  status TEXT NOT NULL,
  created_at TEXT NOT NULL,
  activated_at TEXT,
  detail TEXT NOT NULL,
  FOREIGN KEY(identity_id) REFERENCES identities(identity_id)
);
CREATE INDEX IF NOT EXISTS idx_legacy_links_identity ON legacy_principal_links(identity_id, status);

CREATE TABLE IF NOT EXISTS identity_keys (
  key_id TEXT PRIMARY KEY,
  identity_id TEXT NOT NULL,
  algorithm TEXT NOT NULL,
  public_key TEXT NOT NULL,
  key_purpose TEXT NOT NULL,
  key_status TEXT NOT NULL,
  created_at TEXT NOT NULL,
  expires_at TEXT,
  revoked_at TEXT,
  previous_key_id TEXT,
  FOREIGN KEY(identity_id) REFERENCES identities(identity_id),
  FOREIGN KEY(previous_key_id) REFERENCES identity_keys(key_id)
);
CREATE INDEX IF NOT EXISTS idx_identity_keys_identity ON identity_keys(identity_id, key_status);

CREATE TABLE IF NOT EXISTS domain_memberships (
  membership_id TEXT PRIMARY KEY,
  identity_id TEXT NOT NULL,
  domain_id TEXT NOT NULL,
  role TEXT NOT NULL,
  permissions TEXT NOT NULL,
  delegation_reference TEXT,
  membership_status TEXT NOT NULL,
  joined_at TEXT NOT NULL,
  expires_at TEXT,
  FOREIGN KEY(identity_id) REFERENCES identities(identity_id),
  UNIQUE(identity_id, domain_id, role)
);
CREATE INDEX IF NOT EXISTS idx_membership_identity ON domain_memberships(identity_id, membership_status);
CREATE INDEX IF NOT EXISTS idx_membership_domain ON domain_memberships(domain_id, membership_status);

CREATE TABLE IF NOT EXISTS identity_aliases (
  alias_id TEXT PRIMARY KEY,
  identity_id TEXT NOT NULL,
  alias_type TEXT NOT NULL,
  alias_value TEXT NOT NULL,
  verification_status TEXT NOT NULL,
  FOREIGN KEY(identity_id) REFERENCES identities(identity_id),
  UNIQUE(alias_type, alias_value)
);

CREATE TABLE IF NOT EXISTS credentials (
  credential_id TEXT PRIMARY KEY,
  issuer_id TEXT NOT NULL,
  subject_id TEXT NOT NULL,
  audience TEXT,
  credential_type TEXT NOT NULL,
  claims TEXT NOT NULL,
  issued_at TEXT NOT NULL,
  expires_at TEXT,
  status TEXT NOT NULL,
  signature TEXT NOT NULL,
  FOREIGN KEY(issuer_id) REFERENCES identities(identity_id),
  FOREIGN KEY(subject_id) REFERENCES identities(identity_id)
);
CREATE INDEX IF NOT EXISTS idx_credentials_subject ON credentials(subject_id, status);
CREATE INDEX IF NOT EXISTS idx_credentials_issuer ON credentials(issuer_id, status);

CREATE TABLE IF NOT EXISTS challenges (
  challenge_id TEXT PRIMARY KEY,
  identity_id TEXT NOT NULL,
  key_id TEXT NOT NULL,
  challenge TEXT NOT NULL,
  service TEXT NOT NULL,
  purpose TEXT NOT NULL,
  expires_at TEXT NOT NULL,
  used_at TEXT,
  created_at TEXT NOT NULL,
  FOREIGN KEY(identity_id) REFERENCES identities(identity_id),
  FOREIGN KEY(key_id) REFERENCES identity_keys(key_id)
);
CREATE INDEX IF NOT EXISTS idx_challenges_identity ON challenges(identity_id, key_id, used_at);

CREATE TABLE IF NOT EXISTS auth_sessions (
  session_token TEXT PRIMARY KEY,
  identity_id TEXT NOT NULL,
  key_id TEXT NOT NULL,
  created_at TEXT NOT NULL,
  expires_at TEXT NOT NULL,
  revoked_at TEXT,
  FOREIGN KEY(identity_id) REFERENCES identities(identity_id),
  FOREIGN KEY(key_id) REFERENCES identity_keys(key_id)
);
CREATE INDEX IF NOT EXISTS idx_sessions_identity ON auth_sessions(identity_id, revoked_at);

CREATE TABLE IF NOT EXISTS audit_events (
  event_id TEXT PRIMARY KEY,
  ts TEXT NOT NULL,
  actor_id TEXT NOT NULL,
  action TEXT NOT NULL,
  object_type TEXT NOT NULL,
  object_id TEXT NOT NULL,
  identity_id TEXT,
  detail TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_identity_audit ON audit_events(identity_id, ts DESC);

CREATE TABLE IF NOT EXISTS meta (
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL
);
"""


def utc_now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def new_id(prefix: str = "") -> str:
    v = str(uuid.uuid4())
    return prefix + v if prefix else v


def new_token(prefix: str = "idsess_") -> str:
    return prefix + secrets.token_urlsafe(24)


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def b64e(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def b64d(text: str) -> bytes:
    pad = "=" * ((4 - len(text) % 4) % 4)
    return base64.urlsafe_b64decode(text + pad)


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
                cols = {r[1] for r in conn.execute("PRAGMA table_info(identities)").fetchall()}
                if "metadata" not in cols:
                    conn.execute("ALTER TABLE identities ADD COLUMN metadata TEXT NOT NULL DEFAULT '{}'")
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
