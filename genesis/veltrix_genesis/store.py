"""SQLite persistence for Genesis domains, delegations, charters, audit."""
from __future__ import annotations

import json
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

CREATE TABLE IF NOT EXISTS domains (
  domain_id TEXT PRIMARY KEY,
  parent_domain_id TEXT,
  root_domain_id TEXT NOT NULL,
  display_name TEXT NOT NULL,
  domain_label TEXT NOT NULL,
  full_domain_name TEXT NOT NULL UNIQUE,
  domain_type TEXT NOT NULL,
  owner_id TEXT NOT NULL,
  administrator_ids TEXT NOT NULL,
  sovereignty_level TEXT NOT NULL,
  delegation_policy TEXT NOT NULL,
  governance_policy TEXT NOT NULL,
  security_policy TEXT NOT NULL,
  storage_policy TEXT NOT NULL,
  resource_quota TEXT NOT NULL,
  key_namespace TEXT NOT NULL,
  federation_policy TEXT NOT NULL,
  deployment_mode TEXT NOT NULL,
  lifecycle_status TEXT NOT NULL,
  depth INTEGER NOT NULL,
  child_count INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  schema_version TEXT NOT NULL,
  idempotency_key TEXT UNIQUE,
  FOREIGN KEY(parent_domain_id) REFERENCES domains(domain_id)
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_sibling_label
  ON domains(IFNULL(parent_domain_id, ''), domain_label)
  WHERE lifecycle_status != 'deleted';

CREATE TABLE IF NOT EXISTS charters (
  domain_id TEXT PRIMARY KEY,
  body TEXT NOT NULL,
  version INTEGER NOT NULL,
  updated_at TEXT NOT NULL,
  updated_by TEXT NOT NULL,
  FOREIGN KEY(domain_id) REFERENCES domains(domain_id)
);

CREATE TABLE IF NOT EXISTS charter_revisions (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  domain_id TEXT NOT NULL,
  version INTEGER NOT NULL,
  body TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  updated_by TEXT NOT NULL,
  UNIQUE(domain_id, version)
);

CREATE TABLE IF NOT EXISTS delegations (
  delegation_id TEXT PRIMARY KEY,
  domain_id TEXT NOT NULL,
  grantor_id TEXT NOT NULL,
  grantee_id TEXT NOT NULL,
  scope TEXT NOT NULL,
  permissions TEXT NOT NULL,
  max_depth INTEGER,
  max_children INTEGER,
  resource_quota TEXT NOT NULL,
  allow_redelegate INTEGER NOT NULL,
  valid_from TEXT NOT NULL,
  valid_until TEXT,
  revoked INTEGER NOT NULL DEFAULT 0,
  revoked_at TEXT,
  revoked_by TEXT,
  created_at TEXT NOT NULL,
  FOREIGN KEY(domain_id) REFERENCES domains(domain_id)
);

CREATE TABLE IF NOT EXISTS audit_events (
  event_id TEXT PRIMARY KEY,
  ts TEXT NOT NULL,
  actor_id TEXT NOT NULL,
  action TEXT NOT NULL,
  object_type TEXT NOT NULL,
  object_id TEXT NOT NULL,
  domain_id TEXT,
  detail TEXT NOT NULL,
  request_id TEXT
);

CREATE TABLE IF NOT EXISTS rate_limits (
  bucket TEXT PRIMARY KEY,
  window_start REAL NOT NULL,
  count INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS meta (
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL
);
"""


def new_id(prefix: str = "") -> str:
    u = str(uuid.uuid4())
    return f"{prefix}{u}" if prefix else u


def utc_now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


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
                    "INSERT OR IGNORE INTO meta(key, value) VALUES (?, ?)",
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
            if cur.description:
                return list(cur.fetchall())
            return []

    def execute_one(self, sql: str, params: tuple | list = ()) -> sqlite3.Row | None:
        rows = self.execute(sql, params)
        return rows[0] if rows else None

    @staticmethod
    def row_to_domain(row: sqlite3.Row) -> dict[str, Any]:
        d = dict(row)
        for key in (
            "administrator_ids",
            "delegation_policy",
            "governance_policy",
            "security_policy",
            "storage_policy",
            "resource_quota",
            "federation_policy",
        ):
            if isinstance(d.get(key), str):
                d[key] = json.loads(d[key])
        return d

    @staticmethod
    def dumps(obj: Any) -> str:
        return json.dumps(obj, ensure_ascii=False, separators=(",", ":"), sort_keys=True)
