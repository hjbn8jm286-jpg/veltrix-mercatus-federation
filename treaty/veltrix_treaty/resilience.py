"""Per-peer circuit breaker — one peer fault must not exhaust local resources."""
from __future__ import annotations
from datetime import datetime, timezone, timedelta
from .store import Store

def _utcnow():
    return datetime.now(timezone.utc)

class CircuitBreaker:
    def __init__(self, store: Store, *, failure_threshold: int = 5, open_seconds: int = 30):
        self.store = store
        self.failure_threshold = failure_threshold
        self.open_seconds = open_seconds

    def allow(self, domain_id: str) -> bool:
        row = self.store.fetchone("SELECT * FROM peer_circuit WHERE domain_id=?", (domain_id,))
        if not row:
            return True
        if row["state"] == "closed":
            return True
        if row["state"] == "open":
            opened = datetime.fromisoformat(row["opened_at"]) if row["opened_at"] else _utcnow()
            if _utcnow() - opened >= timedelta(seconds=self.open_seconds):
                self.store.execute(
                    "UPDATE peer_circuit SET state='half_open', updated_at=? WHERE domain_id=?",
                    (_utcnow().isoformat(), domain_id),
                )
                return True
            return False
        return True  # half_open trial

    def record_success(self, domain_id: str) -> None:
        self.store.execute(
            """INSERT INTO peer_circuit(domain_id, state, failures, opened_at, updated_at) VALUES (?,?,?,?,?)
               ON CONFLICT(domain_id) DO UPDATE SET state='closed', failures=0, opened_at=NULL, updated_at=excluded.updated_at""",
            (domain_id, "closed", 0, None, _utcnow().isoformat()),
        )

    def record_failure(self, domain_id: str) -> None:
        row = self.store.fetchone("SELECT * FROM peer_circuit WHERE domain_id=?", (domain_id,))
        fails = int(row["failures"]) + 1 if row else 1
        state = "open" if fails >= self.failure_threshold else (row["state"] if row else "closed")
        opened = _utcnow().isoformat() if state == "open" else (row["opened_at"] if row else None)
        self.store.execute(
            """INSERT INTO peer_circuit(domain_id, state, failures, opened_at, updated_at) VALUES (?,?,?,?,?)
               ON CONFLICT(domain_id) DO UPDATE SET state=excluded.state, failures=excluded.failures,
               opened_at=excluded.opened_at, updated_at=excluded.updated_at""",
            (domain_id, state, fails, opened, _utcnow().isoformat()),
        )
