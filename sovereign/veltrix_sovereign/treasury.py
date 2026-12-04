"""Sovereign Treasury — digital resource & budget governance (not financial trading)."""
from __future__ import annotations

import threading
import uuid
from datetime import datetime, timezone
from typing import Any

from .errors import Conflict, Forbidden, NotFound, ValidationError
from .store import Store

RESOURCE_TYPES = {
    "mail_storage_mb", "queue_capacity", "attachment_storage_mb", "bandwidth_mbps",
    "concurrent_connections", "cpu_quota", "memory_mb", "gpu_quota",
    "ai_token_budget", "api_calls", "external_service_budget",
    "pulse_messages_per_min", "pulse_connections", "pulse_queue_depth", "storage_mb",
}

# Honest metering status
METERING = {
    "pulse_messages_per_min": "fused",
    "pulse_connections": "fused",
    "pulse_queue_depth": "fused",
    "storage_mb": "fused",
    "queue_capacity": "fused",
    "concurrent_connections": "fused",
    "cpu_quota": "interface_reserved",
    "memory_mb": "interface_reserved",
    "gpu_quota": "interface_reserved",
    "ai_token_budget": "interface_reserved_phase9",
    "external_service_budget": "interface_reserved_phase9",
}


def _utcnow() -> str:
    return datetime.now(timezone.utc).isoformat()


class Treasury:
    def __init__(self, store: Store):
        self.store = store
        self._lock = threading.Lock()

    def ensure_account(self, domain_id: str, account_type: str = "domain", parent_account_id: str | None = None, owner_identity_id: str | None = None) -> str:
        row = self.store.fetchone(
            "SELECT account_id FROM resource_accounts WHERE domain_id=? AND account_type=?",
            (domain_id, account_type),
        )
        if row:
            return row["account_id"]
        aid = f"racct-{uuid.uuid4()}"
        self.store.execute(
            """INSERT INTO resource_accounts(account_id, domain_id, account_type, parent_account_id, owner_identity_id, created_at)
               VALUES (?,?,?,?,?,?)""",
            (aid, domain_id, account_type, parent_account_id, owner_identity_id, _utcnow()),
        )
        return aid

    def allocate(self, account_id: str, resource_type: str, hard_limit: float, soft_limit: float | None = None) -> dict[str, Any]:
        if resource_type not in RESOURCE_TYPES:
            raise ValidationError("unknown resource_type", resource_type=resource_type)
        soft = soft_limit if soft_limit is not None else hard_limit
        existing = self.store.fetchone(
            "SELECT * FROM resource_allocations WHERE account_id=? AND resource_type=?",
            (account_id, resource_type),
        )
        if existing:
            self.store.execute(
                """UPDATE resource_allocations SET hard_limit=?, soft_limit=?, updated_at=?
                   WHERE account_id=? AND resource_type=?""",
                (hard_limit, soft, _utcnow(), account_id, resource_type),
            )
        else:
            self.store.execute(
                """INSERT INTO resource_allocations(allocation_id, account_id, resource_type, hard_limit, soft_limit, reserved, used, updated_at)
                   VALUES (?,?,?,?,?,?,?,?)""",
                (f"ralloc-{uuid.uuid4()}", account_id, resource_type, hard_limit, soft, 0, 0, _utcnow()),
            )
        return self.inspect_account(account_id)

    def reserve(self, account_id: str, resource_type: str, amount: float) -> dict[str, Any]:
        if amount <= 0:
            raise ValidationError("amount must be > 0")
        with self._lock:
            for _ in self.store.transaction():
                row = self.store.fetchone(
                    "SELECT * FROM resource_allocations WHERE account_id=? AND resource_type=?",
                    (account_id, resource_type),
                )
                if not row:
                    raise NotFound("allocation missing", resource_type=resource_type)
                available = float(row["hard_limit"]) - float(row["reserved"]) - float(row["used"])
                if amount > available:
                    raise Forbidden("hard_limit_exceeded", available=available, requested=amount)
                self.store.execute(
                    "UPDATE resource_allocations SET reserved=reserved+?, updated_at=? WHERE allocation_id=?",
                    (amount, _utcnow(), row["allocation_id"]),
                )
                rid = f"bres-{uuid.uuid4()}"
                self.store.execute(
                    """INSERT INTO budget_reservations(reservation_id, account_id, resource_type, amount, status, created_at)
                       VALUES (?,?,?,?,?,?)""",
                    (rid, account_id, resource_type, amount, "held", _utcnow()),
                )
                return {"reservation_id": rid, "status": "held", "amount": amount, "metering": METERING.get(resource_type, "unknown")}

    def commit_reservation(self, reservation_id: str, actor_identity_id: str) -> dict[str, Any]:
        with self._lock:
            for _ in self.store.transaction():
                r = self.store.fetchone("SELECT * FROM budget_reservations WHERE reservation_id=?", (reservation_id,))
                if not r or r["status"] != "held":
                    raise Conflict("reservation not held")
                self.store.execute(
                    "UPDATE resource_allocations SET reserved=reserved-?, used=used+?, updated_at=? WHERE account_id=? AND resource_type=?",
                    (r["amount"], r["amount"], _utcnow(), r["account_id"], r["resource_type"]),
                )
                self.store.execute(
                    "UPDATE budget_reservations SET status='committed', released_at=? WHERE reservation_id=?",
                    (_utcnow(), reservation_id),
                )
                self.store.execute(
                    """INSERT INTO usage_records(usage_id, account_id, resource_type, amount, actor_identity_id, created_at)
                       VALUES (?,?,?,?,?,?)""",
                    (f"use-{uuid.uuid4()}", r["account_id"], r["resource_type"], r["amount"], actor_identity_id, _utcnow()),
                )
                return {"reservation_id": reservation_id, "status": "committed"}

    def release(self, reservation_id: str) -> dict[str, Any]:
        with self._lock:
            for _ in self.store.transaction():
                r = self.store.fetchone("SELECT * FROM budget_reservations WHERE reservation_id=?", (reservation_id,))
                if not r or r["status"] != "held":
                    raise Conflict("reservation not held")
                self.store.execute(
                    "UPDATE resource_allocations SET reserved=reserved-?, updated_at=? WHERE account_id=? AND resource_type=?",
                    (r["amount"], _utcnow(), r["account_id"], r["resource_type"]),
                )
                self.store.execute(
                    "UPDATE budget_reservations SET status='released', released_at=? WHERE reservation_id=?",
                    (_utcnow(), reservation_id),
                )
                return {"reservation_id": reservation_id, "status": "released"}

    def inspect_account(self, account_id: str) -> dict[str, Any]:
        acct = self.store.fetchone("SELECT * FROM resource_accounts WHERE account_id=?", (account_id,))
        if not acct:
            raise NotFound("account not found")
        allocs = [dict(r) for r in self.store.fetchall(
            "SELECT * FROM resource_allocations WHERE account_id=?", (account_id,)
        )]
        for a in allocs:
            a["metering_status"] = METERING.get(a["resource_type"], "unknown")
        return {"account": dict(acct), "allocations": allocs}

    def inspect_domain(self, domain_id: str) -> dict[str, Any]:
        accounts = [dict(r) for r in self.store.fetchall(
            "SELECT * FROM resource_accounts WHERE domain_id=?", (domain_id,)
        )]
        out = []
        for a in accounts:
            out.append(self.inspect_account(a["account_id"]))
        return {"domain_id": domain_id, "accounts": out}
