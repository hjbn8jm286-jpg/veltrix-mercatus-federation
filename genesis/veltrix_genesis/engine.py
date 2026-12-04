"""Recursive Domain Engine + Delegation + Lifecycle + Fork/Migration prep."""
from __future__ import annotations

import json
import sqlite3
from copy import deepcopy
from typing import Any

from . import LIFECYCLE_STATES, PERMISSIONS, SCHEMA_VERSION, SOVEREIGNTY_LEVELS
from .audit import AuditLog
from .auth import Principal
from .charter import charter_conflict, default_charter, validate_charter
from .errors import Conflict, Forbidden, NotFound, ValidationError
from .namespace import compose_full_name, normalize_label
from .store import Store, new_id, utc_now

_TRANSITIONS = {
    "pending": {"active", "deleted"},
    "active": {"suspended", "migrating", "archived", "deleted"},
    "suspended": {"active", "archived", "deleted"},
    "migrating": {"active", "suspended", "archived"},
    "archived": {"deleted"},
    "deleted": set(),
}


class GenesisEngine:
    def __init__(self, store: Store, rate_limit_per_min: int = 120):
        self.store = store
        self.audit = AuditLog(store)
        self.rate_limit_per_min = rate_limit_per_min
        self.vault_engine = None
        self.sovereign_engine = None

    def _bootstrap_vault(self, actor_id: str, domain: dict[str, Any]) -> None:
        if self.vault_engine is None:
            return
        level = str(domain.get("sovereignty_level") or "autonomous")
        mode = "sovereign" if level in ("sovereign", "independent") else "enterprise"
        self.vault_engine.bootstrap_domain_vault(actor_id, domain_id=domain["domain_id"], governance_mode=mode)

    def _bootstrap_sovereign(self, actor_id: str, domain: dict[str, Any]) -> None:
        if self.sovereign_engine is None:
            return
        parent = domain.get("parent_domain_id")
        self.sovereign_engine.on_genesis_domain_created(
            domain["domain_id"],
            actor_id,
            parent_domain_id=parent,
        )

    # ----- rate limit -----
    def _rate_check(self, conn: sqlite3.Connection, principal_id: str) -> None:
        import time

        now = time.time()
        bucket = f"prin:{principal_id}"
        row = conn.execute(
            "SELECT window_start, count FROM rate_limits WHERE bucket=?", (bucket,)
        ).fetchone()
        if not row or now - row["window_start"] >= 60:
            conn.execute(
                "INSERT INTO rate_limits(bucket, window_start, count) VALUES(?,?,1) "
                "ON CONFLICT(bucket) DO UPDATE SET window_start=excluded.window_start, count=1",
                (bucket, now),
            )
            return
        if row["count"] >= self.rate_limit_per_min:
            raise Forbidden("rate limit exceeded", bucket=bucket)
        conn.execute(
            "UPDATE rate_limits SET count=count+1 WHERE bucket=?", (bucket,)
        )

    # ----- helpers -----
    def get_domain(self, domain_id: str, *, include_deleted: bool = False) -> dict[str, Any]:
        row = self.store.execute_one(
            "SELECT * FROM domains WHERE domain_id=?", (domain_id,)
        )
        if not row:
            raise NotFound("domain not found", domain_id=domain_id)
        d = Store.row_to_domain(row)
        if d["lifecycle_status"] == "deleted" and not include_deleted:
            raise NotFound("domain not found", domain_id=domain_id)
        return d

    def get_charter(self, domain_id: str) -> dict[str, Any]:
        row = self.store.execute_one(
            "SELECT body, version, updated_at, updated_by FROM charters WHERE domain_id=?",
            (domain_id,),
        )
        if not row:
            raise NotFound("charter not found", domain_id=domain_id)
        return {
            "domain_id": domain_id,
            "version": row["version"],
            "updated_at": row["updated_at"],
            "updated_by": row["updated_by"],
            "charter": json.loads(row["body"]),
        }

    def _active_delegations(self, conn: sqlite3.Connection, domain_id: str, grantee_id: str):
        now = utc_now()
        return conn.execute(
            "SELECT * FROM delegations WHERE domain_id=? AND grantee_id=? AND revoked=0 "
            "AND valid_from<=? AND (valid_until IS NULL OR valid_until>=?)",
            (domain_id, grantee_id, now, now),
        ).fetchall()

    def _is_admin(self, domain: dict[str, Any], principal: Principal) -> bool:
        if principal.principal_id == domain["owner_id"]:
            return True
        admins = domain.get("administrator_ids") or []
        return principal.principal_id in admins

    def has_permission(
        self,
        principal: Principal,
        domain_id: str,
        permission: str,
        conn: sqlite3.Connection | None = None,
    ) -> bool:
        if permission not in PERMISSIONS:
            return False
        if principal.is_operator:
            # Operators may create roots / bootstrap only — still cannot cross-manage
            # other roots' data unless they are admin/owner or hold a delegation.
            pass

        def check(c: sqlite3.Connection) -> bool:
            row = c.execute(
                "SELECT * FROM domains WHERE domain_id=?", (domain_id,)
            ).fetchone()
            if not row:
                raise NotFound("domain not found", domain_id=domain_id)
            domain = Store.row_to_domain(row)
            if domain["lifecycle_status"] in ("deleted",):
                return False
            if self._is_admin(domain, principal):
                return True
            for drow in self._active_delegations(c, domain_id, principal.principal_id):
                perms = json.loads(drow["permissions"])
                if permission in perms or "*" in perms:
                    return True
            return False

        if conn is not None:
            return check(conn)
        with self.store.tx() as c:
            return check(c)

    def require_permission(self, principal: Principal, domain_id: str, permission: str, conn=None):
        if not self.has_permission(principal, domain_id, permission, conn=conn):
            raise Forbidden(
                "missing permission",
                permission=permission,
                domain_id=domain_id,
                principal=principal.principal_id,
            )

    def _count_descendants(self, conn: sqlite3.Connection, root_id: str) -> int:
        # All non-deleted domains that share this root, excluding the root itself.
        row = conn.execute(
            "SELECT COUNT(*) AS c FROM domains "
            "WHERE root_domain_id=? AND domain_id!=? AND lifecycle_status!='deleted'",
            (root_id, root_id),
        ).fetchone()
        return int(row["c"]) if row else 0

    def _would_cycle(self, conn: sqlite3.Connection, parent_id: str, child_id: str) -> bool:
        # child cannot be ancestor of parent
        cur = parent_id
        seen = set()
        while cur:
            if cur == child_id:
                return True
            if cur in seen:
                return True
            seen.add(cur)
            row = conn.execute(
                "SELECT parent_domain_id FROM domains WHERE domain_id=?", (cur,)
            ).fetchone()
            cur = row["parent_domain_id"] if row else None
        return False

    # ----- create root -----
    def create_root(
        self,
        principal: Principal,
        *,
        display_name: str,
        domain_label: str,
        sovereignty_level: str = "independent",
        resource_quota: dict | None = None,
        charter: dict | None = None,
        idempotency_key: str | None = None,
        deployment_mode: str = "local_sqlite",
    ) -> dict[str, Any]:
        if not principal.is_operator:
            raise Forbidden("root creation requires federation.operator role")
        if sovereignty_level not in SOVEREIGNTY_LEVELS:
            raise ValidationError("invalid sovereignty_level", value=sovereignty_level)
        if sovereignty_level not in ("sovereign", "independent"):
            # roots should be independent/sovereign; managed roots discouraged
            pass
        label = normalize_label(domain_label)
        full = compose_full_name(label, None)
        ch = validate_charter(charter or default_charter())
        quota = resource_quota or deepcopy(ch["resource_quota"])

        with self.store.tx() as conn:
            self._rate_check(conn, principal.principal_id)
            if idempotency_key:
                exist = conn.execute(
                    "SELECT * FROM domains WHERE idempotency_key=?", (idempotency_key,)
                ).fetchone()
                if exist:
                    return Store.row_to_domain(exist)
            try:
                domain_id = new_id()
                now = utc_now()
                conn.execute(
                    """
                    INSERT INTO domains(
                      domain_id, parent_domain_id, root_domain_id, display_name,
                      domain_label, full_domain_name, domain_type, owner_id,
                      administrator_ids, sovereignty_level, delegation_policy,
                      governance_policy, security_policy, storage_policy,
                      resource_quota, key_namespace, federation_policy,
                      deployment_mode, lifecycle_status, depth, child_count,
                      created_at, updated_at, schema_version, idempotency_key
                    ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
                    """,
                    (
                        domain_id,
                        None,
                        domain_id,
                        display_name,
                        label,
                        full,
                        "root",
                        principal.principal_id,
                        Store.dumps([principal.principal_id]),
                        sovereignty_level,
                        Store.dumps({"allow_redelegate": True}),
                        Store.dumps({"mode": "genesis"}),
                        Store.dumps({"default_deny": True}),
                        Store.dumps(
                            {
                                "isolation": sovereignty_level
                                in ("sovereign", "independent"),
                                "vault_phase": "unimplemented",
                            }
                        ),
                        Store.dumps(quota),
                        f"ns:{domain_id}",
                        Store.dumps({"treaty_phase": "unimplemented"}),
                        deployment_mode,
                        "active",
                        0,
                        0,
                        now,
                        now,
                        SCHEMA_VERSION,
                        idempotency_key,
                    ),
                )
                conn.execute(
                    "INSERT INTO charters(domain_id, body, version, updated_at, updated_by) VALUES (?,?,?,?,?)",
                    (domain_id, Store.dumps(ch), 1, now, principal.principal_id),
                )
                conn.execute(
                    "INSERT INTO charter_revisions(domain_id, version, body, updated_at, updated_by) VALUES (?,?,?,?,?)",
                    (domain_id, 1, Store.dumps(ch), now, principal.principal_id),
                )
                self.audit.record(
                    principal.principal_id,
                    "domain.root.create",
                    "domain",
                    domain_id,
                    domain_id,
                    {"full_domain_name": full},
                    conn=conn,
                )
            except sqlite3.IntegrityError as e:
                raise Conflict("domain label or name already exists", detail=str(e)) from e
            row = conn.execute(
                "SELECT * FROM domains WHERE domain_id=?", (domain_id,)
            ).fetchone()
        domain = Store.row_to_domain(row)
        self._bootstrap_vault(principal.principal_id, domain)
        self._bootstrap_sovereign(principal.principal_id, domain)
        return domain

    # ----- create child -----
    def create_domain(
        self,
        principal: Principal,
        *,
        parent_domain_id: str,
        display_name: str,
        domain_label: str,
        sovereignty_level: str = "autonomous",
        domain_type: str = "organizational",
        charter: dict | None = None,
        idempotency_key: str | None = None,
    ) -> dict[str, Any]:
        if sovereignty_level not in SOVEREIGNTY_LEVELS:
            raise ValidationError("invalid sovereignty_level")
        if sovereignty_level == "independent":
            raise ValidationError("independent level reserved for roots")

        with self.store.tx() as conn:
            self._rate_check(conn, principal.principal_id)
            if idempotency_key:
                exist = conn.execute(
                    "SELECT * FROM domains WHERE idempotency_key=?", (idempotency_key,)
                ).fetchone()
                if exist:
                    return Store.row_to_domain(exist)

            parent_row = conn.execute(
                "SELECT * FROM domains WHERE domain_id=?", (parent_domain_id,)
            ).fetchone()
            if not parent_row:
                raise NotFound("parent domain not found", domain_id=parent_domain_id)
            parent = Store.row_to_domain(parent_row)
            if parent["lifecycle_status"] != "active":
                raise Forbidden("parent domain not active", status=parent["lifecycle_status"])

            self.require_permission(principal, parent_domain_id, "domain.create", conn=conn)

            # sovereignty: managed children cannot be sovereign without parent sovereign+
            order = {s: i for i, s in enumerate(SOVEREIGNTY_LEVELS)}
            if order[sovereignty_level] > order[parent["sovereignty_level"]]:
                raise Forbidden(
                    "child sovereignty cannot exceed parent",
                    parent=parent["sovereignty_level"],
                    child=sovereignty_level,
                )

            pch = json.loads(
                conn.execute(
                    "SELECT body FROM charters WHERE domain_id=?", (parent_domain_id,)
                ).fetchone()["body"]
            )
            if not pch.get("allow_create_children", True):
                raise Forbidden("parent charter forbids child creation")

            label = normalize_label(domain_label)
            full = compose_full_name(label, parent["full_domain_name"])
            depth = int(parent["depth"]) + 1
            max_depth = int(pch.get("max_depth", 8))
            if depth > max_depth:
                raise Forbidden("max recursion depth exceeded", depth=depth, max=max_depth)

            max_children = int(pch.get("max_children", 100))
            if int(parent["child_count"]) >= max_children:
                raise Forbidden("parent max_children exceeded", max=max_children)

            # root quota on total domains under root
            root_quota = parent["resource_quota"] or {}
            max_total = int(root_quota.get("max_domains_total") or 0)
            if max_total > 0:
                total = self._count_descendants(conn, parent["root_domain_id"])
                if total >= max_total:
                    raise Forbidden("root resource_quota.max_domains_total exceeded")

            # delegation depth/quota constraints for non-admins
            if not self._is_admin(parent, principal):
                dels = self._active_delegations(conn, parent_domain_id, principal.principal_id)
                ok = False
                for drow in dels:
                    perms = json.loads(drow["permissions"])
                    if "domain.create" not in perms and "*" not in perms:
                        continue
                    if drow["max_depth"] is not None and depth > int(drow["max_depth"]):
                        continue
                    if drow["max_children"] is not None:
                        # count children created under this parent by this principal? use parent child_count vs grant
                        if int(parent["child_count"]) >= int(drow["max_children"]):
                            continue
                    ok = True
                    break
                if not ok:
                    raise Forbidden("no matching delegation allows create at this depth")

            # Inherit parent envelope; overrides cannot exceed parent_bounds.
            inherited = default_charter()
            for key in (
                "allow_create_children",
                "allow_redelegate",
                "allow_external_communication",
                "allow_cross_domain_access",
                "allow_ai_nodes",
                "allow_device_nodes",
                "allow_domain_migration",
                "allow_third_party_admin",
                "require_approval_for_sensitive_ops",
                "max_children",
                "max_depth",
                "resource_quota",
                "data_retention",
            ):
                if key in pch:
                    inherited[key] = deepcopy(pch[key]) if isinstance(pch[key], dict) else pch[key]
            if charter:
                inherited.update(charter)
                if "resource_quota" in charter and isinstance(charter["resource_quota"], dict):
                    rq = deepcopy(inherited.get("resource_quota") or {})
                    rq.update(charter["resource_quota"])
                    inherited["resource_quota"] = rq
            ch = validate_charter(inherited, parent_bounds=pch)
            if int(ch["max_depth"]) < depth:
                raise ValidationError("charter max_depth less than current depth")

            domain_id = new_id()
            now = utc_now()
            try:
                conn.execute(
                    """
                    INSERT INTO domains(
                      domain_id, parent_domain_id, root_domain_id, display_name,
                      domain_label, full_domain_name, domain_type, owner_id,
                      administrator_ids, sovereignty_level, delegation_policy,
                      governance_policy, security_policy, storage_policy,
                      resource_quota, key_namespace, federation_policy,
                      deployment_mode, lifecycle_status, depth, child_count,
                      created_at, updated_at, schema_version, idempotency_key
                    ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
                    """,
                    (
                        domain_id,
                        parent_domain_id,
                        parent["root_domain_id"],
                        display_name,
                        label,
                        full,
                        domain_type,
                        principal.principal_id,
                        Store.dumps([principal.principal_id]),
                        sovereignty_level,
                        Store.dumps({"allow_redelegate": bool(ch.get("allow_redelegate"))}),
                        Store.dumps({"mode": "genesis"}),
                        Store.dumps({"default_deny": True}),
                        Store.dumps(
                            {
                                "isolation": sovereignty_level
                                in ("sovereign", "independent"),
                                "vault_phase": "unimplemented",
                            }
                        ),
                        Store.dumps(ch["resource_quota"]),
                        f"ns:{domain_id}",
                        Store.dumps({"treaty_phase": "unimplemented"}),
                        parent["deployment_mode"],
                        "active",
                        depth,
                        0,
                        now,
                        now,
                        SCHEMA_VERSION,
                        idempotency_key,
                    ),
                )
            except sqlite3.IntegrityError as e:
                raise Conflict("sibling label or full name conflict", detail=str(e)) from e

            conn.execute(
                "UPDATE domains SET child_count=child_count+1, updated_at=? WHERE domain_id=?",
                (now, parent_domain_id),
            )
            conn.execute(
                "INSERT INTO charters(domain_id, body, version, updated_at, updated_by) VALUES (?,?,?,?,?)",
                (domain_id, Store.dumps(ch), 1, now, principal.principal_id),
            )
            conn.execute(
                "INSERT INTO charter_revisions(domain_id, version, body, updated_at, updated_by) VALUES (?,?,?,?,?)",
                (domain_id, 1, Store.dumps(ch), now, principal.principal_id),
            )
            self.audit.record(
                principal.principal_id,
                "domain.create",
                "domain",
                domain_id,
                domain_id,
                {"parent": parent_domain_id, "full_domain_name": full},
                conn=conn,
            )
            row = conn.execute(
                "SELECT * FROM domains WHERE domain_id=?", (domain_id,)
            ).fetchone()
        domain = Store.row_to_domain(row)
        self._bootstrap_vault(principal.principal_id, domain)
        self._bootstrap_sovereign(principal.principal_id, domain)
        return domain

    # ----- queries -----
    def list_domains(
        self, principal: Principal, *, root_domain_id: str | None = None
    ) -> list[dict[str, Any]]:
        rows = self.store.execute(
            "SELECT * FROM domains WHERE lifecycle_status!='deleted' ORDER BY full_domain_name"
        )
        out = []
        for r in rows:
            d = Store.row_to_domain(r)
            if root_domain_id and d["root_domain_id"] != root_domain_id:
                continue
            if self.has_permission(principal, d["domain_id"], "domain.read") or principal.is_operator:
                # operators still need read on domain — allow list only of domains they can read
                if self.has_permission(principal, d["domain_id"], "domain.read") or self._is_admin(
                    d, principal
                ):
                    out.append(d)
                elif principal.is_operator and d["owner_id"] == principal.principal_id:
                    out.append(d)
        # Fix: operators who own roots should see them via _is_admin. For listing,
        # include any domain where principal has read OR is admin/owner.
        return out

    def list_domains_visible(self, principal: Principal) -> list[dict[str, Any]]:
        # Fast path: owner/admin via JSON text containment + delegated domain_ids.
        with self.store.tx() as conn:
            rows = conn.execute(
                "SELECT * FROM domains WHERE lifecycle_status!='deleted' "
                "AND (owner_id=? OR administrator_ids LIKE ?) "
                "ORDER BY full_domain_name",
                (principal.principal_id, f'%"{principal.principal_id}"%'),
            ).fetchall()
            seen = {r["domain_id"] for r in rows}
            out = [Store.row_to_domain(r) for r in rows]
            dels = conn.execute(
                "SELECT domain_id FROM delegations WHERE grantee_id=? AND revoked=0 "
                "AND permissions LIKE '%domain.read%'",
                (principal.principal_id,),
            ).fetchall()
            for drow in dels:
                did = drow["domain_id"]
                if did in seen:
                    continue
                row = conn.execute(
                    "SELECT * FROM domains WHERE domain_id=? AND lifecycle_status!='deleted'",
                    (did,),
                ).fetchone()
                if row:
                    out.append(Store.row_to_domain(row))
                    seen.add(did)
            out.sort(key=lambda d: d["full_domain_name"])
            return out

    def children(self, principal: Principal, domain_id: str) -> list[dict[str, Any]]:
        self.require_permission(principal, domain_id, "domain.read")
        rows = self.store.execute(
            "SELECT * FROM domains WHERE parent_domain_id=? AND lifecycle_status!='deleted' "
            "ORDER BY domain_label",
            (domain_id,),
        )
        return [Store.row_to_domain(r) for r in rows]

    def tree(self, principal: Principal, domain_id: str) -> dict[str, Any]:
        self.require_permission(principal, domain_id, "domain.read")
        root = self.get_domain(domain_id)

        def build(did: str) -> dict[str, Any]:
            node = self.get_domain(did)
            kids = self.store.execute(
                "SELECT domain_id FROM domains WHERE parent_domain_id=? AND lifecycle_status!='deleted' "
                "ORDER BY domain_label",
                (did,),
            )
            return {
                "domain_id": node["domain_id"],
                "display_name": node["display_name"],
                "domain_label": node["domain_label"],
                "full_domain_name": node["full_domain_name"],
                "sovereignty_level": node["sovereignty_level"],
                "lifecycle_status": node["lifecycle_status"],
                "children": [build(k["domain_id"]) for k in kids],
            }

        return build(root["domain_id"])

    # ----- update / charter -----
    def update_domain(self, principal: Principal, domain_id: str, patch: dict[str, Any]) -> dict:
        allowed = {"display_name", "deployment_mode", "administrator_ids"}
        bad = set(patch) - allowed
        if bad:
            raise ValidationError("unsupported patch fields", fields=sorted(bad))
        with self.store.tx() as conn:
            self.require_permission(principal, domain_id, "domain.update", conn=conn)
            d = Store.row_to_domain(
                conn.execute(
                    "SELECT * FROM domains WHERE domain_id=?", (domain_id,)
                ).fetchone()
            )
            if "display_name" in patch:
                d["display_name"] = str(patch["display_name"])
            if "deployment_mode" in patch:
                if d["sovereignty_level"] in ("managed",) and patch["deployment_mode"] not in (
                    d["deployment_mode"],
                    "managed_shared",
                ):
                    raise Forbidden("managed domain cannot change deployment_mode freely")
                d["deployment_mode"] = str(patch["deployment_mode"])
            if "administrator_ids" in patch:
                self.require_permission(
                    principal, domain_id, "administrator.manage", conn=conn
                )
                d["administrator_ids"] = list(patch["administrator_ids"])
            now = utc_now()
            conn.execute(
                "UPDATE domains SET display_name=?, deployment_mode=?, administrator_ids=?, updated_at=? "
                "WHERE domain_id=?",
                (
                    d["display_name"],
                    d["deployment_mode"],
                    Store.dumps(d["administrator_ids"]),
                    now,
                    domain_id,
                ),
            )
            self.audit.record(
                principal.principal_id,
                "domain.update",
                "domain",
                domain_id,
                domain_id,
                patch,
                conn=conn,
            )
            return Store.row_to_domain(
                conn.execute(
                    "SELECT * FROM domains WHERE domain_id=?", (domain_id,)
                ).fetchone()
            )

    def put_charter(self, principal: Principal, domain_id: str, body: dict) -> dict:
        with self.store.tx() as conn:
            self.require_permission(principal, domain_id, "policy.manage", conn=conn)
            d = Store.row_to_domain(
                conn.execute(
                    "SELECT * FROM domains WHERE domain_id=?", (domain_id,)
                ).fetchone()
            )
            parent_bounds = None
            if d["parent_domain_id"]:
                parent_bounds = json.loads(
                    conn.execute(
                        "SELECT body FROM charters WHERE domain_id=?",
                        (d["parent_domain_id"],),
                    ).fetchone()["body"]
                )
            old = json.loads(
                conn.execute(
                    "SELECT body FROM charters WHERE domain_id=?", (domain_id,)
                ).fetchone()["body"]
            )
            new = validate_charter(body, parent_bounds=parent_bounds)
            conflicts = charter_conflict(old, new)
            ver = (
                conn.execute(
                    "SELECT version FROM charters WHERE domain_id=?", (domain_id,)
                ).fetchone()["version"]
                + 1
            )
            now = utc_now()
            conn.execute(
                "UPDATE charters SET body=?, version=?, updated_at=?, updated_by=? WHERE domain_id=?",
                (Store.dumps(new), ver, now, principal.principal_id, domain_id),
            )
            conn.execute(
                "INSERT INTO charter_revisions(domain_id, version, body, updated_at, updated_by) VALUES (?,?,?,?,?)",
                (domain_id, ver, Store.dumps(new), now, principal.principal_id),
            )
            conn.execute(
                "UPDATE domains SET resource_quota=?, updated_at=? WHERE domain_id=?",
                (Store.dumps(new["resource_quota"]), now, domain_id),
            )
            self.audit.record(
                principal.principal_id,
                "charter.put",
                "charter",
                domain_id,
                domain_id,
                {"version": ver, "conflicts": conflicts},
                conn=conn,
            )
            return {
                "domain_id": domain_id,
                "version": ver,
                "charter": new,
                "conflicts": conflicts,
            }

    # ----- delegation -----
    def delegate(
        self,
        principal: Principal,
        domain_id: str,
        *,
        grantee_id: str,
        permissions: list[str],
        max_depth: int | None = None,
        max_children: int | None = None,
        resource_quota: dict | None = None,
        allow_redelegate: bool = False,
        valid_until: str | None = None,
        scope: str = "domain",
    ) -> dict[str, Any]:
        for p in permissions:
            if p != "*" and p not in PERMISSIONS:
                raise ValidationError("unknown permission", permission=p)
        with self.store.tx() as conn:
            self.require_permission(principal, domain_id, "domain.delegate", conn=conn)
            d = Store.row_to_domain(
                conn.execute(
                    "SELECT * FROM domains WHERE domain_id=?", (domain_id,)
                ).fetchone()
            )
            ch = json.loads(
                conn.execute(
                    "SELECT body FROM charters WHERE domain_id=?", (domain_id,)
                ).fetchone()["body"]
            )
            if allow_redelegate and not ch.get("allow_redelegate", True):
                raise Forbidden("charter forbids redelegation")

            # cannot grant what you don't have (unless admin/owner)
            if not self._is_admin(d, principal):
                mine = set()
                can_redelegate = False
                for drow in self._active_delegations(conn, domain_id, principal.principal_id):
                    mine.update(json.loads(drow["permissions"]))
                    if drow["allow_redelegate"]:
                        can_redelegate = True
                    if drow["max_depth"] is not None and max_depth is not None:
                        if max_depth > int(drow["max_depth"]):
                            raise Forbidden("cannot grant max_depth beyond own grant")
                    if drow["max_children"] is not None and max_children is not None:
                        if max_children > int(drow["max_children"]):
                            raise Forbidden("cannot grant max_children beyond own grant")
                if not can_redelegate:
                    raise Forbidden("delegation does not allow redelegation")
                if "*" not in mine:
                    for p in permissions:
                        if p == "*":
                            raise Forbidden("cannot grant * without holding *")
                        if p not in mine:
                            raise Forbidden("cannot grant permission you lack", permission=p)

            # peer domains cannot manage each other: grantee getting rights only on this domain_id
            did = new_id("del-")
            now = utc_now()
            conn.execute(
                """
                INSERT INTO delegations(
                  delegation_id, domain_id, grantor_id, grantee_id, scope, permissions,
                  max_depth, max_children, resource_quota, allow_redelegate,
                  valid_from, valid_until, revoked, created_at
                ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,0,?)
                """,
                (
                    did,
                    domain_id,
                    principal.principal_id,
                    grantee_id,
                    scope,
                    Store.dumps(permissions),
                    max_depth,
                    max_children,
                    Store.dumps(resource_quota or {}),
                    1 if allow_redelegate else 0,
                    now,
                    valid_until,
                    now,
                ),
            )
            self.audit.record(
                principal.principal_id,
                "domain.delegate",
                "delegation",
                did,
                domain_id,
                {"grantee": grantee_id, "permissions": permissions},
                conn=conn,
            )
            return {
                "delegation_id": did,
                "domain_id": domain_id,
                "grantee_id": grantee_id,
                "permissions": permissions,
                "max_depth": max_depth,
                "max_children": max_children,
                "allow_redelegate": allow_redelegate,
                "valid_until": valid_until,
                "revoked": False,
            }

    def revoke(self, principal: Principal, domain_id: str, delegation_id: str) -> dict:
        with self.store.tx() as conn:
            self.require_permission(principal, domain_id, "domain.delegate", conn=conn)
            row = conn.execute(
                "SELECT * FROM delegations WHERE delegation_id=? AND domain_id=?",
                (delegation_id, domain_id),
            ).fetchone()
            if not row:
                raise NotFound("delegation not found")
            now = utc_now()
            conn.execute(
                "UPDATE delegations SET revoked=1, revoked_at=?, revoked_by=? WHERE delegation_id=?",
                (now, principal.principal_id, delegation_id),
            )
            self.audit.record(
                principal.principal_id,
                "domain.revoke",
                "delegation",
                delegation_id,
                domain_id,
                {},
                conn=conn,
            )
            return {"delegation_id": delegation_id, "revoked": True, "revoked_at": now}

    # ----- lifecycle -----
    def _transition(self, principal: Principal, domain_id: str, new_status: str, perm: str):
        if new_status not in LIFECYCLE_STATES:
            raise ValidationError("invalid status")
        with self.store.tx() as conn:
            self.require_permission(principal, domain_id, perm, conn=conn)
            d = Store.row_to_domain(
                conn.execute(
                    "SELECT * FROM domains WHERE domain_id=?", (domain_id,)
                ).fetchone()
            )
            cur = d["lifecycle_status"]
            if new_status not in _TRANSITIONS.get(cur, set()):
                raise ValidationError(
                    "illegal lifecycle transition", from_status=cur, to_status=new_status
                )
            if new_status == "deleted":
                kids = conn.execute(
                    "SELECT COUNT(*) AS c FROM domains WHERE parent_domain_id=? AND lifecycle_status!='deleted'",
                    (domain_id,),
                ).fetchone()["c"]
                if kids:
                    raise Forbidden(
                        "refuse cascade delete: reassign or archive children first",
                        children=kids,
                    )
            now = utc_now()
            conn.execute(
                "UPDATE domains SET lifecycle_status=?, updated_at=? WHERE domain_id=?",
                (new_status, now, domain_id),
            )
            if d["parent_domain_id"] and new_status == "deleted":
                conn.execute(
                    "UPDATE domains SET child_count=MAX(child_count-1,0), updated_at=? WHERE domain_id=?",
                    (now, d["parent_domain_id"]),
                )
            self.audit.record(
                principal.principal_id,
                f"domain.{new_status}",
                "domain",
                domain_id,
                domain_id,
                {"from": cur},
                conn=conn,
            )
            return Store.row_to_domain(
                conn.execute(
                    "SELECT * FROM domains WHERE domain_id=?", (domain_id,)
                ).fetchone()
            )

    def suspend(self, p: Principal, domain_id: str):
        return self._transition(p, domain_id, "suspended", "domain.suspend")

    def reactivate(self, p: Principal, domain_id: str):
        return self._transition(p, domain_id, "active", "domain.reactivate")

    def archive(self, p: Principal, domain_id: str):
        return self._transition(p, domain_id, "archived", "domain.archive")

    def delete(self, p: Principal, domain_id: str, *, confirm: bool = False):
        if not confirm:
            raise ValidationError("irreversible delete requires confirm=true")
        return self._transition(p, domain_id, "deleted", "domain.delete")

    # ----- export / fork / migration -----
    def export_domain(self, principal: Principal, domain_id: str) -> dict[str, Any]:
        self.require_permission(principal, domain_id, "domain.export")
        d = self.get_domain(domain_id)
        ch = self.get_charter(domain_id)
        tree = self.tree(principal, domain_id)
        dels = self.store.execute(
            "SELECT * FROM delegations WHERE domain_id=? AND revoked=0", (domain_id,)
        )
        delegations = []
        for r in dels:
            x = dict(r)
            x["permissions"] = json.loads(x["permissions"])
            x["resource_quota"] = json.loads(x["resource_quota"])
            delegations.append(x)
        return {
            "export_version": "1.0",
            "schema_version": SCHEMA_VERSION,
            "exported_at": utc_now(),
            "domain": d,
            "charter": ch,
            "tree": tree,
            "delegations": delegations,
            "note": "config-level export only; keys/messages not included (Vault/Pulse later)",
        }

    def fork(self, principal: Principal, domain_id: str, *, new_label: str | None = None) -> dict:
        self.require_permission(principal, domain_id, "domain.fork")
        # Fork creates a NEW root copy of config (not same identity).
        src = self.get_domain(domain_id)
        ch = self.get_charter(domain_id)["charter"]
        label = normalize_label(new_label or f"{src['domain_label']}-fork")
        # Use operator path if principal is operator; else require they can create root
        if not principal.is_operator:
            raise Forbidden("Phase 1 fork to new root requires federation.operator")
        forked = self.create_root(
            principal,
            display_name=f"{src['display_name']} (fork)",
            domain_label=label,
            sovereignty_level="independent"
            if src["domain_type"] == "root"
            else src["sovereignty_level"]
            if src["sovereignty_level"] != "managed"
            else "autonomous",
            resource_quota=deepcopy(src["resource_quota"]),
            charter=ch,
            deployment_mode=src["deployment_mode"],
        )
        self.audit.record(
            principal.principal_id,
            "domain.fork",
            "domain",
            forked["domain_id"],
            forked["domain_id"],
            {"source_domain_id": domain_id},
        )
        return {
            "source_domain_id": domain_id,
            "fork_domain_id": forked["domain_id"],
            "note": "new Domain ID; private keys must not be duplicated",
            "domain": forked,
        }

    def migration_plan(self, principal: Principal, domain_id: str) -> dict[str, Any]:
        self.require_permission(principal, domain_id, "domain.migrate")
        export = self.export_domain(principal, domain_id)
        return {
            "plan_version": "1.0",
            "mode": "migration",
            "retains_domain_id": True,
            "domain_id": domain_id,
            "steps": [
                "validate export schema",
                "detect conflicts at target instance (names, IDs)",
                "enter lifecycle=migrating",
                "transfer config + charter + delegation records",
                "identity/key/message transfer — UNIMPLEMENTED until Phase 2/3/4",
                "reactivate at target",
            ],
            "dry_run": {
                "conflicts": [],
                "warnings": [
                    "Vault keys not included",
                    "Identity material not included",
                    "Pulse messages not included",
                ],
            },
            "export_digest_fields": ["domain_id", "schema_version", "tree"],
            "export": export,
        }

    def validate_import(self, bundle: dict[str, Any]) -> dict[str, Any]:
        if bundle.get("export_version") != "1.0":
            raise ValidationError("unsupported export_version")
        if "domain" not in bundle or "charter" not in bundle:
            raise ValidationError("incomplete export bundle")
        did = bundle["domain"].get("domain_id")
        conflicts = []
        if did:
            row = self.store.execute_one(
                "SELECT domain_id FROM domains WHERE domain_id=?", (did,)
            )
            if row:
                conflicts.append({"type": "domain_id_exists", "domain_id": did})
        name = bundle["domain"].get("full_domain_name")
        if name:
            row = self.store.execute_one(
                "SELECT domain_id FROM domains WHERE full_domain_name=? AND lifecycle_status!='deleted'",
                (name,),
            )
            if row:
                conflicts.append(
                    {"type": "name_exists", "full_domain_name": name, "domain_id": row["domain_id"]}
                )
        return {"ok": len(conflicts) == 0, "conflicts": conflicts}
