# DATA MODEL — Veltrix Federation

## Domain (Phase 1 — persisted)

Permanent identity is `domain_id` (UUID). Full field list: `docs/genesis/DOMAIN_DATA_MODEL.md`.
SQLite tables: `domains`, `charters`, `charter_revisions`, `delegations`, `audit_events`.

| Field | Notes |
|-------|-------|
| `domain_id` | Stable UUID — immutable |
| `domain_label` / `full_domain_name` | Naming projection (not identity) |
| `parent_domain_id` / `root_domain_id` | Recursive tree |
| `sovereignty_level` | managed\|autonomous\|sovereign\|independent |
| `lifecycle_status` | pending\|active\|suspended\|migrating\|archived\|deleted |
| `schema_version` | `1.0.0` |

## Identity

| Field | Notes |
|-------|-------|
| `identity_id` | Stable, **migratable across domains** |
| `kind` | `human` \| `ai_agent` \| `device` \| `org` |
| `current_domain_id` | Soft association |
| `keys[]` | key_id, alg, public, status(active/rotated/revoked) |

## VaultKey

Per-domain key hierarchy roots; private material never in Federation git.

## Message (Pulse)

Maps to VCP Message envelope; storage: ciphertext + metadata indexes.

## Treaty

| Field | Notes |
|-------|-------|
| `treaty_id` | |
| `parties` | [domain_a, domain_b] |
| `scopes` | capabilities granted |
| `signatures` | both parties |
| `status` | offered/active/revoked/expired |

## AuditEvent

Append-only: actor, action, object, hash-chain optional later.

## Phase 0 storage

Only `config/*.yaml|json` and process logs. No database server introduced.
