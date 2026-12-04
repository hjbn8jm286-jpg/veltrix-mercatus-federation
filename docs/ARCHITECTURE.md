# ARCHITECTURE — Veltrix Federation (Phase 0)

## 1. Positioning

```
┌──────────────────────────────────────────────────────────┐
│                 Veltrix Federation Fabric                 │
│  Genesis · Identity · Vault · Pulse · Sovereign · Treaty │
│              Mail · Bridge-Adapter · Agents               │
└───────────────┬──────────────────────────┬───────────────┘
                │ VCP 0.1                  │ Bridge adapter
                ▼                          ▼
     Independent domains            Existing Veltrix Bridge
     (self-hosted nodes)            (nodes / AOS / Telegram)
```

Federation is **not** an OS kernel and **not** a Linux distro. It is communications infrastructure that must remain deployable without Veltrix official servers.

## 2. Repository layout

Suggested modules retained as **phase-reserved directories** (README only — no fake implementations).

**Adjustment vs mandate:**

| Mandate | Phase 0 choice | Reason |
|---------|----------------|--------|
| Per-module empty packages | Reserved `README.md` only | Avoid empty shells pretending to be features |
| `tests/` | Single top-level `tests/` | One real test suite for Phase 0 core |
| Runnable core | `core/veltrix_federation_core/` | Minimal health/config/logging service |
| Bridge code | `bridge/` reserved | Integration only after Phase 8 authorization; no overwrite of MedCore Bridge |

## 3. Capability reservations

| Module | Phase | Responsibility |
|--------|-------|----------------|
| Genesis | 1 | Recursive domains, delegation, split/migrate, root binding |
| Identity | 2 | Human/AI/device/org identities; domain-independent; rotate/revoke |
| Vault | 3 | Per-domain keys, E2E, isolation, backup/restore |
| Pulse | 4 | Realtime messaging, offline, ack/retry/dedupe, routing |
| Sovereign | 5 | Charters, admins, quotas, AI permission + human approval |
| Treaty | 6 | Cross-domain federation, signatures, revoke, alliances |
| Mail | 7 | SMTP/IMAP/JMAP; global + private; unified inbox with Pulse |
| Bridge | 8 | Safe fusion with Veltrix Bridge / OS nodes / agents |
| Agents | 9 | AI agent federation network |
| protocol | 0 draft | VCP specs live under `docs/` + later `protocol/` schemas |
| gateway / clients / sdk / deploy | later | Edge, apps, SDKs, packaging |

## 4. Runtime architecture (Phase 0 → Phase 1)

- **Process:** Python 3 stdlib `ThreadingHTTPServer`
- **Bind:** `127.0.0.1` only (`bind_public: false`)
- **Endpoints:** `/health`, `/version`, `/v1/genesis/*`, `/v1/identity/*`, `/v1/vault/*`, `/v1/pulse/*`, `/admin/`
- **Persistence:** SQLite WAL per instance (`genesis.data_dir`); Pulse metadata in `pulse.sqlite3`
- **Realtime broker:** NATS Core + JetStream (localhost; see `docs/pulse/`)
- **Config:** JSON (authoritative) + YAML + env overrides (`VF_*`)
- **Logs:** JSON lines to stdout

Phases 1–4: Genesis, Identity (Ed25519), Vault (HPKE/MLS sidecar), Pulse (ciphertext routing).
Public DNS / federation treaty / mail remain later phases. Production clearance remains false.

## 5. Trust boundaries (preview)

1. Domain boundary (default deny).  
2. Identity ≠ DNS control.  
3. Treaty grants are explicit, signed, expiring, revocable.  
4. Bridge adapter is a **guest** of Federation policy — Bridge cannot mint Federation sovereign rights silently.  
5. Mail payloads never become shell/commands without Sovereign approval path.

## 6. Tech choices (Phase 0)

| Choice | Why | Alternative |
|--------|-----|-------------|
| Independent git repo outside MedCore | Protect dirty MedCore tree; non-invasive | Monorepo subtree (rejected for Phase 0 blast radius) |
| Python 3 + stdlib HTTP | Already on host; zero install for health core | FastAPI/Go (defer to Pulse/Gateway phases) |
| YAML+JSON config | Human + CI friendly | TOML-only |
| unittest | Stdlib, real HTTP smoke | pytest (optional later) |

## 7. Convergence (future)

Bridge ↔ Federation via versioned adapter contracts under `bridge/` and VCP Command/Resource types — after Phase 8 approval. Kernel Native remains a third track.
