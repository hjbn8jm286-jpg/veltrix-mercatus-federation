# GENESIS_ARCHITECTURE — 0.1.0

## Role

Genesis is the recursive autonomous **communication-domain** fabric for Veltrix Federation.
It creates, governs, delegates, and prepares migration of domains. It is not a mail alias
generator and not a UI-only demo.

## Runtime

- Process: Phase 0 Python `ThreadingHTTPServer` extended with `/v1/genesis/*`
- Persistence: per-instance SQLite (WAL) under `VF_DATA_DIR` / `config.genesis.data_dir`
- Auth: local bearer tokens → `principal_id` (**Identity crypto = unimplemented**)
- AuthZ: server-side capabilities + delegation rows
- Bind: `127.0.0.1` only by default

## Domain identity

`domain_id` (UUID) is the permanent identity. DNS-like `full_domain_name` is a mutable label
projection. Renaming labels must not change `domain_id` (Phase 1 updates display fields only;
label rename deferred with audit — full_domain_name unique constraint retained).

## Isolation

- Separate root domains = separate ownership + permission graphs
- Separate deployment instances = separate SQLite files (required for Level 4 demos)
- Parent management ≠ child data read without `domain.read`
- Peer domains cannot manage each other by default

## Explicitly unimplemented

| Capability | Phase |
|------------|-------|
| Cryptographic identity | 2 |
| Vault / E2E keys | 3 |
| Pulse messaging | 4 |
| Treaty federation wire | 6 |
| Public DNS / MX mail | 7 |
| Bridge fusion | 8 |
