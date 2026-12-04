# Phase 4 Report — Pulse 0.1.0

**Status:** Development Complete baseline. **Phase 4 freeze retained.** Hardening continued on Phase 4.1 (`docs/pulse/PHASE_4.1_REPORT.md`). **Stopped before Phase 5.**

## 1. Phase 3 preflight

- Re-ran Genesis/Identity/Vault (+ Phase 0): **43/43 PASS**
- Branch: `phase4-pulse` from Phase 3 docs tip `ff0241ea7dc4eb5a04ccd6d1a4a7cda0f07e3203`
- Rollback: return to `phase3-vault` / tag `phase3-vault-dev-complete`
- Production blockers retained: `hardware_hsm=false`, `audit_status=not_performed`, `production_clearance=false`

## 2. NATS evidence

- nats-server **v2.10.24**, localhost bind, JetStream file store
- Monitor: `{"status":"ok"}` on `127.0.0.1:8222`
- Config: `config/nats/pulse-{a,b}.conf` + `scripts/pulse_broker.sh`

## 3. Six channels

Implemented as `channel_type` + subject routing: fast, reliable, group, command, stream, event.

## 4. Client exchange evidence

- HTTP smoke: POST `/v1/pulse/messages` → 201 `persisted`
- Live Core pub/sub unit test: ciphertext envelope received
- Dual instance script: A+B independent; B survives A shutdown

## 5–6. HPKE / MLS / ciphertext

- Pulse requires ciphertext; rejects plaintext fields
- Broker health: `holds_user_private_keys=false`
- Vault Sidecar remains decryption boundary (Phase 3)

## 7. Domain isolation

Cross-domain + wildcard subscribe refused (403).

## 8–9. Offline / dedupe

Offline inbox for durable states; dedupe index + JetStream msg id window.

## 10. Independent instances

`scripts/pulse_dual_instance.py` → `ok: true` (separate DB + brokers 4222/4223).

## 11–12. Fault / performance

See `FAULT_RECOVERY_REPORT.md`, `PERFORMANCE_REPORT.md`. Fast P95 ~1.5 ms local; Reliable P95 ~2.1 ms local (opaque CT).

## 13. Automated tests

- Phase 0–3: 43/43 PASS
- Pulse: 12/12 PASS
- Combined discover grows with Pulse module

## 14. Known gaps / blockers

- WebSocket entry reserved, not fully shipped
- Full multi-thousand-node soak not run on laptop
- Phase 3 HSM hardware + independent audit still open
- Dev NATS passwords plaintext (localhost only)

## 15. Key paths

`pulse/veltrix_pulse/*`, `config/nats/*`, `scripts/pulse_*.sh|py`, `docs/pulse/*`, server/CLI/Admin wiring

## 16–17. Git

- Branch: `phase4-pulse`
- Freeze commit: `847a30d6a247e3d37e3f88519922799f01b2d03c`
- Tag: `phase4-pulse-dev-complete` (`22b4dc5a4226b8cb9ade9d6c5e526ca774058394`)
- Rollback: `git checkout phase3-vault` / `git reset --hard phase3-vault-dev-complete` (only with user approval)

## 18. Phase 5 prerequisites

User review + explicit authorization for Sovereign governance. **Do not start Phase 5 without it.**
