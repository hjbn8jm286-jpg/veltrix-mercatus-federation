# Phase 4.1 Report — Pulse Hardening

**Status:** Conditional Development Acceptance (sealed).  
**Not** production-grade stability or security certification.  
Phase 5 authorized separately by user.

## Safety flags (unchanged)

- `hardware_hsm=false`
- `audit_status=not_performed`
- `production_clearance=false`

## Baseline preserved

| Item | Value |
|------|-------|
| Phase 4 branch tip | `e6f97e9` |
| Phase 4 freeze | `phase4-pulse-dev-complete` → `847a30d` |
| Phase 4.1 work branch | `phase4.1-pulse-hardening` |
| Feature freeze | `435d490` / tag `phase4.1-pulse-hardening-dev-complete` |

## Acceptance evidence

| Gate | Result |
|------|--------|
| Full regression | **57/57 PASS** (re-verified at seal) |
| E2E crypto | **13/13 PASS** — real HPKE + MLS sidecar over Pulse/NATS (`evidence/pulse-e2e.json`) |
| Broker restart | Control plane continues; reconnect OK |
| 2-minute clean soak | fail=0 (`evidence/pulse-soak-quick.json`) |
| 30-minute soak | **fail=7523** — **does not pass** long stability (`evidence/pulse-soak-30m.json`) |
| WebSocket | **Implemented** — RFC6455 `/v1/pulse/ws` (PULSE-WS-003 closed) |
| Scale | Logical 10→1000 nodes; 100k Fast fail=0; **≠ physical devices** (PULSE-SCALE-004 open) |
| LAN | **未验证** (PULSE-LAN-005 open) |

## Failure taxonomy (30m soak)

| Class | Assessment |
|-------|------------|
| Broker temporarily unavailable | **Plausible** after 100k stress; quick soak after restart fail=0 |
| Test harness gaps | Historical soak swallowed exceptions (fixed: `fail_classes`); not product forgery |
| Unexplained durable message loss | **Not proven** — failures are publish-attempt exceptions; successful publishes counted in metrics |
| Critical security defect | **None open** blocking seal |
| System functional defect under sustained load | **Open P1** as PULSE-SOAK-001 |

**Rule applied:** short zero-fail soak does **not** replace 30-minute stability acceptance.

## Known issues

See `docs/pulse/KNOWN_ISSUES.md`, `MAINTENANCE_ROADMAP.md`, `PRODUCTION_BLOCKERS.md`.

Raw artifacts under `docs/pulse/evidence/`.

## Seal retest (this acceptance)

| Suite | Result |
|-------|--------|
| `python3 -m unittest discover -s tests` | **57/57 PASS** (`evidence/pulse-seal-unittest.txt`) |
| `scripts/pulse_e2e_crypto.py` | **ok true / 13 checks** (`evidence/pulse-e2e-seal.json`) |

## Git (seal)

- Branch: `phase4.1-pulse-hardening`
- Seal commit SHA / tag `phase4.1-conditional-acceptance` recorded at tip after this document lands.

## Rollback

```bash
git checkout phase4-pulse
# or
git reset --hard phase4-pulse-dev-complete
# Phase 4.1 feature freeze:
git checkout phase4.1-pulse-hardening-dev-complete
```

Do not delete freeze tags.
