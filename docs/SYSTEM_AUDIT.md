# SYSTEM AUDIT — Existing Veltrix (Phase 0)

**Audit time (UTC):** 2026-11-29T08:04:40Z  
**Method:** Live probes + read-only filesystem inspection.  
**Rule:** Historical “online” claims are **not** treated as current truth.

Evidence files:

- `~/Veltrix-Workspace/aos/receipts/federation/PRE-AUDIT-20261129T080440Z.txt`
- `~/Veltrix-Workspace/aos/receipts/federation/NODE-PROBE-20261129T080440Z.json`

## 1. Host (macOS native) — VERIFIED

| Item | Result |
|------|--------|
| Kernel | Darwin 25.6.0 arm64 (uname verified) |
| Memory | 34359738368 bytes ≈ 32 GiB |
| Hostname | 192.168.31.71 |

## 2. Guest / node SSH — NOT REACHABLE THIS ROUND

All BatchMode SSH probes failed with `No route to host` (not forged as online):

| Target | Address (from ssh config / prior maps) | Verified now |
|--------|------------------------------------------|--------------|
| Ubuntu | 10.211.55.5:22 | **unverified / unreachable** |
| Fedora | 10.211.55.7:22 | **unverified / unreachable** |
| openSUSE | 10.211.55.6:22 | **unverified / unreachable** |
| Arch | 10.211.55.4:22 | **unverified / unreachable** |
| Windows 11 ARM | 10.211.55.3:22 | **unverified / unreachable** |
| VirtualBuddy macOS | 192.168.64.2:22 | **unverified / unreachable** |

SSH Host aliases **exist** in `~/.ssh/config` (ubuntu/fedora/opensuse/arch/windows/macos-vm/debian).  
Likely cause: Parallels/VirtualBuddy VMs powered off or host-only nets down — **not** re-validated as healthy.

## 3. Veltrix Bridge / AOS — PRESENT (host)

| Item | Result |
|------|--------|
| Path | `/Users/dangzihao/Documents/ChatGPT/MedCore/Veltrix-Bridge` |
| Scale | ~230 top-level entries; ~120 `aos_*.py` historically censused |
| Role | Multi-node orchestration, Telegram NL, Goal/Projects, MATRIX, OMNIVERSE, PARADOX, etc. |
| Mutation this Phase | **None** (Federation created outside MedCore) |

### Mechanisms (code/docs presence — not all live-tested)

- **Node management:** `nodes.py`, `aos_node_probe.py`, `aos_node_actions.py`, MATRIX.
- **SSH / cross-system:** Bridge CLI + Network Center queue; guest SSH currently unreachable.
- **AI scheduling:** `ai_hub.py`, `aos_nexus*`, Goal engine, vosd workers.
- **Auth / approval:** `aos_approval.py`, HARD_RISK discipline, Telegram approval UI; MedCore `Server/account.py` (email code / password sessions) is **MedCore product auth**, separate from Federation Identity (future).
- **Storage:** `~/Veltrix-Workspace/aos/**` JSON/JSONL ledgers (goals, approvals, experience, genesis, gateway…). Not a single RDBMS.
- **API / CLI / network:** Bridge CLI; vosd `127.0.0.1:8802`; OMNIVERSE gateway HTTPS `:8443`; launcher `:2222`.
- **Permissions:** Resource gate (`resources.py`), project slots, approval tickets, budget director.

## 4. Live host services — VERIFIED

| Service | Evidence |
|---------|----------|
| Telegram poller | PID running `aos_telegram_poll.py` |
| vosd kernel API | `GET http://127.0.0.1:8802/health` → ok, version 0.1.0, uptime ~83ks |
| OMNIVERSE gateway | TCP `:8443` LISTEN; HTTPS returns HTML |
| P6 sampler launchd | plist installed; idle between intervals |

## 5. Cloud servers — UNVERIFIED

No cloud inventory auto-discovered. Marked **unverified** (not claimed absent, not claimed healthy).

## 6. AI Agent nodes — PARTIAL

- `ai_hub.py` present.
- Provider credentials **not** probed (forbidden to scrape secrets).
- Runtime AI jobs may exist via vosd; Phase 0 did not enumerate remote agent hosts.

## 7. Git / workspace protection

| Repo | Branch | Notes |
|------|--------|-------|
| MedCore | `feature/windows-avalonia` @ `5126c4f` | **Dirty** — many Portal/Server/Mobile uncommitted changes. **Not touched / not committed by Federation Phase 0.** |
| Veltrix-Bridge | lives inside MedCore tree | Same protection rule |
| veltrix-federation | new independent git repo | Created outside MedCore |

Rollback for Federation: delete/archive this directory or `git reset` within federation repo only.

## 8. Risks found

1. Guest mesh currently dark — Bridge federation adapters must not assume always-on VMs.  
2. MedCore dirty tree — any accidental edit would be high blast radius; Phase 0 stayed out.  
3. Multiple auth systems (MedCore account vs Bridge approval vs future Federation Identity) — must not conflate.  
4. Workspace JSON stores are convenient but not yet Federation Vault-grade isolation.

## 9. Kernel track note (双鹰旁路)

Rustup installed (rustc 1.100.1). QEMU install was still running/incomplete at audit time — Kernel Genesis is **out of Federation Phase 0 scope**; recorded only to avoid silent dual-track collision.
