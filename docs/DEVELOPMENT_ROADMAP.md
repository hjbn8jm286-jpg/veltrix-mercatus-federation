# DEVELOPMENT ROADMAP — Veltrix Federation

**Rule:** Each phase independently accepted. **No automatic advance.**

| Phase | Name | Exit criteria (summary) |
|-------|------|-------------------------|
| **0** | Init + audit | Repo, docs, localhost core, real tests, Bridge untouched — **complete** |
| **1** | Genesis | Create/delegate/split/migrate domains locally — **complete (0.1.0)** |
| **2** | Identity | Multi-principal IDs, rotate/revoke, domain-independent — **complete (0.1.0)** |
| **3** | Vault | Per-domain keys, HPKE E2E, RFC 9420 MLS sidecar — **Development Complete (pending user accept)**; Hardware HSM pending; Independent audit not performed; Production clearance false |
| **4** | Pulse | NATS Core/JetStream realtime data plane — **0.1.0 baseline accepted as Phase 4 freeze** |
| **4.1** | Pulse hardening | WebSocket + real HPKE/MLS + stress/soak — **Conditional Development Acceptance**; PULSE-SOAK-001 open; not production-grade |
| **5** | Sovereign | Autonomous governance — **0.1.0 freeze** (`phase5-sovereign-dev-complete`) |
| **6** | Treaty | Bilateral federation gateways — **Development Complete 0.1.0** (`phase6-treaty-dev-complete`, commit `1662d66`); awaiting human acceptance; localhost only, LAN unverified; PULSE-SOAK-001 still OPEN |
| 6.1 | VOS SDK | Integration contracts only in Phase 6; implementation needs separate auth |
| 7.1 | V-Mail Alpha | macOS SwiftUI app after Phase 7 mail |
| **6** | Treaty | Signed bilateral federation + revoke |
| 7 | Mail | SMTP/IMAP/JMAP MVP + external mail quarantine |
| 8 | Bridge | Read-only then controlled fusion with Veltrix Bridge nodes |
| 9 | Agents | AI agent mesh under Sovereign limits |
| 10 | Clients | Native clients (platforms TBD at phase kickoff) |
| 11 | Audit & release | External security review + formal release |

## Phase 0 → Phase 1 prerequisites

1. User review & written authorization for Phase 1.  
2. Agree domain naming scheme (local-only first; no public DNS purchase in-dev without approval).  
3. Guest VM mesh optional — Genesis must work **localhost-first** even if Parallels/VB offline.  
4. Freeze Bridge: still no invasive edits without Integration Plan update.
