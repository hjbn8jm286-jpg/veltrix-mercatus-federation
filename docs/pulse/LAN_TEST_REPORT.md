# LAN Test Report (Phase 4.1)

Date: 2026-11-29

## Environment probe

- Loopback: available
- Default gateway ping (`192.168.31.1`): responded
- VirtualBox / Parallels / Multipass running guests for authorized Pulse peers: **not found / not configured in this session**
- Authorized second OS node for cross-OS Pulse: **not verified**

## Verdict

| Scenario | Status |
|----------|--------|
| Localhost loopback latency | Covered by local microbench / stress (see STRESS / PERFORMANCE reports) |
| Virtual network (guest↔host) encrypted Pulse | **未验证** |
| Real LAN multi-host encrypted Pulse | **未验证** |
| Cross-OS (macOS ↔ Linux VM) | **未验证** |

No localhost results are labeled as LAN results.

## Why incomplete

Phase 4.1 only authorizes communication verification on already-approved Veltrix test nodes. No second authorized VM guest with Pulse stack was available during this run, and this phase forbids public broker exposure and Phase 8 Bridge fusion.

## Next time

1. Boot an authorized guest on private network only
2. Run independent Pulse instance + NATS on guest
3. Record pure broker vs full HPKE latency separately from localhost
