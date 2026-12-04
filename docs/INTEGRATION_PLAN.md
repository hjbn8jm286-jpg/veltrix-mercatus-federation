# INTEGRATION PLAN — Federation ↔ Existing Veltrix

## Principles

1. **Non-invasive:** Federation lives in `/Users/dangzihao/Documents/ChatGPT/veltrix-federation`.  
2. **No overwrite** of `MedCore/Veltrix-Bridge`.  
3. Integration occurs through explicit adapters in Federation `bridge/` (Phase 8).  
4. Prefer read-only observation before any write path into Bridge.

## Existing surfaces to adapt later

| Bridge/AOS surface | Federation use |
|--------------------|----------------|
| Telegram / Nexus NL | Notify + Command approval UX |
| `aos_approval` | Map Sovereign approvals ↔ tickets |
| `nodes` / MATRIX | Device/OS node identities & routing |
| vosd `:8802` | Optional job offload — never silent |
| OMNIVERSE gateway | Mobile presence channel |
| `aos_budget_director` | Align AI Resource caps with VCP Resource |
| Workspace JSON ledgers | Migration sources — not Vault final form |

## MedCore product

MedCore `Server/account.py` email login is a **product identity**, distinct from Federation Identity. Future link requires explicit Treaty-like user consent — not automatic merge.

## Rollback

- Stop Federation process.  
- Remove launch scripts if any were added (Phase 0 adds none to LaunchAgents).  
- Delete or archive `veltrix-federation` directory.  
- MedCore/Bridge remain as before Phase 0.

## Phase 0 integration actions taken

**None** beyond documentation and audit probes (SSH/curl read-only).
