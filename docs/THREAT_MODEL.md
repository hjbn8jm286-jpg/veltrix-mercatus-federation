# THREAT MODEL — Veltrix Federation (Phase 0 baseline)

Methodology: informal STRIDE adapted to federation domains.  
Scope expands each phase; this is the **standing** model.

## Assets

- Private keys / Vault material  
- Message contents & metadata  
- Domain charters & Treaty documents  
- Routing tables & membership  
- Bridge-linked host/node control plane  
- User & AI agent identities  

## Adversaries

| Actor | Interest |
|-------|----------|
| Network eavesdropper | Content, metadata |
| Malicious peer domain | Over-privilege via Treaty tricks |
| Compromised AI agent | Lateral movement, budget burn |
| Malicious email | Command injection / phishing into ops |
| Rogue official operator | Forced centralization / kill-switch abuse |
| Local malware on host | Key theft |

## Key threats & mitigations

| Threat | Mitigation direction |
|--------|----------------------|
| Forced centralization | Architecture forbids mandatory official relay |
| Parent reads child mail | No default key escrow to parent |
| Replay of VCP messages | message_id dedupe + timestamp skew + expiry |
| Mail → shell | Hard quarantine; Command profile requires Sovereign approval |
| AI privilege escalation | Caps in Sovereign; Bridge budgets; no self-approve |
| DNS hijack | Crypto identity separate; pin keys/Treaties |
| Supply chain | Pin toolchains; record licenses; no unknown crypto |
| Phase 0 local service abuse | Localhost bind only |

## Phase 1 additions

| Threat | Mitigation in Genesis 0.1.0 |
|--------|----------------------------|
| Cross-root privilege | Server-side permission graph; peer deny by default |
| Delegation escalation | Cannot grant rights not held; redelegate flag required |
| Infinite domain spam | max_depth, max_children, root quota, rate limit |
| Fake “public mail domain” | Logical `.test` only; DNS/MX marked unimplemented |
| Shared-DB false sovereignty | Dual-instance tests require separate SQLite files |

## Out of scope for Phase 0 exploit testing

No penetration test of Bridge guests (currently unreachable). Physical Mac boot security unchanged.
