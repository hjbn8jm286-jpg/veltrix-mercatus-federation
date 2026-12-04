# SECURITY MODEL — Veltrix Federation

## Axes of control

1. **Cryptographic identity** (keys) — primary trust.  
2. **Domain sovereignty** (charter + admins) — local policy.  
3. **Treaties** — bilateral, signed, revocable cross-domain rights.  
4. **Transport** — TLS or equivalent for in-transit.  
5. **Operational** — host OS, Bridge approvals, resource budgets.

DNS/domain names are **labels**, not root of trust.

## Phase 0 posture

- Bind `127.0.0.1` only.  
- `allow_remote_commands: false`.  
- No secrets in repo; `.env.example` only.  
- No public ports opened by Federation scripts.  
- MedCore/Bridge unmodified.

## Mandatory invariants (all phases)

| # | Invariant |
|---|-----------|
| 1 | Official servers optional |
| 2 | Third-party self-host allowed |
| 3 | Official down ≠ federation dead |
| 4 | Domains default isolated |
| 5 | Parent domain has **no** default decrypt of child |
| 6 | Users can migrate identity/data |
| 7 | Cross-domain grants auditable + revocable |
| 8 | AI cannot self-raise permissions/budget |
| 9 | External mail cannot directly trigger system commands |
| 10 | Sensitive ops need explicit authorization |
| 11 | DNS control ≠ crypto identity |
| 12 | No “turn off security for compatibility” |

## AuthN / AuthZ preview

- AuthN: Identity keys (Phase 2).  
- AuthZ: Sovereign policy + Treaty scopes (Phases 5–6).  
- Bridge actions: still go through existing Bridge approval / HARD_RISK when touching real nodes (Phase 8).

## Secrets handling

- Never commit keys.  
- Vault owns key hierarchy per domain (Phase 3).  
- CI uses ephemeral fixtures only.
