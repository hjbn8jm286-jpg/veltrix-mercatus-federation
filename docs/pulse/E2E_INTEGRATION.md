# E2E Integration (Vault ↔ Pulse)

Personal / Sovereign path:

1. Endpoint Sidecar encrypts (HPKE or MLS).
2. Client submits Pulse envelope with **ciphertext only**.
3. Pulse validates authz + envelope; routes via NATS.
4. JetStream stores ciphertext.
5. Recipient pulls inbox / subscription; Sidecar decrypts locally.

## Hard rules

- No plaintext fallback if Sidecar fails.
- Control plane / broker / logs must not hold user private keys.
- Routing metadata may be visible to the server.
- MLS Welcome/Commit/Proposal travel as opaque ciphertext frames.

Phase 3 production blockers (HSM hardware, independent audit) remain open and unchanged.
