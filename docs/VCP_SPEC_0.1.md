# VCP 0.1 — Veltrix Communication Protocol (Draft)

**Status:** Draft — HTTP Genesis surface implemented in Phase 1; signed VCP wire **not frozen**  
**Layer:** Application protocol over existing transports (HTTPS, QUIC, local IPC).  
**Crypto:** Use reviewed primitives only (e.g. TLS 1.3, XChaCha20-Poly1305, Ed25519, X25519 via libsodium/Ring). **No novel ciphers.**  
**Phase 1 note:** `/v1/genesis/*` is the local management API mapping to **VCP Genesis** operations; bearer auth is temporary until Phase 2 Identity.

## 1. Message envelope

Canonical JSON object (UTF-8). Field order for signing is defined by **JCS (RFC 8785)** or an explicit `sign_bytes` preimage listed below.

| Field | Type | Required | Notes |
|-------|------|----------|-------|
| `protocol_version` | string | yes | `"0.1"` |
| `message_id` | string (ULID/UUID) | yes | Globally unique per sender |
| `sender_id` | string | yes | Federation Identity ID |
| `recipient_id` | string | yes | Identity or domain inbox ID |
| `source_domain` | string | yes | Origin domain ID |
| `target_domain` | string | yes | Destination domain ID |
| `message_type` | string | yes | See profiles |
| `timestamp` | string (RFC3339 UTC) | yes | Issue time |
| `expires_at` | string (RFC3339 UTC) | no | Hard expiry |
| `correlation_id` | string | no | Request/response linking |
| `payload` | object\|string | yes | Type-specific; may be encrypted blob ref |
| `signature` | object | yes | `{alg, key_id, sig}` |
| `encryption_metadata` | object | no | `{alg, epk, nonce, aad_hash}` |

### Sign bytes (v0.1)

Sign UTF-8 bytes of canonical JSON of all fields **except** `signature` and except ciphertext-only opaque blobs listed in `encryption_metadata`.  
Verify before decrypt when headers are cleartext; otherwise verify outer transport first.

## 2. Profiles

| Profile | Purpose |
|---------|---------|
| **VCP Identity** | Register/rotate/revoke keys; capability attestations |
| **VCP Message** | User/agent messages (chat, notify) |
| **VCP Genesis** | Domain create/delegate/split/migrate |
| **VCP Federation** | Membership announcements, routing hints |
| **VCP Treaty** | Offer/accept/revoke inter-domain treaties |
| **VCP Governance** | Sovereign policy, approvals, quotas |
| **VCP Migration** | Identity/data migration packages |
| **VCP Command** | Explicit, approved control ops (never from raw external mail) |
| **VCP Resource** | Resource descriptors / budgets / capability tickets |
| **VCP Pulse** | Realtime envelope `vf-pulse/0.1` — see `docs/pulse/PULSE_SPEC_0.1.md` |

### Pulse wire note (Phase 4)

Realtime transport uses Pulse Message Envelope 0.1 over NATS subjects `vf.v1.<domain_id>.*`.
Payload on the wire is **ciphertext**; control plane and broker must not hold user E2E private keys.

## 3. Compatibility

- Minor 0.1.x additive fields ignored by older readers.  
- Major bumps require dual-stack negotiation via `protocol_version` + Treaty caps.

## 4. Replay / dedupe

- Store `(sender_id, message_id)` for `max(expires_at, timestamp+skew)`.  
- Reject duplicates; reject `timestamp` outside ±300s skew unless Treaty raises limit.  
- `expires_at` in the past → reject.

## 5. Errors

Error message_type `vcp.error` with payload `{code, message, retryable}`  
Codes (initial): `unauthenticated`, `unauthorized`, `domain_isolated`, `treaty_missing`, `replay`, `expired`, `unsupported_version`, `payload_invalid`.

## 6. Serialization

- Default: JSON + JCS for signatures.  
- Optional CBOR profile deferred (not in 0.1 mandatory).

## 7. Explicit non-goals of 0.1

- Not a new TCP/IP.  
- Not a blockchain consensus.  
- Not a replacement for SMTP wire protocol (Mail phase maps SMTP↔VCP at edges).
