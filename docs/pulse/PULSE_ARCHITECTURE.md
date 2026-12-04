# Pulse Architecture 0.1.0

Pulse is the Veltrix Federation **realtime communication data plane**.

It is not a chat app and not SMTP. It routes **ciphertext envelopes** between identities inside Genesis domains using NATS Core + JetStream.

## Layers

1. **Clients / CLI / Admin UI** — authenticate as Identity principals; encrypt/decrypt via Endpoint Crypto Sidecar (Vault).
2. **Python control plane** (`veltrix_pulse`) — authorization, envelope validation, delivery state, presence, metrics, SQLite metadata.
3. **NATS Core** — low-latency Fast channel (`publish` without persistence).
4. **NATS JetStream** — Reliable / Group / Command / Stream / Event persistence, ack, replay window.
5. **Vault HPKE / MLS** — end-to-end cryptography; Pulse never holds user private keys.

## Trust boundaries

| Component | May see | Must not see |
|-----------|---------|--------------|
| Pulse control plane | routing metadata, ciphertext, signatures | user private keys, plaintext bodies |
| NATS broker | subjects, ciphertext bytes | decryption keys |
| Admin UI | metrics, delivery states | decrypted user content |
| Sidecar | keys + plaintext on endpoint only | — |

## Channels

| Channel | Transport | Persistence |
|---------|-----------|-------------|
| fast | NATS Core | no (may drop) |
| reliable | JetStream | yes |
| group | JetStream + MLS metadata | yes |
| command | JetStream (structured task fields; no auto-exec) | yes |
| stream | JetStream + retention policy | yes |
| event | JetStream / Core per policy | optional |

## Local mode

Each deployment may run its own NATS + SQLite + Vault sidecar. Losing public Veltrix services must not stop local Pulse.

Cross-independent-domain federation routing is **Phase 6**.

## Production status

- `hardware_hsm = false` unless hardware verified
- `audit_status = not_performed` unless external audit occurred
- `production_clearance = false`
