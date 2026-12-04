# Pulse WebSocket Spec 0.1.1

Path: `GET /v1/pulse/ws?domain_id=<id>&access_token=<bearer>`  
Also accepts `Authorization: Bearer …` on the upgrade request.

## Transport

- Real RFC6455 WebSocket (stdlib implementation in `veltrix_pulse/websocket.py`)
- Not HTTP long-poll
- Localhost only in Phase 4.1 (no public bind)

## AuthZ

1. Upgrade requires valid Identity/operator bearer
2. `domain_id` required
3. Revoked/suspended identities are closed with `{"type":"closed","reason":"identity_revoked"}`
4. Subscribe patterns must stay inside `vf.v1.<domain_id>.*` (no residual `>`)

## Client → Server messages

| type | purpose |
|------|---------|
| `subscribe` | register subject pattern |
| `unsubscribe` | drop subscription |
| `publish` | send ciphertext envelope |
| `ack` | delivery/process ack |
| `resume` | pull offline durable ciphertext |
| `ping` | app heartbeat / presence |

## Server → Client

| type | purpose |
|------|---------|
| `welcome` | session established |
| `offline_batch` | pending durable ciphertext |
| `subscribed` / `unsubscribed` | subscription result |
| `published` | publish result |
| `message` | realtime ciphertext push |
| `pong` | heartbeat reply |
| `error` / `closed` | failures |

## Guarantees

- Ciphertext only; plaintext/`private_key` fields rejected
- Backpressure when client outbound pending exceeds cap
- Offline durable recovery on connect + `resume`
- Fan-out uses recipient match and subscription patterns

## Client reconnect

Clients should reconnect with backoff, re-auth, `subscribe`, then `resume`. Server does not store user private keys across reconnects.
