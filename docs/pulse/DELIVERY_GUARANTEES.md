# Delivery Guarantees

## States

`accepted` → `persisted` → `delivered` → `acknowledged` → `processed` | `expired` | `failed`

## Semantics

| Signal | Meaning |
|--------|---------|
| Broker / JetStream ack | Stream accepted bytes |
| `persisted` | Control plane recorded broker seq |
| `acknowledged` | Recipient ack |
| `processed` | Application processing ack |

Broker ack **≠** recipient read **≠** task executed.

Reliable channel: **at-least-once** + app idempotency. Exactly-once across services is **not** claimed.
