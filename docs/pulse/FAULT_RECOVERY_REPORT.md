# Fault Recovery Report

## Executed

| Scenario | Observation |
|----------|-------------|
| Dual instance: stop control plane A | Instance B continued Fast publish (`delivered`) |
| Broker unavailable at control-plane boot | Engine degrades; publish returns 503 `broker_unavailable` |
| Duplicate message_id | Second publish returns `duplicate: true` without double side-effect in dedupe index |
| JetStream restart restore | nats-server log: restored prior `PULSE_RELIABLE` messages on restart |

## Not claimed

- Single-node deployment does not survive arbitrary hardware failure
- Exactly-once across all services
- Automatic plaintext fallback (forbidden)

## Pending deeper drills

Broker hard kill mid-publish latency histograms, Sidecar restart during encrypt, disk-full JetStream behavior — schedule before any production discussion.
