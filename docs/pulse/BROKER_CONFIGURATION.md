# Broker Configuration

## Software

- **nats-server**: v2.10.24 (Apache-2.0), vendored under `tools/bin/nats-server`
- **nats-py**: 2.17.x (Apache-2.0)

## Local instances

| Instance | Client port | Monitor | Config |
|----------|-------------|---------|--------|
| pulse-a | 127.0.0.1:4222 | 127.0.0.1:8222 | `config/nats/pulse-a.conf` |
| pulse-b | 127.0.0.1:4223 | 127.0.0.1:8223 | `config/nats/pulse-b.conf` |

Start: `./scripts/pulse_broker.sh a`

Bindings are **localhost only**. Public broker exposure is forbidden in Phase 4.

## Users

- `pulse-control` — control plane; may use `$JS.API.>` and `vf.v1.>`
- `pulse-client` — constrained subject prefixes; **no** global `>` subscribe

Dev passwords are plaintext in config (local only). Replace with NKeys/bcrypt before any shared environment.

## JetStream

Stream `PULSE_RELIABLE`: subjects `vf.v1.>`, file storage, max age 7d, duplicate window 120s.
