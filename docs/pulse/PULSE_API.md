# Pulse API

Base: authenticated Bearer (Identity session or Phase-1 operator token).

| Method | Path |
|--------|------|
| POST | `/v1/pulse/messages` |
| GET | `/v1/pulse/messages/{id}/status` |
| POST | `/v1/pulse/messages/{id}/ack` |
| GET | `/v1/pulse/inbox` |
| POST | `/v1/pulse/sessions` |
| POST | `/v1/pulse/sessions/{id}/close` |
| POST | `/v1/pulse/subscriptions` |
| DELETE | `/v1/pulse/subscriptions/{id}` |
| GET | `/v1/pulse/presence?domain_id=` |
| GET | `/v1/pulse/queues` |
| GET | `/v1/pulse/metrics` |
| GET | `/v1/pulse/health` |
| GET | `/v1/pulse/audit` |
| GET | `/v1/pulse/openapi.json` |

WebSocket path reserved: `/v1/pulse/ws` (transport policy; incremental rollout).
