# Pulse Data Model

SQLite tables (control plane metadata):

- `pulse_messages` — ciphertext envelopes + delivery_state
- `pulse_dedupe` — idempotency keys
- `pulse_sessions`, `pulse_subscriptions`, `pulse_presence`
- `pulse_acks`, `pulse_delivery_events`
- `pulse_rate`, `pulse_audit`, `pulse_metrics`

JetStream stores durable wire payloads separately under broker `store_dir`.
