# Pulse Message Envelope 0.1 (VCP extension)

`protocol_version`: `vf-pulse/0.1`

## Required fields

- `protocol_version`, `message_id`, `sender_identity_id`
- `source_domain_id`, `target_domain_id`
- `channel_type`, `message_type`, `priority`
- `created_at`, `delivery_policy`
- `encryption_metadata`, `ciphertext`, `signature`

## Optional

`correlation_id`, `causation_id`, `recipient_identity_id`, `group_id`, `expires_at`, `sequence_number`, `trace_id`, `stream_id`

## Signature coverage

Signed fields = all fields in `SIGNED_FIELDS` (see `envelope.py`). Router must not mutate signed fields. Transport-mutable: `trace_id`, `broker_seq`, `delivery_state`.

## Limits

- Max broker path: 1 MiB ciphertext
- Fast channel: 64 KiB
- Larger payloads: encrypted object reference (not implemented as blob passthrough)

## Replay

- Unique `message_id` + durable dedupe index
- Reliable path uses JetStream `Nats-Msg-Id` duplicate window
- At-least-once delivery + application idempotency; no absolute exactly-once claim

## Errors

Structured JSON: `{ "ok": false, "error": "<code>", "message": "..." }`
