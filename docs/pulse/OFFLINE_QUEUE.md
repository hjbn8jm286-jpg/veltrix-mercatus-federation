# Offline Queue

Reliable (and other durable) channels store ciphertext in `pulse_messages` until ack/expiry.

- Fast: no offline replay guarantee
- Caps: max pending messages / retention via expires_at + purge
- Reconnect: re-auth → revoke check → restore subscriptions → drain inbox → dedupe → MLS epoch check (client/sidecar)
- Offline storage is ciphertext only
