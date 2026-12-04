# DEVICE_IDENTITY

DEVICE identities require:
- `controller_id`
- metadata.platform
- metadata.device_label
- metadata.attestation_status (`unverified|pending|attested|failed|revoked`, default unverified)
- optional metadata.hardware_fingerprint_hint

Trust basis recorded as cryptographic identity, not network address.

Supported:
- independent identity_id + Ed25519 key
- challenge-response activation
- lifecycle, memberships, credentials

Phase 2 implements the identity model/API only — not full platform deployments.
