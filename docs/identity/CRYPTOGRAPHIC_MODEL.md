# CRYPTOGRAPHIC_MODEL

Algorithms:
- Ed25519 for signatures
- OS randomness via `cryptography`
- SHA-256 for fingerprints

Rules:
- all signed payloads include `protocol = vf-identity/1`
- challenge payload binds identity, key, service, purpose, expiry, challenge_id
- credential payload binds issuer, subject, audience, type, claims, times
- Ed25519 is not reused as message encryption
