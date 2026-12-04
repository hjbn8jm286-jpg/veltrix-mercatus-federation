# IDENTITY_SPEC_0.1

Implemented in 0.1.0:
- five identity types: HUMAN / AGENT / DEVICE / ORGANIZATION / SERVICE
- permanent `identity_id`
- Ed25519 public keys with `key_id`
- challenge-response activation
- session issuance after proof-of-possession
- key rotation/revocation
- independent domain memberships
- signed credentials + revocation
- identity migration planning (plan only)

Deliberately deferred:
- execution of full cross-server migration
- Vault custody
- X25519/HPKE/MLS
