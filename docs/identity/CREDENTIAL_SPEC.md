# CREDENTIAL_SPEC

Supported credential mechanics in 0.1.0:
- issuer_id
- subject_id
- audience
- credential_type
- claims
- issued_at / expires_at
- status
- signature

Implemented verification:
- issuer active key lookup
- payload canonicalization
- signature verification
- status / expiry enforcement

Important: valid signature does not bypass Genesis authorization.
