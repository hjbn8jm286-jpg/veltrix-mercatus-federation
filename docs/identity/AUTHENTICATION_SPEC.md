# AUTHENTICATION_SPEC

Current auth flow:
1. `POST /v1/identity/register`
2. `POST /v1/identity/challenge`
3. client signs challenge with private key
4. `POST /v1/identity/verify`
5. server validates signature and issues opaque session token
6. subsequent API calls use `Authorization: Bearer <session>`

Legacy dev bearer tokens still exist for Phase 1 compatibility/bootstrap, but Identity endpoints requiring an actor use identity sessions.
