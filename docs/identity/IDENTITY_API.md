# IDENTITY_API

Implemented routes:
- POST `/v1/identity/register`
- POST `/v1/identity/challenge`
- POST `/v1/identity/verify`
- GET `/v1/identity/{id}`
- GET `/v1/identity/{id}/keys`
- POST `/v1/identity/{id}/keys/rotate`
- POST `/v1/identity/{id}/keys/revoke`
- POST `/v1/identity/{id}/suspend`
- POST `/v1/identity/{id}/reactivate`
- POST `/v1/identity/{id}/revoke`
- POST/GET `/v1/identity/{id}/memberships`
- POST `/v1/identity/{id}/memberships/leave`
- POST `/v1/identity/{id}/migration/plan`
- POST `/v1/identity/{id}/migration/execute`
- POST `/v1/identity/credentials/issue`
- POST `/v1/identity/credentials/verify`
- POST `/v1/identity/credentials/revoke`
- GET `/v1/identity/{id}/audit`

## Added in this pass

- `POST /v1/identity/register` accepts `metadata` (required shape for AGENT/DEVICE)
- `POST /v1/identity/{id}/metadata`
- `POST /v1/identity/legacy/migrate`
- `GET /v1/identity/legacy/links`
- `POST /v1/identity/{id}/legacy/remap-genesis`
