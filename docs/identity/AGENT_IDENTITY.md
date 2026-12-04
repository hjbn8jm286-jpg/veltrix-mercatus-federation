# AGENT_IDENTITY

AGENT identities are first-class `identity_type=AGENT` records.

Required at registration:
- `controller_id` (human/org controller)
- metadata.capabilities (non-empty string list)
- metadata.allowed_operations
- metadata.allowed_resources
- metadata.budget_limits (non-empty numeric map)
- metadata.allow_redelegation (bool, default false)

Optional:
- metadata.expires_at
- metadata.credential_ttl_s
- metadata.platform_adapters (reserved names only; `live_platform_federation` is forced false)

Also supported:
- independent identity IDs, Ed25519 keys/sessions
- memberships and credentials
- metadata updates via `/v1/identity/{id}/metadata` after activation

Not claimed in 0.1.0:
- live Codex/Cursor/Claude platform onboarding
- enforced runtime budget meters outside stored metadata
