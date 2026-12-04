"""Veltrix Federation Vault 0.1.0."""

__version__ = "0.1.0"
SCHEMA_VERSION = "1.0.0"
PROTOCOL_VERSION = "vf-vault/0.1"

KEY_TYPES = (
    "identity_signing",
    "identity_encryption",
    "device_encryption",
    "agent_encryption",
    "domain_signing",
    "domain_storage",
    "session",
    "group",
    "recovery",
)

KEY_STATUSES = ("pending", "active", "rotated", "revoked", "expired", "compromised")
GOVERNANCE_MODES = ("personal", "managed", "enterprise", "sovereign")
ENCRYPTION_SUITES = (
    "HPKE_X25519_HKDF_SHA256_CHACHA20POLY1305",
    "HPKE_X25519_HKDF_SHA256_AES256GCM",
    "MLS_128_DHKEMX25519_CHACHA20POLY1305_SHA256_Ed25519",
)
