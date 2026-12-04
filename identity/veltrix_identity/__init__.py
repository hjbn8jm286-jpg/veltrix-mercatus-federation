"""Veltrix Federation Identity 0.1.0 — cryptographic identities."""

__version__ = "0.1.0"
SCHEMA_VERSION = "1.0.0"
PROTOCOL_VERSION = "vf-identity/1"

IDENTITY_TYPES = ("HUMAN", "AGENT", "DEVICE", "ORGANIZATION", "SERVICE")
LIFECYCLE_STATES = ("pending", "active", "suspended", "compromised", "revoked", "archived")
KEY_PURPOSES = ("authentication", "assertion", "credential_issuing")
KEY_STATUSES = ("active", "rotating", "revoked", "expired")
MEMBERSHIP_STATUSES = ("pending", "active", "suspended", "revoked", "expired")
CREDENTIAL_STATUSES = ("active", "revoked", "expired")
SUPPORTED_ALGORITHMS = ("Ed25519",)
