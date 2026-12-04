"""Veltrix Federation Genesis 0.1.0 — recursive autonomous domains."""

__version__ = "0.1.0"
__phase__ = 1
SCHEMA_VERSION = "1.0.0"

PERMISSIONS = (
    "domain.create",
    "domain.read",
    "domain.update",
    "domain.delegate",
    "domain.suspend",
    "domain.reactivate",
    "domain.archive",
    "domain.export",
    "domain.migrate",
    "domain.delete",
    "domain.fork",
    "policy.manage",
    "quota.manage",
    "administrator.manage",
)

SOVEREIGNTY_LEVELS = ("managed", "autonomous", "sovereign", "independent")
LIFECYCLE_STATES = (
    "pending",
    "active",
    "suspended",
    "migrating",
    "archived",
    "deleted",
)

RESERVED_LABELS = frozenset(
    {
        "www",
        "mail",
        "smtp",
        "imap",
        "ftp",
        "api",
        "admin",
        "root",
        "localhost",
        "local",
        "test",
        "example",
        "invalid",
        "onion",
        "veltrix-system",
    }
)
