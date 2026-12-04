"""Veltrix Mail (V-Mail Global Mail) — Phase 7 Standard Email + Federation Dual-System Core."""
from __future__ import annotations

__version__ = "0.1.0"
__protocol_jmap__ = "rfc8620/rfc8621"
__protocol_imap__ = "rfc3501/rfc2177/rfc4315"
__protocol_smtp__ = "rfc5321/rfc4954/rfc3207"

# Explicit, non-misleading security levels across V-Mail & VOS UI/API
SEC_LOCAL = "LOCAL"
SEC_STANDARD_CLEAR = "STANDARD CLEAR"
SEC_STANDARD_TLS = "STANDARD TLS"
SEC_FEDERATION_HPKE_E2EE = "FEDERATION HPKE E2EE"
SEC_FEDERATION_MLS_E2EE = "FEDERATION MLS E2EE"  # UNAVAILABLE (E_NOSYS) on VOS EL0

ALL_SECURITY_LEVELS = (
    SEC_LOCAL,
    SEC_STANDARD_CLEAR,
    SEC_STANDARD_TLS,
    SEC_FEDERATION_HPKE_E2EE,
    SEC_FEDERATION_MLS_E2EE,
)

# Standard mailbox roles & names
DEFAULT_MAILBOXES = (
    ("INBOX", "inbox"),
    ("Sent", "sent"),
    ("Drafts", "drafts"),
    ("Trash", "trash"),
    ("Junk", "junk"),
    ("Archive", "archive"),
)

ROUTING_POLICIES = (
    "auto",
    "federation_preferred",
    "federation_required",
    "standard_only",
)
