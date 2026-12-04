"""Genesis Namespace Manager — logical DNS only (no public registration)."""
from __future__ import annotations

import re

from . import RESERVED_LABELS
from .errors import ValidationError

_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")


def normalize_label(label: str) -> str:
    label = (label or "").strip().lower()
    if not label:
        raise ValidationError("domain_label required")
    if len(label) > 63:
        raise ValidationError("domain_label exceeds 63 characters", label=label)
    if not _LABEL_RE.match(label):
        raise ValidationError("illegal domain_label", label=label)
    if label in RESERVED_LABELS:
        raise ValidationError("reserved domain_label", label=label)
    if label.startswith("xn--"):
        raise ValidationError("punycode labels not accepted in Phase 1", label=label)
    return label


def compose_full_name(label: str, parent_full: str | None) -> str:
    label = normalize_label(label)
    if parent_full:
        full = f"{label}.{parent_full}"
    else:
        full = label
    if len(full) > 253:
        raise ValidationError("full_domain_name exceeds 253 characters", name=full)
    parts = full.split(".")
    if any(len(p) > 63 for p in parts):
        raise ValidationError("label too long in full name", name=full)
    return full


def default_root_suffix() -> str:
    return "veltrix.test"
