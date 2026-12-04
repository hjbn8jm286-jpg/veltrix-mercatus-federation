"""Typed exceptions for V-Mail Global Mail."""
from __future__ import annotations

from typing import Any


class MailError(Exception):
    def __init__(self, error: str, message: str, *, http_status: int = 400, **detail: Any):
        super().__init__(message)
        self.error = error
        self.message = message
        self.http_status = http_status
        self.detail = detail

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {"ok": False, "error": self.error, "message": self.message}
        if self.detail:
            out["details"] = self.detail
        return out


class ValidationError(MailError):
    def __init__(self, message: str, **detail: Any):
        super().__init__("validation_error", message, http_status=400, **detail)


class Unauthorized(MailError):
    def __init__(self, message: str, **detail: Any):
        super().__init__("unauthorized", message, http_status=401, **detail)


class Forbidden(MailError):
    def __init__(self, message: str, **detail: Any):
        super().__init__("forbidden", message, http_status=403, **detail)


class NotFound(MailError):
    def __init__(self, message: str, **detail: Any):
        super().__init__("not_found", message, http_status=404, **detail)


class Conflict(MailError):
    def __init__(self, message: str, **detail: Any):
        super().__init__("conflict", message, http_status=409, **detail)


class RateLimitError(MailError):
    def __init__(self, message: str, **detail: Any):
        super().__init__("rate_limit_exceeded", message, http_status=429, **detail)


class SecurityError(MailError):
    def __init__(self, message: str, **detail: Any):
        super().__init__("security_violation", message, http_status=403, **detail)


class UnavailableError(MailError):
    def __init__(self, message: str, *, errno: str = "E_NOSYS", **detail: Any):
        super().__init__("unavailable", message, http_status=501, errno=errno, **detail)
