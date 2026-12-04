"""Structured Genesis errors."""
from __future__ import annotations


class GenesisError(Exception):
    def __init__(self, code: str, message: str, http_status: int = 400, **details):
        super().__init__(message)
        self.code = code
        self.message = message
        self.http_status = http_status
        self.details = details

    def to_dict(self) -> dict:
        body = {"ok": False, "error": self.code, "message": self.message}
        if self.details:
            body["details"] = self.details
        return body


class Unauthorized(GenesisError):
    def __init__(self, message: str = "authentication required"):
        super().__init__("unauthorized", message, http_status=401)


class Forbidden(GenesisError):
    def __init__(self, message: str = "forbidden", **details):
        super().__init__("forbidden", message, http_status=403, **details)


class NotFound(GenesisError):
    def __init__(self, message: str = "not found", **details):
        super().__init__("not_found", message, http_status=404, **details)


class Conflict(GenesisError):
    def __init__(self, message: str = "conflict", **details):
        super().__init__("conflict", message, http_status=409, **details)


class ValidationError(GenesisError):
    def __init__(self, message: str = "validation failed", **details):
        super().__init__("validation_error", message, http_status=422, **details)
