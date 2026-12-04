from __future__ import annotations

class SovereignError(Exception):
    def __init__(self, message: str, **ctx):
        super().__init__(message)
        self.message = message
        self.ctx = ctx

class NotFound(SovereignError):
    pass

class Forbidden(SovereignError):
    pass

class ValidationError(SovereignError):
    pass

class Conflict(SovereignError):
    pass

class DenyByDefault(Forbidden):
    pass
