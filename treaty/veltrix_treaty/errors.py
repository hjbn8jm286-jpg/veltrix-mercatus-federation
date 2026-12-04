from __future__ import annotations
class TreatyError(Exception):
    def __init__(self, message: str, **ctx):
        super().__init__(message); self.message=message; self.ctx=ctx
class NotFound(TreatyError): pass
class Forbidden(TreatyError): pass
class ValidationError(TreatyError): pass
class Conflict(TreatyError): pass
class TransportError(TreatyError): pass
