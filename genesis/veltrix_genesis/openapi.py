"""Minimal OpenAPI 3 document for Genesis API."""

OPENAPI = {
    "openapi": "3.0.3",
    "info": {
        "title": "Veltrix Federation Genesis API",
        "version": "0.1.0",
        "description": "Phase 1 recursive autonomous domain system. Localhost + bearer auth.",
    },
    "servers": [{"url": "http://127.0.0.1:8787"}],
    "components": {
        "securitySchemes": {
            "bearerAuth": {"type": "http", "scheme": "bearer"},
        }
    },
    "security": [{"bearerAuth": []}],
    "paths": {
        "/v1/genesis/roots": {
            "post": {
                "summary": "Create root domain",
                "responses": {"200": {"description": "created"}},
            }
        },
        "/v1/genesis/domains": {
            "post": {"summary": "Create child domain"},
            "get": {"summary": "List visible domains"},
        },
        "/v1/genesis/domains/{id}": {
            "get": {"summary": "Inspect domain"},
            "patch": {"summary": "Update domain"},
        },
        "/v1/genesis/domains/{id}/children": {"get": {"summary": "List children"}},
        "/v1/genesis/domains/{id}/tree": {"get": {"summary": "Domain tree"}},
        "/v1/genesis/domains/{id}/delegate": {"post": {"summary": "Grant delegation"}},
        "/v1/genesis/domains/{id}/revoke": {"post": {"summary": "Revoke delegation"}},
        "/v1/genesis/domains/{id}/charter": {
            "get": {"summary": "Get charter"},
            "put": {"summary": "Put charter"},
        },
        "/v1/genesis/domains/{id}/suspend": {"post": {"summary": "Suspend"}},
        "/v1/genesis/domains/{id}/reactivate": {"post": {"summary": "Reactivate"}},
        "/v1/genesis/domains/{id}/archive": {"post": {"summary": "Archive"}},
        "/v1/genesis/domains/{id}/export": {"post": {"summary": "Export config"}},
        "/v1/genesis/domains/{id}/migration/plan": {"post": {"summary": "Migration plan"}},
        "/v1/genesis/domains/{id}/fork": {"post": {"summary": "Fork domain"}},
        "/v1/genesis/domains/{id}/audit": {"get": {"summary": "Audit events"}},
        "/v1/genesis/openapi.json": {"get": {"summary": "This document"}},
    },
}
