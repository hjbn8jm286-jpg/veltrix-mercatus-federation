"""Federation Transport 0.1 — HTTPS/HTTP JSON over http.client with SSRF validation. TLS protects transport != E2E."""
from __future__ import annotations

import http.client
import ipaddress
import json
import os
import socket
import ssl
from typing import Any
from urllib.parse import urlparse

from .errors import TransportError

_BLOCKED_METADATA_HOSTS = frozenset({
    "169.254.169.254",
    "metadata.google.internal",
    "metadata.azure.com",
    "100.100.100.200",
    "fd00:ec2::254",
})


class FederationTransport:
    def __init__(
        self,
        *,
        timeout: float = 10.0,
        verify_tls: bool = False,
        ca_file: str | None = None,
        allow_private_endpoints: bool = True,
        allowed_hosts: set[str] | frozenset[str] | None = None,
    ):
        # Enable CA-verified TLS 1.3 whenever ca_file (or VF_TLS_CA) is provided.
        self.timeout = timeout
        self.ca_file = ca_file or os.environ.get("VF_TLS_CA") or None
        self.verify_tls = bool(verify_tls or self.ca_file)
        self.allow_private_endpoints = bool(allow_private_endpoints)
        self.allowed_hosts = frozenset(h.lower() for h in allowed_hosts) if allowed_hosts is not None else None

    def _ssl_context(self) -> ssl.SSLContext:
        if self.verify_tls:
            ctx = ssl.create_default_context(cafile=self.ca_file)
            if getattr(ssl, "HAS_TLSv1_3", False):
                ctx.minimum_version = ssl.TLSVersion.TLSv1_3
            else:
                ctx.minimum_version = ssl.TLSVersion.TLSv1_2
            return ctx
        return ssl._create_unverified_context()

    def _validate_target(self, url: str) -> tuple[str, str, int, str]:
        p = urlparse(url)
        if p.scheme not in ("http", "https"):
            raise TransportError(f"unsupported transport scheme: {p.scheme!r}")
        if p.username or p.password:
            raise TransportError("credentials in URL are forbidden")
        host = (p.hostname or "").strip()
        if not host:
            raise TransportError("endpoint host required")
        lower_host = host.lower().rstrip(".")
        if lower_host in _BLOCKED_METADATA_HOSTS:
            raise TransportError(f"ssrf_blocked_host: {host}")
        if self.allowed_hosts is not None and lower_host not in self.allowed_hosts:
            raise TransportError(f"host not in allowlist: {host}")
        try:
            port = p.port or (443 if p.scheme == "https" else 80)
        except ValueError as e:
            raise TransportError(f"invalid port: {e}") from e
        if not (1 <= port <= 65535):
            raise TransportError(f"port out of range: {port}")

        # Validate resolved IP addresses against SSRF / link-local / metadata ranges.
        resolved_ips: list[str] = []
        try:
            ip_obj = ipaddress.ip_address(lower_host)
            resolved_ips = [str(ip_obj)]
        except ValueError:
            try:
                infos = socket.getaddrinfo(lower_host, port, type=socket.SOCK_STREAM)
            except socket.gaierror as e:
                raise TransportError(f"dns resolution failed for {host}: {e}") from e
            for info in infos:
                sockaddr = info[4]
                if sockaddr:
                    resolved_ips.append(sockaddr[0])
        if not resolved_ips:
            raise TransportError(f"no resolved addresses for {host}")
        for raw_ip in resolved_ips:
            # Strip IPv6 zone index if present
            clean_ip = raw_ip.split("%", 1)[0]
            ip = ipaddress.ip_address(clean_ip)
            if ip.is_link_local or ip.is_multicast or ip.is_unspecified:
                raise TransportError(f"ssrf_blocked_ip: {clean_ip}")
            if not self.allow_private_endpoints and (ip.is_private or ip.is_loopback or ip.is_reserved):
                raise TransportError(f"private_endpoint_not_allowed: {clean_ip}")

        path = p.path or "/"
        if p.query:
            path = f"{path}?{p.query}"
        if any(c in path for c in ("\r", "\n", "\x00")):
            raise TransportError("invalid control characters in URL path")
        return p.scheme, host, port, path

    def _request(
        self,
        method: str,
        url: str,
        body: bytes | None = None,
        headers: dict[str, str] | None = None,
    ) -> dict[str, Any]:
        scheme, host, port, path = self._validate_target(url)
        clean_headers: dict[str, str] = {"Accept": "application/json"}
        if body is not None:
            clean_headers["Content-Type"] = "application/json"
            clean_headers["Content-Length"] = str(len(body))
        for k, v in (headers or {}).items():
            if any(c in k or c in v for c in ("\r", "\n", "\x00")):
                raise TransportError("invalid control characters in header")
            clean_headers[k] = v

        conn: http.client.HTTPConnection | None = None
        try:
            if scheme == "https":
                conn = http.client.HTTPSConnection(
                    host, port, timeout=self.timeout, context=self._ssl_context()
                )
            else:
                conn = http.client.HTTPConnection(host, port, timeout=self.timeout)
            conn.request(method, path, body=body, headers=clean_headers)
            resp = conn.getresponse()
            raw_bytes = resp.read()
            raw = raw_bytes.decode("utf-8", errors="replace")
            if 300 <= resp.status < 400:
                raise TransportError(f"HTTP redirects disabled for SSRF safety (status={resp.status})")
            if resp.status >= 400:
                try:
                    payload = json.loads(raw)
                    if not isinstance(payload, dict):
                        payload = {"ok": False, "error": "http_error", "message": raw}
                except Exception:
                    payload = {"ok": False, "error": "http_error", "message": raw}
                payload["_http_status"] = resp.status
                return payload
            return json.loads(raw)
        except TransportError:
            raise
        except Exception as e:
            raise TransportError(str(e)) from e
        finally:
            if conn is not None:
                try:
                    conn.close()
                except Exception:
                    pass

    def post(self, url: str, body: dict[str, Any], headers: dict[str, str] | None = None) -> dict[str, Any]:
        data = json.dumps(body).encode("utf-8")
        return self._request("POST", url, body=data, headers=headers)

    def get(self, url: str, headers: dict[str, str] | None = None) -> dict[str, Any]:
        return self._request("GET", url, body=None, headers=headers)
