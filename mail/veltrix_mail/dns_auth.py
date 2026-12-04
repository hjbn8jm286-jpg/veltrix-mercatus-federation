"""Isolated Local DNS/MX Registry + SPF (pyspf) + DKIM (dkimpy RSA/Ed25519) + DMARC + authres + Per-Domain TLS."""
from __future__ import annotations

import base64
import ipaddress
import json
import os
import re
import ssl
import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import authres
import dkim
import dns.rdatatype
import dns.rdata
import nacl.signing
import spf
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from .errors import NotFound, SecurityError, ValidationError
from .security import normalize_domain
from .store import MailStore, new_id, utc_now

_SPF_LOCK = threading.Lock()


class SharedDnsHub:
    """Optional process-local shared DNS registry connecting multiple isolated mail servers in tests.
    Never queries or mutates public DNS.
    """

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._records: dict[tuple[str, str], list[dict[str, Any]]] = {}
        self._ca_files: list[str] = []

    def register_ca(self, ca_path: str | Path) -> None:
        p = str(ca_path)
        with self._lock:
            if p not in self._ca_files:
                self._ca_files.append(p)

    def trusted_ca_files(self) -> list[str]:
        with self._lock:
            return list(self._ca_files)

    def publish(self, qname: str, rtype: str, values: list[dict[str, Any]]) -> None:
        key = (qname.lower().rstrip("."), rtype.upper())
        with self._lock:
            self._records[key] = list(values)

    def delete(self, qname: str, rtype: str) -> None:
        key = (qname.lower().rstrip("."), rtype.upper())
        with self._lock:
            self._records.pop(key, None)

    def query(self, qname: str, rtype: str) -> list[dict[str, Any]]:
        key = (qname.lower().rstrip("."), rtype.upper())
        with self._lock:
            return list(self._records.get(key, []))


def _org_domain(domain: str) -> str:
    """Simple organizational domain helper for .test & standard domains (last 2 or 3 labels for veltrix.test)."""
    parts = normalize_domain(domain).split(".")
    if len(parts) >= 3 and parts[-2:] == ["veltrix", "test"]:
        return ".".join(parts[-3:])
    if len(parts) >= 2:
        return ".".join(parts[-2:])
    return domain


class LocalDnsRegistry:
    """Local-only DNS/MX/SPF/DKIM/DMARC registry backed by SQLite + optional SharedDnsHub."""

    def __init__(self, store: MailStore, *, shared_hub: SharedDnsHub | None = None):
        self.store = store
        self.shared_hub = shared_hub

    def upsert_record(
        self,
        qname: str,
        rtype: str,
        rdata: Any,
        *,
        priority: int = 10,
        ttl: int = 300,
    ) -> None:
        qn = qname.lower().rstrip(".")
        rt = rtype.upper()
        # Validate via dnspython rdata parser where standard record syntax applies
        if rt == "TXT" and isinstance(rdata, str):
            import dns.rdtypes.ANY.TXT

            chunks = [rdata[i : i + 200].encode("utf-8") for i in range(0, len(rdata), 200)] or [b""]
            dns.rdtypes.ANY.TXT.TXT(dns.rdataclass.IN, dns.rdatatype.TXT, chunks)
        elif rt == "A" and isinstance(rdata, str):
            dns.rdata.from_text(dns.rdataclass.IN, dns.rdatatype.A, rdata)
        elif rt == "AAAA" and isinstance(rdata, str):
            dns.rdata.from_text(dns.rdataclass.IN, dns.rdatatype.AAAA, rdata)

        now = utc_now()
        with self.store.tx() as conn:
            conn.execute(
                "DELETE FROM dns_records WHERE qname=? AND rtype=? AND priority=?",
                (qn, rt, int(priority)),
            )
            conn.execute(
                "INSERT INTO dns_records(record_id, qname, rtype, rdata_json, priority, ttl, isolated_zone, updated_at) "
                "VALUES (?,?,?,?,?,?,1,?)",
                (new_id("dns-"), qn, rt, MailStore.dumps(rdata), int(priority), int(ttl), now),
            )
        if self.shared_hub is not None:
            rows = self.query_raw(qn, rt, include_hub=False)
            self.shared_hub.publish(qn, rt, rows)

    def replace_records(self, qname: str, rtype: str, entries: list[tuple[Any, int]]) -> None:
        qn = qname.lower().rstrip(".")
        rt = rtype.upper()
        now = utc_now()
        with self.store.tx() as conn:
            conn.execute("DELETE FROM dns_records WHERE qname=? AND rtype=?", (qn, rt))
            for rdata, prio in entries:
                conn.execute(
                    "INSERT INTO dns_records(record_id, qname, rtype, rdata_json, priority, ttl, isolated_zone, updated_at) "
                    "VALUES (?,?,?,?,?,300,1,?)",
                    (new_id("dns-"), qn, rt, MailStore.dumps(rdata), int(prio), now),
                )
        if self.shared_hub is not None:
            rows = self.query_raw(qn, rt, include_hub=False)
            self.shared_hub.publish(qn, rt, rows)

    def delete_records(self, qname: str, rtype: str) -> None:
        qn = qname.lower().rstrip(".")
        rt = rtype.upper()
        self.store.execute("DELETE FROM dns_records WHERE qname=? AND rtype=?", (qn, rt))
        if self.shared_hub is not None:
            self.shared_hub.delete(qn, rt)

    def query_raw(self, qname: str, rtype: str, *, include_hub: bool = True) -> list[dict[str, Any]]:
        qn = qname.lower().rstrip(".")
        rt = rtype.upper()
        rows = self.store.fetchall(
            "SELECT rdata_json, priority, ttl FROM dns_records WHERE qname=? AND rtype=? ORDER BY priority ASC",
            (qn, rt),
        )
        out = [
            {"rdata": json.loads(r["rdata_json"]), "priority": int(r["priority"]), "ttl": int(r["ttl"])}
            for r in rows
        ]
        if not out and include_hub and self.shared_hub is not None:
            out = self.shared_hub.query(qn, rt)
        return out

    def query_mx(self, domain: str) -> list[dict[str, Any]]:
        return self.query_raw(normalize_domain(domain), "MX")

    def query_txt(self, qname: str) -> list[str]:
        rows = self.query_raw(qname, "TXT")
        out: list[str] = []
        for r in rows:
            val = r["rdata"]
            if isinstance(val, str):
                out.append(val)
            elif isinstance(val, dict) and "txt" in val:
                out.append(str(val["txt"]))
        return out

    def dkim_dnsfunc(self, qname: bytes | str, timeout: int = 5) -> bytes | None:
        name = qname.decode("ascii", errors="ignore") if isinstance(qname, bytes) else str(qname)
        txts = self.query_txt(name)
        for t in txts:
            if "DKIM1" in t or "p=" in t:
                return t.encode("utf-8")
        return txts[0].encode("utf-8") if txts else None

    def spf_dnslookup(self, name: str, qtype: str, tcpfallback: bool = True, timeout: int = 20) -> list[Any]:
        qn = str(name).lower().rstrip(".")
        qt = str(qtype).upper()
        res: list[Any] = []
        if qt in ("A", "AAAA"):
            for r in self.query_raw(qn, qt):
                rd = r["rdata"]
                addr = rd.get("ip") if isinstance(rd, dict) else str(rd)
                res.append(((name, qt), addr))
        elif qt == "MX":
            for r in self.query_raw(qn, "MX"):
                rd = r["rdata"]
                host = rd.get("host") if isinstance(rd, dict) else str(rd)
                res.append(((name, "MX"), (int(r["priority"]), host)))
        elif qt in ("TXT", "SPF"):
            for t in self.query_txt(qn):
                # pyspf expects list of byte chunks for TXT strings
                chunks = [t[i : i + 255].encode("utf-8") for i in range(0, len(t), 255)] or [b""]
                res.append(((name, qt), chunks))
        return res


class DomainTlsManager:
    """Generates RFC 5280 strict local CA + per-domain TLS leaf certs + SNI SSLContext."""

    def __init__(self, secure_dir: Path):
        self.tls_dir = secure_dir / "tls"
        self.tls_dir.mkdir(parents=True, exist_ok=True)
        self.ca_key_path = self.tls_dir / "ca.key.pem"
        self.ca_crt_path = self.tls_dir / "ca.crt.pem"
        self._lock = threading.RLock()
        self._domain_contexts: dict[str, ssl.SSLContext] = {}
        self._ensure_ca()

    def _ensure_ca(self) -> None:
        if self.ca_key_path.exists() and self.ca_crt_path.exists():
            return
        key = ec.generate_private_key(ec.SECP256R1())
        now = datetime.now(timezone.utc)
        subject = issuer = x509.Name(
            [
                x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Veltrix Federation Mail"),
                x509.NameAttribute(NameOID.COMMON_NAME, "Veltrix Mail Local Root CA"),
            ]
        )
        ski = x509.SubjectKeyIdentifier.from_public_key(key.public_key())
        cert = (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(issuer)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(minutes=5))
            .not_valid_after(now + timedelta(days=365))
            .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
            .add_extension(
                x509.KeyUsage(
                    digital_signature=False,
                    content_commitment=False,
                    key_encipherment=False,
                    data_encipherment=False,
                    key_agreement=False,
                    key_cert_sign=True,
                    crl_sign=True,
                    encipher_only=False,
                    decipher_only=False,
                ),
                critical=True,
            )
            .add_extension(ski, critical=False)
            .sign(key, hashes.SHA256())
        )
        self.ca_key_path.write_bytes(
            key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption(),
            )
        )
        os.chmod(self.ca_key_path, 0o600)
        self.ca_crt_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))

    def ensure_domain_cert(self, domain: str) -> tuple[Path, Path]:
        dom = normalize_domain(domain)
        crt_path = self.tls_dir / f"{dom}.crt.pem"
        key_path = self.tls_dir / f"{dom}.key.pem"
        if crt_path.exists() and key_path.exists():
            return crt_path, key_path

        ca_key = serialization.load_pem_private_key(self.ca_key_path.read_bytes(), password=None)
        ca_crt = x509.load_pem_x509_certificate(self.ca_crt_path.read_bytes())

        leaf_key = ec.generate_private_key(ec.SECP256R1())
        now = datetime.now(timezone.utc)
        subject = x509.Name(
            [
                x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Veltrix Mail Tenant"),
                x509.NameAttribute(NameOID.COMMON_NAME, f"mail.{dom}"),
            ]
        )
        san_names: list[x509.GeneralName] = [
            x509.DNSName(dom),
            x509.DNSName(f"mail.{dom}"),
            x509.DNSName("localhost"),
            x509.IPAddress(ipaddress.ip_address("127.0.0.1")),
        ]
        ca_ski = ca_crt.extensions.get_extension_for_class(x509.SubjectKeyIdentifier).value
        cert = (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(ca_crt.subject)
            .public_key(leaf_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(minutes=5))
            .not_valid_after(now + timedelta(days=180))
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(
                x509.KeyUsage(
                    digital_signature=True,
                    content_commitment=False,
                    key_encipherment=True,
                    data_encipherment=False,
                    key_agreement=False,
                    key_cert_sign=False,
                    crl_sign=False,
                    encipher_only=False,
                    decipher_only=False,
                ),
                critical=True,
            )
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
            .add_extension(x509.SubjectAlternativeName(san_names), critical=False)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(leaf_key.public_key()), critical=False)
            .add_extension(
                x509.AuthorityKeyIdentifier.from_issuer_subject_key_identifier(ca_ski),
                critical=False,
            )
            .sign(ca_key, hashes.SHA256())
        )
        key_path.write_bytes(
            leaf_key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption(),
            )
        )
        os.chmod(key_path, 0o600)
        crt_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
        return crt_path, key_path

    def _build_ctx(self, crt_path: Path, key_path: Path) -> ssl.SSLContext:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        if getattr(ssl, "HAS_TLSv1_3", False):
            ctx.minimum_version = ssl.TLSVersion.TLSv1_2
            ctx.maximum_version = ssl.TLSVersion.TLSv1_3
        ctx.load_cert_chain(certfile=str(crt_path), keyfile=str(key_path))
        return ctx

    def register_domain_context(self, domain: str) -> ssl.SSLContext:
        dom = normalize_domain(domain)
        crt, key = self.ensure_domain_cert(dom)
        ctx = self._build_ctx(crt, key)
        with self._lock:
            self._domain_contexts[dom] = ctx
            self._domain_contexts[f"mail.{dom}"] = ctx
        return ctx

    def server_ssl_context(self, default_domain: str = "localhost.veltrix.test") -> ssl.SSLContext:
        crt, key = self.ensure_domain_cert(default_domain)
        master = self._build_ctx(crt, key)

        def _sni_cb(sock: ssl.SSLSocket, server_name: str | None, _orig_ctx: ssl.SSLContext) -> None:
            if not server_name:
                return
            sn = server_name.lower().rstrip(".")
            with self._lock:
                target = self._domain_contexts.get(sn)
                if target is None and sn.startswith("mail."):
                    target = self._domain_contexts.get(sn[5:])
            if target is not None:
                sock.context = target

        master.sni_callback = _sni_cb
        return master


class EmailAuthService:
    """DKIM signing/verification (dkimpy), SPF verification (pyspf), DMARC evaluation & authres."""

    def __init__(
        self,
        store: MailStore,
        dns_reg: LocalDnsRegistry,
        *,
        secure_dir: Path,
        hostname: str = "mail.veltrix.test",
    ):
        self.store = store
        self.dns = dns_reg
        self.dkim_dir = secure_dir / "dkim"
        self.dkim_dir.mkdir(parents=True, exist_ok=True)
        self.hostname = hostname

    def create_dkim_key(
        self,
        domain: str,
        *,
        selector: str = "v1",
        algorithm: str = "rsa-sha256",
    ) -> dict[str, Any]:
        dom = normalize_domain(domain)
        sel = re.sub(r"[^a-z0-9_-]", "", selector.lower())
        if not sel:
            raise ValidationError("invalid DKIM selector", selector=selector)
        alg = algorithm.lower()
        if alg not in ("rsa-sha256", "ed25519-sha256"):
            raise ValidationError("unsupported DKIM algorithm", algorithm=algorithm)

        key_id = new_id("dkim-")
        key_path = self.dkim_dir / f"{dom}.{sel}.key"

        if alg == "rsa-sha256":
            priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
            priv_bytes = priv.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption(),
            )
            pub_b64 = base64.b64encode(
                priv.public_key().public_bytes(
                    serialization.Encoding.DER,
                    serialization.PublicFormat.SubjectPublicKeyInfo,
                )
            ).decode("ascii")
            txt = f"v=DKIM1; k=rsa; p={pub_b64}"
        else:
            sk = nacl.signing.SigningKey.generate()
            priv_bytes = base64.b64encode(bytes(sk))
            pub_b64 = base64.b64encode(bytes(sk.verify_key)).decode("ascii")
            txt = f"v=DKIM1; k=ed25519; p={pub_b64}"

        key_path.write_bytes(priv_bytes)
        os.chmod(key_path, 0o600)

        now = utc_now()
        with self.store.tx() as conn:
            conn.execute(
                "UPDATE dkim_keys SET status='verify_only', rotated_at=? WHERE domain_name=? AND status='active'",
                (now, dom),
            )
            conn.execute(
                "INSERT INTO dkim_keys(key_id, domain_name, selector, algorithm, public_key_b64, private_key_ref, dns_txt_value, status, created_at) "
                "VALUES (?,?,?,?,?,?,?,'active',?)",
                (key_id, dom, sel, alg, pub_b64, str(key_path), txt, now),
            )
        self.dns.upsert_record(f"{sel}._domainkey.{dom}", "TXT", txt)
        return {
            "key_id": key_id,
            "domain_name": dom,
            "selector": sel,
            "algorithm": alg,
            "public_key_b64": pub_b64,
            "dns_name": f"{sel}._domainkey.{dom}",
            "dns_txt_value": txt,
            "status": "active",
        }

    def rotate_dkim_key(
        self,
        domain: str,
        *,
        new_selector: str,
        algorithm: str = "ed25519-sha256",
        revoke_old: bool = False,
    ) -> dict[str, Any]:
        dom = normalize_domain(domain)
        old_rows = self.store.fetchall(
            "SELECT * FROM dkim_keys WHERE domain_name=? AND status IN ('active','verify_only')",
            (dom,),
        )
        created = self.create_dkim_key(dom, selector=new_selector, algorithm=algorithm)
        if revoke_old:
            now = utc_now()
            for row in old_rows:
                self.store.execute(
                    "UPDATE dkim_keys SET status='revoked', rotated_at=? WHERE key_id=?",
                    (now, row["key_id"]),
                )
                self.dns.delete_records(f"{row['selector']}._domainkey.{dom}", "TXT")
        return created

    def sign_message(self, domain: str, raw_bytes: bytes) -> tuple[bytes, dict[str, str]]:
        dom = normalize_domain(domain)
        row = self.store.fetchone(
            "SELECT * FROM dkim_keys WHERE domain_name=? AND status='active' ORDER BY created_at DESC LIMIT 1",
            (dom,),
        )
        if not row:
            return raw_bytes, {"signed": "false"}
        key_bytes = Path(row["private_key_ref"]).read_bytes()
        sig_hdr = dkim.sign(
            raw_bytes,
            row["selector"].encode("ascii"),
            dom.encode("ascii"),
            key_bytes,
            signature_algorithm=row["algorithm"].encode("ascii"),
            include_headers=[b"From", b"To", b"Cc", b"Subject", b"Date", b"Message-ID"],
        )
        return sig_hdr + raw_bytes, {
            "signed": "true",
            "selector": row["selector"],
            "algorithm": row["algorithm"],
            "domain": dom,
        }

    def verify_spf(self, *, peer_ip: str, envelope_from: str, helo_host: str) -> dict[str, Any]:
        if not envelope_from or "@" not in envelope_from:
            return {"result": "none", "explanation": "empty envelope sender", "domain": ""}
        env_dom = envelope_from.rsplit("@", 1)[1].lower()
        with _SPF_LOCK:
            orig_lookup = spf.DNSLookup
            spf.DNSLookup = self.dns.spf_dnslookup
            try:
                res_code, explanation = spf.check2(
                    i=peer_ip or "127.0.0.1",
                    s=envelope_from,
                    h=helo_host or env_dom,
                    receiver=self.hostname,
                )
            finally:
                spf.DNSLookup = orig_lookup
        return {"result": str(res_code).lower(), "explanation": str(explanation), "domain": env_dom}

    def verify_dkim(self, raw_bytes: bytes) -> dict[str, Any]:
        # Extract d= and s= from DKIM-Signature if present
        m_header = re.search(rb"(?im)^DKIM-Signature:[^\r\n]*(?:\r?\n[ \t]+[^\r\n]*)*", raw_bytes)
        if not m_header:
            return {"result": "none", "domain": "", "selector": "", "algorithm": ""}
        hdr_text = re.sub(rb"\r?\n[ \t]+", b" ", m_header.group(0)).decode("utf-8", errors="replace")
        d_m = re.search(r"\bd=([A-Za-z0-9._-]+)", hdr_text)
        s_m = re.search(r"\bs=([A-Za-z0-9._-]+)", hdr_text)
        a_m = re.search(r"\ba=([A-Za-z0-9_-]+)", hdr_text)
        dkim_dom = d_m.group(1).lower() if d_m else ""
        dkim_sel = s_m.group(1).lower() if s_m else ""
        dkim_alg = a_m.group(1).lower() if a_m else ""
        try:
            ok = bool(dkim.verify(raw_bytes, dnsfunc=self.dns.dkim_dnsfunc))
            result = "pass" if ok else "fail"
        except Exception as exc:
            return {
                "result": "fail",
                "domain": dkim_dom,
                "selector": dkim_sel,
                "algorithm": dkim_alg,
                "error": str(exc),
            }
        return {
            "result": result,
            "domain": dkim_dom,
            "selector": dkim_sel,
            "algorithm": dkim_alg,
        }

    def evaluate_dmarc(
        self,
        *,
        header_from_domain: str,
        spf_res: dict[str, Any],
        dkim_res: dict[str, Any],
    ) -> dict[str, Any]:
        dom = normalize_domain(header_from_domain)
        txts = self.dns.query_txt(f"_dmarc.{dom}")
        if not txts:
            org = _org_domain(dom)
            if org != dom:
                txts = self.dns.query_txt(f"_dmarc.{org}")
        dmarc_rec = next((t for t in txts if t.lower().startswith("v=dmarc1")), "")
        if not dmarc_rec:
            return {"result": "none", "policy": "none", "adkim": "r", "aspf": "r"}

        tags: dict[str, str] = {}
        for part in dmarc_rec.split(";"):
            if "=" in part:
                k, v = part.split("=", 1)
                tags[k.strip().lower()] = v.strip().lower()

        policy = tags.get("sp") if (_org_domain(dom) != dom and "sp" in tags) else tags.get("p", "none")
        if policy not in ("none", "quarantine", "reject"):
            policy = "none"
        adkim = tags.get("adkim", "r")
        aspf = tags.get("aspf", "r")

        def _aligned(mode: str, auth_dom: str) -> bool:
            if not auth_dom:
                return False
            ad = auth_dom.lower().rstrip(".")
            if mode == "s":
                return ad == dom
            return _org_domain(ad) == _org_domain(dom)

        dkim_aligned = dkim_res.get("result") == "pass" and _aligned(adkim, dkim_res.get("domain", ""))
        spf_aligned = spf_res.get("result") == "pass" and _aligned(aspf, spf_res.get("domain", ""))
        passed = dkim_aligned or spf_aligned
        return {
            "result": "pass" if passed else "fail",
            "policy": policy,
            "adkim": adkim,
            "aspf": aspf,
            "dkim_aligned": dkim_aligned,
            "spf_aligned": spf_aligned,
        }

    def authenticate_inbound(
        self,
        *,
        raw_bytes: bytes,
        peer_ip: str,
        helo_host: str,
        envelope_from: str,
        header_from: str,
    ) -> dict[str, Any]:
        header_dom = header_from.rsplit("@", 1)[1].lower()
        spf_res = self.verify_spf(peer_ip=peer_ip, envelope_from=envelope_from, helo_host=helo_host)
        dkim_res = self.verify_dkim(raw_bytes)
        dmarc_res = self.evaluate_dmarc(
            header_from_domain=header_dom,
            spf_res=spf_res,
            dkim_res=dkim_res,
        )
        results: list[Any] = [
            authres.SPFAuthenticationResult(
                result=spf_res["result"],
                smtp_mailfrom=envelope_from or None,
                smtp_helo=helo_host or None,
            ),
            authres.DKIMAuthenticationResult(
                result=dkim_res["result"],
                header_d=dkim_res.get("domain") or None,
                header_s=dkim_res.get("selector") or None,
            ),
            authres.AuthenticationResult(
                method="dmarc",
                result=dmarc_res["result"],
                properties=[
                    authres.AuthenticationResultProperty(
                        type="header", name="from", value=header_dom
                    )
                ],
            ),
        ]
        ar_hdr = str(authres.AuthenticationResultsHeader(authserv_id=self.hostname, results=results))
        return {
            "spf": spf_res,
            "dkim": dkim_res,
            "dmarc": dmarc_res,
            "authentication_results_header": ar_hdr,
        }
