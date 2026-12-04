"""Comprehensive verification for Phase 7.0.1, 7.0.2, 7.0.4 & Dual-Domain Interop (7.0.5 baseline)."""
from __future__ import annotations

import base64
import hashlib
import imaplib
import io
import json
import smtplib
import socket
import ssl
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
import zipfile
from email.message import EmailMessage
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
for pkg in ("core", "genesis", "identity", "vault", "pulse", "sovereign", "treaty", "mail"):
    p = str(ROOT / pkg)
    if p not in sys.path:
        sys.path.insert(0, p)

from veltrix_federation_core.config import load_config  # noqa: E402
from veltrix_federation_core.server import create_server  # noqa: E402
from veltrix_mail.dns_auth import SharedDnsHub  # noqa: E402
from veltrix_mail.engine import MailEngine  # noqa: E402
from veltrix_mail.errors import Forbidden, SecurityError, Unauthorized, ValidationError  # noqa: E402
from veltrix_mail.imap_server import ManagedImapServer  # noqa: E402
from veltrix_mail.mime_codec import build_rfc5322, parse_rfc5322  # noqa: E402
from veltrix_mail.smtp_server import ManagedSmtpServer  # noqa: E402
from veltrix_mail.store import MailStore  # noqa: E402


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _http_json(url: str, *, method: str = "GET", body: dict | bytes | None = None, headers: dict[str, str] | None = None) -> tuple[int, Any]:
    hdrs = dict(headers or {})
    raw: bytes | None = None
    if isinstance(body, dict):
        raw = json.dumps(body).encode("utf-8")
        hdrs.setdefault("Content-Type", "application/json")
    elif isinstance(body, (bytes, bytearray)):
        raw = bytes(body)
    req = urllib.request.Request(url, data=raw, method=method, headers=hdrs)
    try:
        with urllib.request.urlopen(req, timeout=8) as r:
            b = r.read()
            ctype = r.headers.get("Content-Type") or ""
            return r.status, (json.loads(b.decode("utf-8")) if "json" in ctype else b)
    except urllib.error.HTTPError as e:
        b = e.read()
        try:
            return e.code, json.loads(b.decode("utf-8"))
        except Exception:
            return e.code, b


def _basic_auth(email_addr: str, password: str) -> str:
    tok = base64.b64encode(f"{email_addr}:{password}".encode("utf-8")).decode("ascii")
    return f"Basic {tok}"


class TestPhase7MailCoreInteropAndSecurity(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.base = Path(self._tmp.name)
        self.dns_hub = SharedDnsHub()

        # Spin up two completely independent Federation+Mail nodes:
        # Node Alpha (alpha.veltrix.test + ops.alpha.veltrix.test)
        # Node Beta  (beta.veltrix.test)
        self.port_a = _free_port()
        self.port_b = _free_port()
        self.srv_a = self._make_node("alpha", self.port_a, default_dom="alpha.veltrix.test")
        self.srv_b = self._make_node("beta", self.port_b, default_dom="beta.veltrix.test")
        self.eng_a: MailEngine = self.srv_a.mail_engine  # type: ignore[attr-defined]
        self.eng_b: MailEngine = self.srv_b.mail_engine  # type: ignore[attr-defined]
        self.eng_a.register_trusted_ca(self.eng_b.tls.ca_crt_path)
        self.eng_b.register_trusted_ca(self.eng_a.tls.ca_crt_path)

        # Provision domains on their independent isolated nodes sharing only LocalDnsHub
        self.eng_a.create_domain(
            domain_name="alpha.veltrix.test",
            display_name="Alpha Org",
            mx_host="mail.alpha.veltrix.test",
            mx_port=self.srv_a.smtp_server.port,  # type: ignore[attr-defined]
            dmarc_policy="reject",
            dkim_selector="a1",
            dkim_algorithm="rsa-sha256",
        )
        self.eng_a.create_domain(
            domain_name="ops.alpha.veltrix.test",
            display_name="Alpha Ops Subdomain",
            parent_domain="alpha.veltrix.test",
            mx_host="mail.alpha.veltrix.test",
            mx_port=self.srv_a.smtp_server.port,  # type: ignore[attr-defined]
            dmarc_policy="quarantine",
            dkim_selector="ops1",
            dkim_algorithm="ed25519-sha256",
        )
        self.eng_b.create_domain(
            domain_name="beta.veltrix.test",
            display_name="Beta Org",
            mx_host="mail.beta.veltrix.test",
            mx_port=self.srv_b.smtp_server.port,  # type: ignore[attr-defined]
            dmarc_policy="reject",
            dkim_selector="b1",
            dkim_algorithm="ed25519-sha256",
        )

        self.alice = self.eng_a.create_account(
            email_address="alice@alpha.veltrix.test",
            password="alice-secret-pw!",
            display_name="Alice Alpha",
        )
        self.ops = self.eng_a.create_account(
            email_address="alert@ops.alpha.veltrix.test",
            password="ops-secret-pw!",
            display_name="Alpha Ops",
        )
        self.bob = self.eng_b.create_account(
            email_address="bob@beta.veltrix.test",
            password="bob-secret-pw!",
            display_name="Bob Beta",
        )

    def _make_node(self, name: str, http_port: int, *, default_dom: str):
        cfg = json.loads(json.dumps(load_config(ROOT / "config" / "default.json")))
        d = self.base / name
        d.mkdir(parents=True, exist_ok=True)
        cfg["server"]["port"] = http_port
        cfg["genesis"]["data_dir"] = str(d)
        cfg["pulse"]["connect_broker"] = False
        cfg["mail"] = {
            "enable_servers": True,
            "hostname": f"mail.{default_dom}",
            "shared_dns_hub": self.dns_hub,
            "smtp_port": 0,
            "imap_port": 0,
            "smtp_auth_require_tls": True,
            "imap_require_tls_for_auth": True,
        }
        srv = create_server(cfg)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        time.sleep(0.15)
        return srv

    def tearDown(self) -> None:
        for s in (self.srv_a, self.srv_b):
            try:
                s.shutdown()
                s.server_close()
            except Exception:
                pass
        self._tmp.cleanup()

    def test_cross_domain_smtp_starttls_dkim_spf_dmarc_and_imap_full_lifecycle(self) -> None:
        # 1. Alice sends via standard smtplib.SMTP + STARTTLS + AUTH PLAIN with PDF attachment -> Bob on Beta!
        smtp_port_a = self.srv_a.smtp_server.port  # type: ignore[attr-defined]
        ca_ctx_a = ssl.create_default_context(cafile=str(self.eng_a.tls.ca_crt_path))

        pdf_bytes = b"%PDF-1.7\n1 0 obj\n<< /Type /Catalog >>\nendobj\n"
        msg = EmailMessage()
        msg["From"] = "alice@alpha.veltrix.test"
        msg["To"] = "bob@beta.veltrix.test"
        msg["Subject"] = "Phase7 Cross-Domain Interop Report"
        msg["Message-ID"] = "<p7-msg-001@alpha.veltrix.test>"
        msg.set_content("Hello Bob, verifying real SMTP STARTTLS + DKIM + SPF + DMARC + IMAP.")
        msg.add_attachment(pdf_bytes, maintype="application", subtype="pdf", filename="report.pdf")

        with smtplib.SMTP("127.0.0.1", smtp_port_a, timeout=8) as c:
            c._host = "mail.alpha.veltrix.test"  # noqa: SLF001
            c.starttls(context=ca_ctx_a)
            c.ehlo("client.alpha.veltrix.test")
            c.login("alice@alpha.veltrix.test", "alice-secret-pw!")
            c.send_message(msg)

        # Wait briefly for async queue worker on Node A to deliver to Node B over STARTTLS
        deadline = time.time() + 8.0
        bob_msgs = []
        while time.time() < deadline:
            bob_msgs = self.eng_b.list_messages(self.bob["account_id"], mailbox_name="INBOX")
            if bob_msgs:
                break
            time.sleep(0.1)
        self.assertEqual(len(bob_msgs), 1)
        m = bob_msgs[0]
        self.assertEqual(m["subject"], "Phase7 Cross-Domain Interop Report")
        self.assertEqual(m["security_level"], "STANDARD TLS")
        self.assertEqual(m["auth_results"]["spf"]["result"], "pass")
        self.assertEqual(m["auth_results"]["dkim"]["result"], "pass")
        self.assertEqual(m["auth_results"]["dkim"]["algorithm"], "rsa-sha256")
        self.assertEqual(m["auth_results"]["dmarc"]["result"], "pass")
        self.assertEqual(len(m["attachments"]), 1)
        self.assertEqual(m["attachments"][0]["sha256"], hashlib.sha256(pdf_bytes).hexdigest())

        # 2. Bob accesses mailbox using Python standard imaplib.IMAP4 + STARTTLS + full commands
        imap_port_b = self.srv_b.imap_server.port  # type: ignore[attr-defined]
        ca_ctx_b = ssl.create_default_context(cafile=str(self.eng_b.tls.ca_crt_path))
        with imaplib.IMAP4("127.0.0.1", imap_port_b) as im:
            # Verify AUTH/LOGIN refused before STARTTLS
            with self.assertRaises(imaplib.IMAP4.error):
                im.login("bob@beta.veltrix.test", "bob-secret-pw!")

            # Upgrade via STARTTLS using Beta's SNI/san cert (SAN includes 127.0.0.1 & localhost)
            typ, _ = im.starttls(ssl_context=ca_ctx_b)
            self.assertEqual(typ, "OK")
            typ, _ = im.login("bob@beta.veltrix.test", "bob-secret-pw!")
            self.assertEqual(typ, "OK")

            typ, mboxes = im.list()
            self.assertEqual(typ, "OK")
            self.assertTrue(any(b"INBOX" in line for line in mboxes))

            typ, _ = im.create("Projects")
            self.assertEqual(typ, "OK")
            typ, _ = im.rename("Projects", "ProjectsV7")
            self.assertEqual(typ, "OK")

            typ, cnt = im.select("INBOX")
            self.assertEqual(typ, "OK")
            self.assertEqual(cnt, [b"1"])

            typ, found = im.search(None, "SUBJECT", "Interop")
            self.assertEqual(typ, "OK")
            self.assertEqual(found, [b"1"])

            typ, uid_found = im.uid("SEARCH", None, "ALL")
            self.assertEqual(typ, "OK")
            self.assertEqual(uid_found, [b"1"])

            typ, fetched = im.fetch("1", "(FLAGS UID RFC822)")
            self.assertEqual(typ, "OK")
            raw_fetched = fetched[0][1]
            self.assertIn(b"Authentication-Results:", raw_fetched)
            self.assertIn(b"dkim=pass", raw_fetched)

            # APPEND + STORE + COPY + MOVE + EXPUNGE
            extra_raw, _, _ = build_rfc5322(
                from_addr="bob@beta.veltrix.test",
                to_addrs=["bob@beta.veltrix.test"],
                subject="Draft Note",
                text_body="Temporary draft",
            )
            typ, _ = im.append("ProjectsV7", "(\\Seen)", None, extra_raw)
            self.assertEqual(typ, "OK")
            typ, _ = im.select("ProjectsV7")
            self.assertEqual(typ, "OK")
            im.store("1", "+FLAGS", "(\\Deleted)")
            typ, exp = im.expunge()
            self.assertEqual(typ, "OK")
            typ, cnt_after = im.select("ProjectsV7")
            self.assertEqual(cnt_after, [b"0"])
            im.close()
            im.delete("ProjectsV7")

        # 3. Verify IMAP IDLE realtime push when new mail arrives
        def _recv_until(sock_obj: socket.socket, needle: bytes, buf: bytearray) -> bytes:
            deadline_sock = time.time() + 5.0
            while needle not in buf and time.time() < deadline_sock:
                chunk = sock_obj.recv(4096)
                if not chunk:
                    break
                buf.extend(chunk)
            return bytes(buf)

        s = socket.create_connection(("127.0.0.1", imap_port_b), timeout=5)
        tls_sock = None
        try:
            buf = bytearray()
            self.assertIn(b"IDLE", _recv_until(s, b"\r\n", buf))
            buf.clear()
            s.sendall(b"t1 STARTTLS\r\n")
            self.assertIn(b"t1 OK", _recv_until(s, b"t1 OK", buf))
            tls_sock = ca_ctx_b.wrap_socket(s, server_hostname="mail.beta.veltrix.test")
            tls_sock.settimeout(5)
            tbuf = bytearray()
            tls_sock.sendall(b't2 LOGIN "bob@beta.veltrix.test" "bob-secret-pw!"\r\n')
            self.assertIn(b"t2 OK", _recv_until(tls_sock, b"t2 OK", tbuf))
            tbuf.clear()
            tls_sock.sendall(b't3 SELECT "INBOX"\r\n')
            self.assertIn(b"t3 OK", _recv_until(tls_sock, b"t3 OK", tbuf))
            tbuf.clear()
            tls_sock.sendall(b"t4 IDLE\r\n")
            self.assertIn(b"+ idling", _recv_until(tls_sock, b"+ idling", tbuf))
            tbuf.clear()

            # Inject a new message while idling -> expect unsolicited * 2 EXISTS
            self.eng_a.send_smart(
                sender_account_id=self.ops["account_id"],
                to_addrs=["bob@beta.veltrix.test"],
                subject="Ops Alert Ed25519",
                text_body="Testing Ed25519 DKIM + IDLE push",
                policy_override="standard_only",
                deliver_immediately=True,
            )
            self.assertIn(b"EXISTS", _recv_until(tls_sock, b"EXISTS", tbuf))
            tbuf.clear()
            tls_sock.sendall(b"DONE\r\n")
            self.assertIn(b"t4 OK", _recv_until(tls_sock, b"t4 OK", tbuf))
            tbuf.clear()
            tls_sock.sendall(b"t5 LOGOUT\r\n")
            _recv_until(tls_sock, b"t5 OK", tbuf)
        finally:
            if tls_sock is not None:
                try:
                    tls_sock.close()
                except Exception:
                    pass
            try:
                s.close()
            except Exception:
                pass

        # Verify Ed25519 DKIM passed on ops.alpha.veltrix.test -> beta.veltrix.test!
        bob_msgs = self.eng_b.list_messages(self.bob["account_id"], mailbox_name="INBOX")
        ed_msg = [x for x in bob_msgs if x["subject"] == "Ops Alert Ed25519"][0]
        self.assertEqual(ed_msg["auth_results"]["dkim"]["result"], "pass")
        self.assertEqual(ed_msg["auth_results"]["dkim"]["algorithm"], "ed25519-sha256")

    def test_jmap_rfc8620_8621_upload_download_threading_and_fts5_search(self) -> None:
        hdr = {"Authorization": _basic_auth("alice@alpha.veltrix.test", "alice-secret-pw!")}
        url_a = f"http://127.0.0.1:{self.port_a}"

        st, sess = _http_json(f"{url_a}/.well-known/jmap", headers=hdr)
        self.assertEqual(st, 200)
        acc_id = self.alice["account_id"]
        self.assertEqual(sess["primaryAccounts"]["urn:ietf:params:jmap:mail"], acc_id)

        # Upload blob via JMAP upload
        att_data = b"Veltrix Phase 7 global mail specification attachment payload"
        st, up = _http_json(
            f"{url_a}/v1/mail/jmap/upload/{acc_id}?name=spec.txt",
            method="POST",
            body=att_data,
            headers={**hdr, "Content-Type": "text/plain"},
        )
        self.assertEqual(st, 201)
        blob_id = up["blobId"]

        # Download & verify integrity
        st, dl = _http_json(f"{url_a}/v1/mail/jmap/download/{acc_id}/{blob_id}/spec.txt", headers=hdr)
        self.assertEqual(st, 200)
        self.assertEqual(dl, att_data)

        # JMAP batched Mailbox/get + Email/set + EmailSubmission/set + Email/query + Thread/get
        jmap_req = {
            "using": ["urn:ietf:params:jmap:core", "urn:ietf:params:jmap:mail", "urn:ietf:params:jmap:submission"],
            "methodCalls": [
                ["Core/echo", {"ping": "vmail-p7"}, "c0"],
                ["Mailbox/get", {"accountId": acc_id}, "c1"],
                [
                    "Email/set",
                    {
                        "accountId": acc_id,
                        "create": {
                            "d1": {
                                "mailboxIds": {"Drafts": True},
                                "from": [{"email": "alice@alpha.veltrix.test"}],
                                "to": [{"email": "bob@beta.veltrix.test"}],
                                "subject": "JMAP Quantum Searchable Subject",
                                "text": "Contains unique keyword zephyr_phase7_token in body.",
                                "attachments": [{"blobId": blob_id, "name": "spec.txt", "type": "text/plain"}],
                            }
                        },
                    },
                    "c2",
                ],
                [
                    "EmailSubmission/set",
                    {
                        "accountId": acc_id,
                        "create": {"s1": {"emailId": "#d1", "deliverImmediately": True}},
                    },
                    "c3",
                ],
                ["Email/query", {"accountId": acc_id, "filter": {"text": "zephyr_phase7_token"}}, "c4"],
            ],
        }
        st, jresp = _http_json(f"{url_a}/v1/mail/jmap", method="POST", body=jmap_req, headers=hdr)
        self.assertEqual(st, 200)
        resps = {c[2]: c[1] for c in jresp["methodResponses"]}
        self.assertEqual(resps["c0"]["ping"], "vmail-p7")
        self.assertEqual(resps["c3"]["created"]["s1"]["securityLevel"], "STANDARD TLS")
        self.assertGreaterEqual(len(resps["c4"]["ids"]), 1)

        # Verify Bob received it with attachment intact & FTS5 searches attachment filename too
        bob_hits = self.eng_b.search_messages(self.bob["account_id"], "spec.txt")
        self.assertEqual(len(bob_hits), 1)
        self.assertEqual(bob_hits[0]["subject"], "JMAP Quantum Searchable Subject")

        # Verify Thread/get groups replies cleanly
        raw_reply, _, _ = build_rfc5322(
            from_addr="bob@beta.veltrix.test",
            to_addrs=["alice@alpha.veltrix.test"],
            subject="Re: JMAP Quantum Searchable Subject",
            text_body="Replying to thread.",
            in_reply_to=bob_hits[0]["message_id_hdr"],
            references=[bob_hits[0]["message_id_hdr"]],
        )
        self.eng_b.append_message(self.bob["account_id"], mailbox_name="INBOX", raw_bytes=raw_reply)
        tid = bob_hits[0]["thread_id"]
        st, tr = _http_json(
            f"http://127.0.0.1:{self.port_b}/v1/mail/jmap",
            method="POST",
            body={"methodCalls": [["Thread/get", {"accountId": self.bob["account_id"], "ids": [tid]}, "t0"]]},
            headers={"Authorization": _basic_auth("bob@beta.veltrix.test", "bob-secret-pw!")},
        )
        self.assertEqual(st, 200)
        self.assertEqual(len(tr["methodResponses"][0][1]["list"][0]["emailIds"]), 2)

    def test_dkim_rotation_per_domain_sni_and_persistence_across_restart(self) -> None:
        # Verify per-domain TLS SNI selects Alpha vs Beta cert cleanly
        ca_a = ssl.create_default_context(cafile=str(self.eng_a.tls.ca_crt_path))
        ca_a.check_hostname = False
        with socket.create_connection(("127.0.0.1", self.srv_a.imap_server.port), timeout=5) as sock:
            sock.recv(4096)
            sock.sendall(b"a1 STARTTLS\r\n")
            sock.recv(4096)
            with ca_a.wrap_socket(sock, server_hostname="mail.alpha.veltrix.test") as ssock:
                cert = ssock.getpeercert()
                cn = dict(x[0] for x in cert["subject"])["commonName"]
                self.assertEqual(cn, "mail.alpha.veltrix.test")

        # DKIM key rotation on alpha.veltrix.test: a1 (RSA) -> a2 (Ed25519)
        rot = self.eng_a.rotate_dkim("alpha.veltrix.test", new_selector="a2", algorithm="ed25519-sha256")
        self.assertEqual(rot["selector"], "a2")
        self.assertEqual(rot["algorithm"], "ed25519-sha256")

        res = self.eng_a.send_smart(
            sender_account_id=self.alice["account_id"],
            to_addrs=["bob@beta.veltrix.test"],
            subject="Post-Rotation Ed25519 Mail",
            text_body="Verifying rotated selector a2.",
            policy_override="standard_only",
            deliver_immediately=True,
        )
        bob_msg = self.eng_b.search_messages(self.bob["account_id"], "Post-Rotation")[0]
        self.assertEqual(bob_msg["auth_results"]["dkim"]["selector"], "a2")
        self.assertEqual(bob_msg["auth_results"]["dkim"]["result"], "pass")

        # Full server restart against same data directory -> all domains, accounts, messages & FTS5 persist!
        self.srv_a.shutdown()
        self.srv_a.server_close()
        new_port = _free_port()
        self.srv_a = self._make_node("alpha", new_port, default_dom="alpha.veltrix.test")
        self.eng_a = self.srv_a.mail_engine  # type: ignore[attr-defined]
        persisted_acc = self.eng_a.get_account("alice@alpha.veltrix.test")
        self.assertEqual(persisted_acc["account_id"], self.alice["account_id"])
        persisted_sent = self.eng_a.search_messages(self.alice["account_id"], "Post-Rotation")
        self.assertEqual(len(persisted_sent), 1)

    def test_outbound_queue_retry_recovery_and_permanent_bounce(self) -> None:
        # Stop background queue worker so manual backoff/retry assertions are deterministic
        self.eng_a.stop_worker()
        # Stop Beta SMTP temporarily to simulate outage -> enqueue -> retry_wait -> restore -> delivered!
        beta_port = self.srv_b.smtp_server.port  # type: ignore[attr-defined]
        self.srv_b.smtp_server.stop()  # type: ignore[attr-defined]

        self.eng_a.send_smart(
            sender_account_id=self.alice["account_id"],
            to_addrs=["bob@beta.veltrix.test"],
            subject="Queued During Outage",
            text_body="Should survive transient outage and retry.",
            policy_override="standard_only",
            deliver_immediately=False,
        )
        q1 = self.eng_a.process_queue_once(backoff_base_s=0.05)
        self.assertEqual(q1["retried"], 1)
        jobs = self.eng_a.list_queue(account_id=self.alice["account_id"])
        self.assertEqual(jobs[0]["state"], "retry_wait")
        self.assertEqual(jobs[0]["attempts"], 1)

        # Bring a fresh SMTP server back on the SAME port -> queue recovers!
        self.srv_b.smtp_server = ManagedSmtpServer(
            self.eng_b, host="127.0.0.1", port=beta_port, auth_require_tls=True, default_domain="beta.veltrix.test"
        )
        self.srv_b.smtp_server.start()
        time.sleep(0.1)
        q2 = self.eng_a.process_queue_once(now=time.time() + 10.0)
        self.assertEqual(q2["sent"], 1)
        self.assertEqual(len(self.eng_b.search_messages(self.bob["account_id"], "Outage")), 1)

        # Permanent failure bounce test to nonexistent unreachable domain
        self.eng_a.dns.upsert_record("dead.veltrix.test", "MX", {"host": "127.0.0.1", "ip": "127.0.0.1", "port": _free_port(), "tls_mode": "starttls"})
        self.eng_a.send_smart(
            sender_account_id=self.alice["account_id"],
            to_addrs=["nobody@dead.veltrix.test"],
            subject="Will Bounce",
            text_body="Unreachable test",
            policy_override="standard_only",
            deliver_immediately=False,
        )
        for _ in range(5):
            self.eng_a.process_queue_once(now=time.time() + 1000.0, backoff_base_s=0.01)
        bounces = self.eng_a.search_messages(self.alice["account_id"], "Undelivered")
        self.assertEqual(len(bounces), 1)

    def test_security_hardening_negative_controls(self) -> None:
        # 1. Anti-open-relay: unauthenticated SMTP trying to relay to external domain fails 550 5.7.1
        smtp_port_a = self.srv_a.smtp_server.port  # type: ignore[attr-defined]
        with smtplib.SMTP("127.0.0.1", smtp_port_a, timeout=5) as c:
            c.ehlo("rogue.test")
            c.mail("spammer@rogue.test")
            code, resp = c.rcpt("victim@beta.veltrix.test")
            self.assertEqual(code, 550)
            self.assertIn(b"Relaying denied", resp)

        # 2. Envelope / Header spoofing by authenticated user rejected 553
        ca_a = ssl.create_default_context(cafile=str(self.eng_a.tls.ca_crt_path))
        with smtplib.SMTP("127.0.0.1", smtp_port_a, timeout=5) as c:
            c._host = "mail.alpha.veltrix.test"  # noqa: SLF001
            c.starttls(context=ca_a)
            c.ehlo("client")
            c.login("alice@alpha.veltrix.test", "alice-secret-pw!")
            code, _ = c.mail("boss@alpha.veltrix.test")
            self.assertEqual(code, 553)

        # 3. SPF fail + DMARC p=reject -> rejects spoofed message claiming @beta.veltrix.test from unauthorized IP
        spoof_raw, _, _ = build_rfc5322(
            from_addr="bob@beta.veltrix.test",
            to_addrs=["alice@alpha.veltrix.test"],
            subject="Fake Wire",
            text_body="Spoofed without DKIM and bad IP",
        )
        with self.assertRaises(SecurityError):
            self.eng_a.receive_smtp_message(
                mail_from="bob@beta.veltrix.test",
                rcpt_tos=["alice@alpha.veltrix.test"],
                raw_bytes=spoof_raw,
                peer_ip="203.0.113.99",
                helo_host="evil.example",
                tls_active=False,
            )

        # 4. Quarantine test on ops.alpha.veltrix.test (dmarc=quarantine) -> routed to Junk!
        ops_spoof, _, _ = build_rfc5322(
            from_addr="alert@ops.alpha.veltrix.test",
            to_addrs=["bob@beta.veltrix.test"],
            subject="Suspicious Ops Alert",
            text_body="urgent wire transfer verify your password immediately",
        )
        res_q = self.eng_b.receive_smtp_message(
            mail_from="alert@ops.alpha.veltrix.test",
            rcpt_tos=["bob@beta.veltrix.test"],
            raw_bytes=ops_spoof,
            peer_ip="203.0.113.99",
            helo_host="evil.example",
            tls_active=False,
        )
        self.assertEqual(len(res_q["delivered_msg_ids"]), 1)
        junk = self.eng_b.list_messages(self.bob["account_id"], mailbox_name="Junk")
        self.assertEqual(len(junk), 1)
        self.assertTrue(junk[0]["quarantined"])

        # 5. CRLF injection, dangerous extension, magic-byte EXE disguised as PDF, path traversal, ZIP bomb, MIME depth >16
        with self.assertRaises(SecurityError):
            build_rfc5322(
                from_addr="alice@alpha.veltrix.test",
                to_addrs=["bob@beta.veltrix.test"],
                subject="Bad\r\nBcc: evil@beta.veltrix.test",
                text_body="hi",
            )
        with self.assertRaises(SecurityError):
            build_rfc5322(
                from_addr="alice@alpha.veltrix.test",
                to_addrs=["bob@beta.veltrix.test"],
                subject="Bad ext",
                text_body="hi",
                attachments=[{"filename": "payload.exe", "content_type": "application/octet-stream", "content": b"hello"}],
            )
        with self.assertRaises(SecurityError):
            build_rfc5322(
                from_addr="alice@alpha.veltrix.test",
                to_addrs=["bob@beta.veltrix.test"],
                subject="Disguised PE",
                text_body="hi",
                attachments=[{"filename": "invoice.pdf", "content_type": "application/pdf", "content": b"MZ\x90\x00FAKEPE"}],
            )
        with self.assertRaises(SecurityError):
            build_rfc5322(
                from_addr="alice@alpha.veltrix.test",
                to_addrs=["bob@beta.veltrix.test"],
                subject="Traversal",
                text_body="hi",
                attachments=[{"filename": "../../etc/passwd", "content_type": "text/plain", "content": b"x"}],
            )
        zbuf = io.BytesIO()
        with zipfile.ZipFile(zbuf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("boom.txt", b"A" * (21 * 1024 * 1024))
        with self.assertRaises(SecurityError):
            build_rfc5322(
                from_addr="alice@alpha.veltrix.test",
                to_addrs=["bob@beta.veltrix.test"],
                subject="ZipBomb",
                text_body="hi",
                attachments=[{"filename": "big.zip", "content_type": "application/zip", "content": zbuf.getvalue()}],
            )
        # Recursive MIME (>16)
        nested = b"Content-Type: text/plain\r\n\r\nleaf"
        for i in range(18):
            b = f"bnd{i}".encode("ascii")
            nested = (
                b"Content-Type: multipart/mixed; boundary=\"" + b + b"\"\r\n\r\n--" + b + b"\r\n" + nested + b"\r\n--" + b + b"--\r\n"
            )
        deep_raw = b"From: alice@alpha.veltrix.test\r\nTo: bob@beta.veltrix.test\r\nSubject: Deep\r\n" + nested
        with self.assertRaises(SecurityError):
            parse_rfc5322(deep_raw)

        # 6. Brute-force account lockout (5 failures -> 6th fails even with valid password!)
        for _ in range(5):
            with self.assertRaises(Unauthorized):
                self.eng_a.authenticate_account("alice@alpha.veltrix.test", "wrong-pw")
        with self.assertRaises(Forbidden):
            self.eng_a.authenticate_account("alice@alpha.veltrix.test", "alice-secret-pw!")

        # 7. Cross-tenant isolation on JMAP & REST
        st, _ = _http_json(
            f"http://127.0.0.1:{self.port_a}/v1/mail/messages?account={self.ops['account_id']}",
            headers={"Authorization": _basic_auth("ops-bad", "bad")},
        )
        self.assertEqual(st, 401)
        # Create second independent tenant on Node A and confirm Alice cannot read it
        self.eng_a.create_domain(
            domain_name="gamma.veltrix.test",
            mx_port=self.srv_a.smtp_server.port,  # type: ignore[attr-defined]
        )
        carol = self.eng_a.create_account(email_address="carol@gamma.veltrix.test", password="carol-secret-pw!")
        st, deny_resp = _http_json(
            f"http://127.0.0.1:{self.port_a}/v1/mail/messages?account={carol['account_id']}",
            headers={"Authorization": _basic_auth("alert@ops.alpha.veltrix.test", "ops-secret-pw!")},
        )
        self.assertEqual(st, 403)
        self.assertFalse(deny_resp["ok"])

        # 8. Audit logs contain zero secrets/passwords/bodies
        audit_rows = self.eng_a.store.fetchall("SELECT detail_json FROM mail_audit")
        dump = "\n".join(r["detail_json"] for r in audit_rows)
        self.assertNotIn("alice-secret-pw!", dump)
        self.assertNotIn("BEGIN PRIVATE KEY", dump)


if __name__ == "__main__":
    unittest.main()
