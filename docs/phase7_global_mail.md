# Phase 7 — V-Mail Global Mail & Federation Dual-System Fusion

**Status**: Implemented and verified on branch `phase7-global-mail` (CLI / Services / E2E Interop / VOS EL0 QEMU; GUI deferred to explicit Phase 7.1 authorization).

## 1. Architecture Overview

Phase 7 integrates standard Internet email protocols (**SMTP**, **IMAP4rev1**, **JMAP RFC 8620/8621**) and domain email authentication (**SPF**, **DKIM RSA+Ed25519**, **DMARC**, **Authentication-Results**) directly into **Veltrix Federation** (`Genesis`, `Identity`, `Vault`, `Pulse`, `Sovereign`, `Treaty`) and **Veltrix OS (VOS)** (`svc_federation` + `v_shell`).

Two communication modes coexist cleanly inside a single **Unified Inbox** and **Smart Dual-Channel Router**, with explicit, honest security labeling:

| Security Level | Channel / Protocol | Verification / Guarantee | Status |
|---|---|---|---|
| `STANDARD CLEAR` | Local / Plain SMTP | No wire encryption; local or cleartext hop | Supported |
| `STANDARD TLS` | SMTP `STARTTLS` + `IMAP4rev1` (`STARTTLS`/`IDLE`) + HTTPS `JMAP` | TLS 1.3 transport encryption + SPF/DKIM/DMARC authentication; interoperable with standard email clients (`smtplib`, `imaplib`, JMAP HTTP) | Supported |
| `FEDERATION HPKE E2EE` | Federation Treaty + Pulse + VOS/Sidecar EL0/Endpoint RFC 9180 HPKE (`X25519` + `HKDF-SHA256` + `ChaCha20Poly1305`) | End-to-end encrypted; server/SQLite holds **zero plaintext** | Supported |
| `FEDERATION MLS E2EE` | Group forward-secret messaging (not implemented in EL0) | Always returns honest `E_NOSYS` / HTTP `501` (`UNAVAILABLE`) | Explicitly unavailable |

## 2. Mail Service & OSS Library Foundation (`veltrix-federation/mail/`)

Mature permissive OSS dependencies isolated inside `veltrix-federation/.venv` (`mail/requirements.txt`):
- `aiosmtpd==1.4.6` — Async RFC 5321/3207/4954 SMTP/MSA/MTA server with `STARTTLS` + SNI + `AUTH PLAIN/LOGIN`
- `dkimpy==1.1.8` + `PyNaCl==1.6.2` — RFC 6376 `rsa-sha256` & RFC 8463 `ed25519-sha256` signing and verification
- `dnspython==2.9.2` + `pyspf==2.0.14` + `authres==1.2.0` — DNS/SPF/DKIM/DMARC policy evaluation & RFC 8601 `Authentication-Results` generation
- Built-in Python 3.13 + OpenSSL 3.5.10 + SQLite 3.54.1 (WAL + FTS5 full-text search)

### Implemented Modules
- `mail/veltrix_mail/store.py`: SQLite WAL + FTS5 multi-tenant persistence (`mail_domains`, `mail_dkim_keys`, `mail_accounts`, `mail_mailboxes`, `mail_blobs`, `mail_messages`, `mail_queue`, `mail_auth_failures`, `mail_spam_rules`, `mail_audit`).
- `mail/veltrix_mail/security.py`: Scrypt password hashing, CRLF header injection guard, envelope spoofing check, bounded MIME recursion guard (max depth 16, max parts 64), attachment dangerous-extension + magic-bytes check, Zip-bomb ratio/size guard, per-account rate limiting, auth lockout (`429`/`403`), tenant isolation, and secret-free structured audit logging.
- `mail/veltrix_mail/mime_codec.py`: RFC 5322/2047/2231/6532 parser & builder with `Message-ID`, `In-Reply-To`, `References`, `thread_id`, and safe inline + attachment serialization.
- `mail/veltrix_mail/dns_auth.py`: Isolated local authoritative `MX`/`TXT`/`SPF`/`DKIM`/`DMARC` DNS hub (`SharedDnsHub` & `LocalDnsResolver`) plus real `pyspf` + `dkimpy` + DMARC enforcement (`none`/`quarantine`/`reject` + quarantine folder routing).
- `mail/veltrix_mail/smtp_server.py`: Real TCP/STARTTLS MSA/MTA (`aiosmtpd`), anti-open-relay enforcement, per-domain SNI TLS context, inbound AUTH verification (rejects revoked Federation identities immediately).
- `mail/veltrix_mail/imap_server.py`: Real TCP/STARTTLS `IMAP4rev1` server (`CAPABILITY`, `STARTTLS`, `LOGIN`, `AUTHENTICATE PLAIN`, `SELECT`, `EXAMINE`, `LIST`, `LSUB`, `STATUS`, `UID SEARCH`/`SEARCH`, `UID FETCH`/`FETCH` `RFC822`/`BODY[]`/`FLAGS`/`ENVELOPE`/`BODYSTRUCTURE`, `STORE`, `EXPUNGE`, `APPEND`, `IDLE`, `NOOP`, `LOGOUT`, `CREATE`/`DELETE`).
- `mail/veltrix_mail/jmap_api.py` & `api.py`: RFC 8620/8621 JMAP (`/.well-known/jmap`, `/v1/mail/jmap`, blob upload/download) plus REST routes (`/v1/mail/domains`, `/dkim/rotate`, `/accounts`, `/bindings`, `/resolve-route`, `/send`, `/mailboxes`, `/messages`, `/search`, `/queue`, `/audit`).
- `mail/veltrix_mail/engine.py`: Genesis domain sync, per-domain DKIM lifecycle & rotation, outbound exponential-backoff retry queue + permanent bounce DSN (`MAILER-DAEMON`), dual-channel route resolver, Zero-Server-Plaintext HPKE relay via Treaty (`TreatyEngine.mail_ingress_hook`), and thread-safe immediate vs background queue delivery.

## 3. Veltrix OS (`Veltrix-Native`) EL0 Global Mail Integration

- **ABI (`crates/abi/src/lib.rs`)**: `FED_OP_MAIL_BIND=16`, `FED_OP_MAIL_ROUTE=17`, `FED_OP_MAIL_SEND=18`, `FED_OP_MAIL_INBOX=19`, `FED_OP_MAIL_READ=20`, `FED_SEC_STD_CLEAR=5`, `FED_SEC_STD_TLS=6`.
- **`svc_federation` (`userspace/apps_tls/src/svc_federation.rs`)**: Connects over TLS 1.3 (`tls13_gateway`) to Federation REST API, executes `FED_OP_MAIL_*` gated by `FED_CAP_*` ACLs, seals HPKE payloads strictly inside EL0 via `NativeHpkeEndpoint::seal`, and locally opens `FEDERATION HPKE E2EE` mail payloads without exposing plaintext or secret keys to Federation servers.
- **`v_shell` (`userspace/apps/src/v_shell.rs`)**:
  - `vmail mail bind <email> <pw|->` — binds/creates global email account linked to the EL0 Federation Identity
  - `vmail mail route <to> [auto|standard_only|federation_required] [MLS]` — inspects resolved route & security guarantee
  - `vmail mail send <to> <subj>[|body]` — dual-channel smart send (HPKE E2EE if peer supports Federation HPKE, else Standard TLS SMTP)
  - `vmail mail send-std <to> <subj>[|body]` — forces standard SMTP (`STARTTLS` + SPF/DKIM/DMARC)
  - `vmail mail send-hpke <to> <subj>[|body]` — forces EL0-sealed `FEDERATION HPKE E2EE` via Treaty/Pulse
  - `vmail mail send-mls <to> [subj]` — honest `FEDERATION MLS E2EE UNAVAILABLE (E_NOSYS)`
  - `vmail mail inbox [mailbox]` / `vmail mail search <query>` / `vmail mail read <msg_id>` — unified inbox with `[STANDARD TLS]` / `[FEDERATION HPKE E2EE]`, transport, and `spf=... dkim=... dmarc=...` authentication results.

## 4. Honest Operational & Interop Boundaries

- **Verified real execution**: Dual isolated domains (`alpha.veltrix.test`, `beta.veltrix.test`, subdomain `sub.alpha.veltrix.test`), Python `smtplib` + `imaplib` (`STARTTLS`) standard clients, JMAP `Email/query`+`Email/get`+`Email/set`, Federation Treaty HPKE E2EE (`Zero-Server-Plaintext`), and live QEMU AArch64 VOS (`v_shell` -> `svc_federation` -> `tls13_gateway` -> SMTP/IMAP/JMAP/Treaty/Vault) all pass end-to-end.
- **Public Internet email boundary**: Reaching external public email providers (Gmail, Outlook, Proton Mail, etc.) requires deployment on a publicly reachable server/IP with a registered domain, public DNS records (`A`/`MX`/`PTR`, `SPF`, `DKIM`, `DMARC`), ACME/CA-signed TLS certificates, and separate operational authorization — none of which are performed or opened by this isolated workspace phase.
- **Deferred scope**: **Phase 7.1 GUI Mail Client** awaits explicit separate authorization.
