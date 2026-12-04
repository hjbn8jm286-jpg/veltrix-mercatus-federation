# Independent audit program (Vault 0.1.0)

This is an **audit program**, not an audit result.

The control plane cannot mark itself production-cleared. A third party must
review the code, cryptography, and operations, then deliver a signed report.
Operators may **attach** that report (`POST /v1/vault/audit/attestations`).
Attachment records evidence only (`verdict=attached_pending_review`). It is
not a pass.

## Scope

- Control plane vs Endpoint Crypto Sidecar split (no server decrypt)
- HPKE 1:1 (hpke-rs, X25519 / HKDF-SHA256 / ChaCha20-Poly1305)
- MLS groups (OpenMLS 0.10.0-rc.1, RFC 9420 suite used in sidecar)
- UDS HMAC, timestamp, replay, peer uid
- Personal/Sovereign denial of server decrypt and server MLS state
- PKCS#11 custody **if** `VF_HSM_PKCS11_MODULE` points at a real module and
  `VF_HSM_KIND=hardware` is set honestly

## Out of scope until an auditor expands it

- Phase 4 treaty / public DNS
- Browser local signing
- Claiming SoftHSM or JSON files are a hardware HSM
- Production operations, incident response, physical HSM inventory

## Evidence pack

Run from the federation repo:

```
python3 scripts/vault_audit_pack.py --out /tmp/vf-vault-evidence.json
```

CLI:

```
veltrix vault security
veltrix vault attest --auditor-org "Lab Name" --report-sha256 "<64 hex>"
```

## HSM setup

This machine may not have a PKCS#11 module. Install a token (SoftHSM for
**lab only**, or a vendor PKCS#11 library for hardware), then:

```
export VF_HSM_PKCS11_MODULE=/path/to/libsofthsm2.so   # or vendor .dylib
export VF_HSM_PIN=...
export VF_HSM_SLOT=0
export VF_HSM_KIND=software   # use hardware only for a real HSM
python3 scripts/vault_hsm_probe.py
```

SoftHSM is a software token. Do not set `VF_HSM_KIND=hardware` for SoftHSM.
Personal/Sovereign user keys must stay on the endpoint sidecar / endpoint HSM,
never on a server HSM wrap HTTP API.

## Honesty

`production_clearance` remains `false` in this software. Independent audit
status starts at `not_performed`.
