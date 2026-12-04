# PRODUCTION BLOCKERS — Vault 0.1.0

Edition split:

| Edition | Meaning | This branch |
|---------|---------|-------------|
| **Development** | Local/lab; tests pass; no production claims | **current** |
| **Experimental** | Extra platforms or SoftHSM lab tokens | optional |
| **Production** | Hardware-validated HSM (if claimed) + independent crypto audit + fixes retested | **blocked** |

`hardware_hsm` remains **false**. `independent_audit` remains **not_performed**. `production_clearance` remains **false**.

## Blockers

### 1. Hardware HSM deployment and validation

**Blocks:** any release configuration that *claims* real hardware HSM support.

Does **not** block Phase 3 **development** complete.

Required later: vendor PKCS#11 module, inventory, `hardware_hsm` still must not flip from `VF_HSM_KIND` alone.

SoftHSM is software only.

### 2. Independent cryptographic security audit

**Blocks:** production-grade security release.

Does **not** block Phase 3 development complete.

Attaching a report hash is `attached_pending_review`, not a pass.

### 3. Audit finding fix + retest

**Blocks:** production-grade security release after an audit exists.

No external findings yet because no audit has been performed.

### 4. Unverified platforms and secure storage

**Blocks:** production claims on those platforms.

Known unverified:

- Non-macOS Keychain backends (Linux libsecret, Windows DPAPI)
- Hardware PKCS#11 modules (YubiHSM, CloudHSM, etc.)
- Sidecar MLS persistence as a durable store (JSON MemoryStorage dump)
- Split-key / social recovery
- Browser local crypto

### 5. Other known limitations (development edition)

- Sidecar file backup of HPKE/MLS JSON is mode `0600`; AEAD wrap exists in Python `veltrix_vault.backup` for lab passphrases, not a production KMS wrap.
- Control-plane recovery bundle is public keys + ciphertext only.
- Identity HPKE auto-issue requires a live sidecar (`VF_VAULT_SIDECAR_*`).
- OpenMLS 0.10.0-rc.1 is a release candidate.
- UDS uid check is same-euid, not mTLS.
- No paid third-party audit.

## Non-blockers for development complete

- Purchasing a hardware HSM
- Paying for an external audit
- Phase 4 Pulse
