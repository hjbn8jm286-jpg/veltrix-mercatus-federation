# VAULT_ARCHITECTURE

Vault 0.1.0 follows a split architecture. This is an engineering prototype, not an audited product.

1. Python control plane
   - authz, policy, audit, public-key metadata, ciphertext envelopes, HTTP/CLI
   - persisted in `vault.sqlite3`
   - must not store communication private keys, MLS secrets, or plaintext payloads

2. Endpoint Crypto Sidecar
   - Rust process under `vault-sidecar/`
   - Unix domain socket (`0600`) plus HMAC-SHA256 token and nonce replay protection
   - HPKE 1:1 (X25519, HKDF-SHA256, ChaCha20-Poly1305) via `hpke-rs`
   - MLS groups via OpenMLS 0.10.0-rc.1, suite `MLS_128_DHKEMX25519_CHACHA20POLY1305_SHA256_Ed25519`
   - refuses `vault.server_decrypt`, `control_plane.decrypt_user_message`, `server.open`

3. Secure key providers
   - PKCS#11 (`VF_HSM_PKCS11_MODULE`) when a module is present
   - macOS Keychain for workstation secrets (not a hardware HSM by itself)
   - encrypted file provider for non-HSM lab storage
   - SoftHSM is a software token; `VF_HSM_KIND=hardware` only for a real HSM

## Trust boundary

- Personal / Sovereign: central server must not hold user communication private keys, MLS group secrets, or decrypt capability
- Managed / Enterprise may allow explicitly authorized managed cryptography; the policy must disclose that boundary
- Admin UI and HTTP `/v1/vault/envelopes/{id}/decrypt` always fail on the control plane

## IPC

MAC material: `HMAC-SHA256(token, id || "\n" || op || "\n" || nonce || "\n" || ts || "\n" || payload_json)`

`ts` is unix seconds; skew > 120s is rejected. Nonce replay is still rejected.

Caller and sidecar share a local token. This is not mTLS. It is a same-host OS-permission plus MAC check.

The sidecar also reads the connecting process uid (`SO_PEERCRED` / `LOCAL_PEERCRED`) and rejects connections whose uid is not the sidecar's own euid.

## Persistence and recovery

- HPKE private keys: `--state-dir/{id}.hpke.json` mode 0600
- MLS: `--state-dir/{id}.mls.json` dumps OpenMLS MemoryStorage + signer + credential
- Sidecar `backup.export`/`backup.import` stay on the endpoint
- Control plane recovery bundle is public keys + ciphertext only

## Remaining

- No hardware-backed or split-key recovery
- No independent audit
