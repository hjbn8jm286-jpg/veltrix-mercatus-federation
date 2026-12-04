# E2E Transport Report (Phase 4.1)

Date: 2026-11-29  
Script: `scripts/pulse_e2e_crypto.py`  
Sidecar: real `vault-sidecar` (OpenMLS + hpke-rs) over UDS  
Broker: nats-server 2.10.24 JetStream localhost

## Result: PASS (`ok: true`)

| Check | Result |
|-------|--------|
| HPKE seal → Pulse → NATS/JS → inbox → sidecar open | PASS |
| Wrong recipient (Eve) decrypt denied | PASS |
| Tampered ciphertext rejected | PASS |
| Broker `holds_user_private_keys=false` | PASS |
| Control-plane / `vault.server_decrypt` denied | PASS |
| Plaintext publish rejected (no fallback) | PASS |
| MLS encrypt → Pulse Group → member decrypt | PASS |
| MLS remove → former member cannot decrypt new epoch | PASS |
| Post-pause HPKE recover | PASS |

## Explicit non-claims

- Random/opaque bytes alone are **not** used as the E2E acceptance evidence for this report
- Hardware HSM still false
- Independent audit still not performed
