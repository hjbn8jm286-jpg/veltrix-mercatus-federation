# KEY_LIFECYCLE

States:
- active
- rotating
- revoked
- expired

Current flow:
1. create identity -> generate active key
2. verify possession -> activate identity
3. rotate -> new key created, previous key revoked
4. revoke -> key status revoked, no further auth

Storage:
- encrypted PEM file under `data/identity-keys/`
- passphrase in macOS Keychain when available; file fallback only for tests/non-macOS bootstrap
