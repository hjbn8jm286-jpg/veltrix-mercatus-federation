# Pulse CLI

```
veltrix pulse status
veltrix pulse connect --domain-id <id>
veltrix pulse send --domain-id <id> --to <identity> --ciphertext <opaque>
veltrix pulse receive
veltrix pulse subscribe --domain-id <id> --pattern vf.v1.<id>.direct.<identity>
veltrix pulse publish --envelope '<json>'
veltrix pulse presence --domain-id <id>
veltrix pulse queue inspect
veltrix pulse message inspect <message_id>
veltrix pulse stream --domain-id <id> --stream-id <id> --ciphertext <opaque>
veltrix pulse metrics
veltrix pulse benchmark --n 100 --size 1024 --channel fast
veltrix pulse audit
```

Encrypt/decrypt happens in the local Sidecar — never pass private keys on the CLI.
