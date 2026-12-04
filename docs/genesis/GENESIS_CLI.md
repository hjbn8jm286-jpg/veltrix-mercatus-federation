# GENESIS_CLI

```bash
export VF_TOKEN=dev-operator-a-token
./scripts/veltrix genesis root create --label veltrix --name "Veltrix"
./scripts/veltrix genesis domain create --parent <id> --label owner --name Owner
./scripts/veltrix genesis domain tree <id>
./scripts/veltrix genesis domain delegate <id> --grantee prin-delegate-a1 --perms domain.create,domain.read
```

CLI talks HTTP API only — no direct DB writes.
