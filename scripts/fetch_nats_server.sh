#!/usr/bin/env bash
# Fetch or rebuild nats-server into tools/bin (not committed; localhost Pulse broker).
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
OUT="$ROOT/tools/bin/nats-server"
mkdir -p "$ROOT/tools/bin"
if [[ -x "$OUT" ]]; then
  echo "already present: $OUT"; "$OUT" -v; exit 0
fi
if command -v go >/dev/null 2>&1; then
  export GOPROXY="${GOPROXY:-https://goproxy.cn,direct}"
  go install github.com/nats-io/nats-server/v2@v2.10.24
  BIN="$(go env GOPATH)/bin/nats-server"
  cp "$BIN" "$OUT"
  chmod +x "$OUT"
  "$OUT" -v
  exit 0
fi
echo "go not found; install Go or place nats-server at $OUT" >&2
exit 1
