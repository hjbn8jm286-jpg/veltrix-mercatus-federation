#!/usr/bin/env bash
# Start a local Pulse NATS JetStream broker (development, localhost only).
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
NAME="${1:-a}"
BIN="${VF_NATS_SERVER:-$ROOT/tools/bin/nats-server}"
if [[ ! -x "$BIN" ]]; then
  BIN="${HOME}/.local/bin/nats-server"
fi
if [[ ! -x "$BIN" ]]; then
  echo "nats-server not found; set VF_NATS_SERVER" >&2
  exit 1
fi
CONF_SRC="$ROOT/config/nats/pulse-${NAME}.conf"
DATA="$ROOT/data/nats-${NAME}"
mkdir -p "$DATA"
RUNTIME="$DATA/nats.conf"
# Materialize absolute store_dir so process can outlive the launcher shell.
sed "s|store_dir: \"./data/nats-${NAME}\"|store_dir: \"$DATA\"|" "$CONF_SRC" > "$RUNTIME"
echo "starting pulse-${NAME} with $RUNTIME" >&2
exec "$BIN" -c "$RUNTIME"
