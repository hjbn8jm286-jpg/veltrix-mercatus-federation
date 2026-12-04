#!/usr/bin/env bash
# Run Pulse 30m soak with a dedicated NATS process supervised in-process tree.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
DATA="$ROOT/data/nats-soak-run"
OUT="${1:-$ROOT/docs/treaty/evidence/pulse-soak-30m-retest.json}"
SECONDS_N="${2:-1800}"
RATE="${3:-15}"

pkill -f 'nats-server -c .*nats-soak' 2>/dev/null || true
sleep 1
rm -rf "$DATA"
mkdir -p "$DATA" "$(dirname "$OUT")"
sed "s|store_dir: \"./data/nats-a\"|store_dir: \"$DATA\"|; s|server_name: pulse-a|server_name: pulse-soak-run|" \
  "$ROOT/config/nats/pulse-a.conf" > "$DATA/nats.conf"

NATS_LOG="$DATA/nats.log"
"$ROOT/tools/bin/nats-server" -c "$DATA/nats.conf" >"$NATS_LOG" 2>&1 &
NATS_PID=$!
cleanup() {
  kill "$NATS_PID" 2>/dev/null || true
}
trap cleanup EXIT

for i in $(seq 1 30); do
  if nc -z 127.0.0.1 4222 2>/dev/null; then
    break
  fi
  sleep 0.2
done
if ! nc -z 127.0.0.1 4222 2>/dev/null; then
  echo "NATS failed to start" >&2
  tail -50 "$NATS_LOG" >&2
  exit 1
fi

# Supervise NATS while soak runs
(
  while kill -0 "$NATS_PID" 2>/dev/null; do
    sleep 2
  done
  echo "NATS died; restarting" >>"$NATS_LOG"
  while true; do
    "$ROOT/tools/bin/nats-server" -c "$DATA/nats.conf" >>"$NATS_LOG" 2>&1 &
    NATS_PID=$!
    wait "$NATS_PID" || true
    sleep 1
  done
) &
SUP_PID=$!

cd "$ROOT"
python3 scripts/pulse_soak.py --seconds "$SECONDS_N" --rate "$RATE" --progress "$OUT" \
  >"${OUT}.stdout" 2>"${OUT}.stderr"
CODE=$?

kill "$SUP_PID" 2>/dev/null || true
exit "$CODE"
