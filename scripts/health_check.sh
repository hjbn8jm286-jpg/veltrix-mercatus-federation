#!/usr/bin/env bash
set -euo pipefail
HOST="${VF_HOST:-127.0.0.1}"
PORT="${VF_PORT:-8787}"
URL="http://${HOST}:${PORT}/health"
echo "GET $URL"
curl -fsS --max-time 5 "$URL"
echo
