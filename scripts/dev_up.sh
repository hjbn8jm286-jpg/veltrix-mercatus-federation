#!/usr/bin/env bash
# Start Phase 0 core on localhost (default 127.0.0.1:8787)
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
export PYTHONPATH="${ROOT}/core${PYTHONPATH:+:$PYTHONPATH}"
export VF_CONFIG="${VF_CONFIG:-$ROOT/config/default.yaml}"
cd "$ROOT"
exec python3 -m veltrix_federation_core
