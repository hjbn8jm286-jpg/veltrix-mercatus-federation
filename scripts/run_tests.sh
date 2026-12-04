#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
export PYTHONPATH="${ROOT}/core${PYTHONPATH:+:$PYTHONPATH}"
python3 -m unittest discover -s tests -v
