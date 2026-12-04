#!/usr/bin/env python3
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "vault"))

from veltrix_vault.security import generate_evidence_pack  # noqa: E402


def main() -> int:
    p = argparse.ArgumentParser(description="Write a Vault audit evidence pack (not a pass certificate).")
    p.add_argument("--out", required=True)
    args = p.parse_args()
    pack = generate_evidence_pack(ROOT)
    Path(args.out).write_text(json.dumps(pack, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({"ok": True, "out": args.out, "pack_sha256": pack["pack_sha256"], "audit_status": pack["independent_audit"]["status"]}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
