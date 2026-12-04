#!/usr/bin/env python3
from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "vault"))

from veltrix_vault.security import hsm_status  # noqa: E402


def main() -> int:
    status = hsm_status()
    print(json.dumps(status, indent=2))
    if not status["module_present"]:
        print("PKCS#11 module missing. Lab: install SoftHSM. Hardware: set VF_HSM_PKCS11_MODULE to the vendor library.", file=sys.stderr)
        return 2
    if status["kind"] == "software":
        print("Module present as software token (not hardware HSM).", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
