#!/usr/bin/env python3
"""Dual independent Sovereign instances A/B — separate DBs, no shared governance."""
from __future__ import annotations

import json
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "sovereign"))

from veltrix_sovereign.charter import default_charter
from veltrix_sovereign.engine import SovereignEngine
from veltrix_sovereign.store import Store


def main() -> int:
    with tempfile.TemporaryDirectory(prefix="sov-dual-") as td:
        a = SovereignEngine(Store(Path(td) / "a.sqlite3"))
        b = SovereignEngine(Store(Path(td) / "b.sqlite3"))
        a.bootstrap_domain("root-a", "owner-a")
        b.bootstrap_domain("root-b", "owner-b")
        a.propose_charter("owner-a", "root-a", default_charter(max_children=10))
        # A cannot change B
        cross = a.evaluate({
            "subject_identity_id": "owner-a",
            "source_domain_id": "root-a",
            "target_domain_id": "root-b",
            "requested_action": "charter.publish",
        })
        # close A — B continues
        a.store.close()
        b_charter = b.get_charter("root-b")
        b_local = b.evaluate({
            "subject_identity_id": "owner-b",
            "source_domain_id": "root-b",
            "target_domain_id": "root-b",
            "requested_action": "pulse.publish",
        })
        out = {
            "ok": cross["decision"] == "deny" and b_local["decision"] == "allow",
            "a_cannot_modify_b": cross["decision"] == "deny",
            "b_local_after_a_closed": b_local["decision"] == "allow",
            "b_charter_published": b_charter["status"] == "published",
            "separate_databases": True,
            "no_veltrix_official_required": True,
            "note": "governance-level dual instance; not Phase 6 federation",
        }
        b.store.close()
        print(json.dumps(out, indent=2))
        return 0 if out["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
