from __future__ import annotations

import hashlib
import json
import os
import subprocess
from pathlib import Path
from typing import Any

from . import PROTOCOL_VERSION, __version__
from .providers.pkcs11_provider import Pkcs11HsmProvider
from .store import new_id, utc_now

AUDIT_SCOPE_ID = "vf-vault-0.1-independent-audit"
PRODUCTION_CLEARANCE = False


def hsm_status() -> dict[str, Any]:
    provider = Pkcs11HsmProvider()
    desc = provider.describe()
    desc["control_plane_may_hold_user_private_keys"] = False
    desc["softhsm_is_not_hardware"] = True
    desc["env_cannot_force_hardware_hsm"] = True
    return desc


def independent_audit_baseline() -> dict[str, Any]:
    return {
        "scope_id": AUDIT_SCOPE_ID,
        "protocol_version": PROTOCOL_VERSION,
        "vault_version": __version__,
        "status": "not_performed",
        "self_certify_forbidden": True,
        "production_clearance": PRODUCTION_CLEARANCE,
        "required": [
            "threat model review of control-plane vs endpoint sidecar split",
            "OpenMLS 0.10.0-rc.1 integration review (RFC 9420)",
            "HPKE hpke-rs suite X25519/HKDF-SHA256/ChaCha20-Poly1305",
            "UDS HMAC+uid+replay/ts binding",
            "PKCS#11 key custody if hardware is claimed",
            "personal/sovereign decrypt and group-state denial",
        ],
        "out_of_scope_until_auditor_says_otherwise": [
            "Phase 4 public DNS / treaty",
            "browser local signing",
            "production operations",
        ],
        "note": "Attaching a report records evidence. This software cannot declare itself independently audited.",
    }


def generate_evidence_pack(root: Path) -> dict[str, Any]:
    root = Path(root)
    targets = [
        root / "vault-sidecar" / "src" / "main.rs",
        root / "vault" / "veltrix_vault" / "engine.py",
        root / "vault" / "veltrix_vault" / "sidecar_client.py",
        root / "vault" / "veltrix_vault" / "providers" / "pkcs11_provider.py",
        root / "docs" / "vault" / "VAULT_ARCHITECTURE.md",
    ]
    files = []
    for path in targets:
        if not path.is_file():
            files.append({"path": str(path.relative_to(root)), "missing": True})
            continue
        data = path.read_bytes()
        files.append(
            {
                "path": str(path.relative_to(root)),
                "sha256": hashlib.sha256(data).hexdigest(),
                "bytes": len(data),
            }
        )
    git = {}
    try:
        git = {
            "branch": subprocess.check_output(["git", "rev-parse", "--abbrev-ref", "HEAD"], cwd=root, text=True).strip(),
            "commit": subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=root, text=True).strip(),
            "dirty": bool(subprocess.check_output(["git", "status", "--porcelain"], cwd=root, text=True).strip()),
        }
    except (OSError, subprocess.CalledProcessError):
        git = {"commit": None}
    deps = {
        "openmls": "0.10.0-rc.1",
        "hpke-rs": "0.8.1",
        "cryptography": None,
    }
    try:
        import cryptography

        deps["cryptography"] = getattr(cryptography, "__version__", None)
    except Exception:
        pass
    pack = {
        "kind": "vault-audit-evidence",
        "created_at": utc_now(),
        "edition": "development",
        "production_clearance": False,
        "git": git,
        "dependencies": deps,
        "hsm": hsm_status(),
        "independent_audit": independent_audit_baseline(),
        "files": files,
        "cwd_user": os.environ.get("USER"),
    }
    pack["pack_sha256"] = hashlib.sha256(
        json.dumps({k: v for k, v in pack.items() if k != "pack_sha256"}, sort_keys=True).encode("utf-8")
    ).hexdigest()
    return pack


def validate_attestation(payload: dict[str, Any]) -> dict[str, Any]:
    org = str(payload.get("auditor_org") or "").strip()
    digest = str(payload.get("report_sha256") or "").strip().lower()
    scope = str(payload.get("scope") or AUDIT_SCOPE_ID).strip()
    if not org:
        raise ValueError("auditor_org required")
    if len(digest) != 64 or any(c not in "0123456789abcdef" for c in digest):
        raise ValueError("report_sha256 must be 64 hex chars")
    if payload.get("production_clearance") or payload.get("verdict") in ("pass", "passed", "production"):
        raise ValueError("this control plane cannot grant production clearance or a pass verdict")
    return {
        "attestation_id": new_id("aud-"),
        "auditor_org": org,
        "report_sha256": digest,
        "report_uri": payload.get("report_uri"),
        "scope": scope,
        "verdict": "attached_pending_review",
        "created_at": utc_now(),
    }
