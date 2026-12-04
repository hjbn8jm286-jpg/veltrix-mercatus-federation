#!/usr/bin/env python3
"""Real HPKE + MLS ciphertext over Pulse/NATS using Endpoint Crypto Sidecar."""
from __future__ import annotations

import base64
import json
import os
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / p) for p in ("core", "pulse", "vault")]

from veltrix_pulse.broker import BrokerConfig, PulseBroker  # noqa: E402
from veltrix_pulse.engine import PulseEngine  # noqa: E402
from veltrix_pulse.store import Store  # noqa: E402
from veltrix_vault.sidecar_client import EndpointSidecar, SidecarError, spawn_endpoint_sidecar  # noqa: E402


def main() -> int:
    report: dict = {"ok": False, "checks": {}}
    tmp = tempfile.TemporaryDirectory(prefix="pulse-e2e-")
    root = Path(tmp.name)
    token = "pulse-e2e-sidecar-token"
    sock = root / "sidecar.sock"
    proc = spawn_endpoint_sidecar(socket_path=sock, token=token, state_dir=root / "state")
    client = EndpointSidecar(sock, token)

    broker = PulseBroker(BrokerConfig(url=os.environ.get("VF_NATS_URL", "nats://127.0.0.1:4222")))
    try:
        broker.start()
    except Exception as e:
        proc.terminate()
        print(json.dumps({"ok": False, "error": f"broker: {e}"}))
        return 1

    eng = PulseEngine(Store(root / "pulse.sqlite3"), broker=broker, connect_broker=False)

    try:
        alice = client.call("hpke.generate", {"identity_id": "id-alice"})
        bob = client.call("hpke.generate", {"identity_id": "id-bob"})
        client.call("hpke.generate", {"identity_id": "id-eve"})
        sealed = client.call(
            "hpke.seal",
            {
                "recipient_public_key": bob["public_key"],
                "aad": "",
                "plaintext": base64.b64encode(b"pulse-hpke-secret").decode(),
            },
        )
        pub = eng.publish(
            "id-alice",
            {
                "sender_identity_id": "id-alice",
                "recipient_identity_id": "id-bob",
                "source_domain_id": "dom-e2e",
                "target_domain_id": "dom-e2e",
                "channel_type": "reliable",
                "ciphertext": sealed["ciphertext"],
                "encryption_metadata": {
                    "alg": "HPKE",
                    "encapsulated_key": sealed["encapsulated_key"],
                    "nonce": sealed.get("nonce"),
                    "sender_key_id": alice.get("key_id"),
                    "recipient_key_id": bob.get("key_id"),
                },
            },
        )
        report["checks"]["hpke_publish"] = bool(pub.get("ok")) and (pub.get("message") or {}).get("delivery_state") == "persisted"
        inbox = eng.inbox("id-bob")
        got = next(m for m in inbox if m["message_id"] == pub["message"]["message_id"])
        report["checks"]["broker_has_no_private_keys"] = broker.health().get("holds_user_private_keys") is False
        report["checks"]["inbox_ciphertext_only"] = "plaintext" not in got and bool(got.get("ciphertext"))

        opened = client.call(
            "hpke.open",
            {
                "identity_id": "id-bob",
                "encapsulated_key": sealed["encapsulated_key"],
                "ciphertext": got["ciphertext"],
                "aad": "",
            },
        )
        report["checks"]["bob_decrypt"] = base64.b64decode(opened["plaintext"]) == b"pulse-hpke-secret"

        try:
            client.call(
                "hpke.open",
                {
                    "identity_id": "id-eve",
                    "encapsulated_key": sealed["encapsulated_key"],
                    "ciphertext": got["ciphertext"],
                    "aad": "",
                },
            )
            report["checks"]["eve_decrypt_denied"] = False
        except SidecarError:
            report["checks"]["eve_decrypt_denied"] = True

        tampered = ("00" + got["ciphertext"][2:]) if len(got["ciphertext"]) > 2 else "deadbeef"
        try:
            client.call(
                "hpke.open",
                {
                    "identity_id": "id-bob",
                    "encapsulated_key": sealed["encapsulated_key"],
                    "ciphertext": tampered,
                    "aad": "",
                },
            )
            report["checks"]["tamper_rejected"] = False
        except SidecarError:
            report["checks"]["tamper_rejected"] = True

        try:
            client.call("vault.server_decrypt", {"ciphertext": got["ciphertext"]})
            report["checks"]["server_decrypt_denied"] = False
        except SidecarError:
            report["checks"]["server_decrypt_denied"] = True

        try:
            eng.publish(
                "id-alice",
                {
                    "sender_identity_id": "id-alice",
                    "recipient_identity_id": "id-bob",
                    "source_domain_id": "dom-e2e",
                    "target_domain_id": "dom-e2e",
                    "plaintext": "must-fail",
                },
            )
            report["checks"]["no_plaintext_fallback"] = False
        except Exception:
            report["checks"]["no_plaintext_fallback"] = True

        created = client.call("mls.create", {"identity_id": "alice"})
        kp = client.call("mls.key_package", {"identity_id": "bob"})
        added = client.call(
            "mls.add",
            {"identity_id": "alice", "group_id": created["group_id"], "key_package": kp["key_package"]},
        )
        client.call("mls.join", {"identity_id": "bob", "welcome": added["welcome"]})
        welcome_ct = added["welcome"] if isinstance(added["welcome"], str) else base64.b64encode(json.dumps(added["welcome"]).encode()).decode()
        eng.publish(
            "id-alice",
            {
                "sender_identity_id": "id-alice",
                "recipient_identity_id": "id-bob",
                "source_domain_id": "dom-e2e",
                "target_domain_id": "dom-e2e",
                "channel_type": "group",
                "group_id": "grp-e2e",
                "message_type": "mls.welcome",
                "ciphertext": welcome_ct,
                "encryption_metadata": {"alg": "mls-welcome", "group_id": created["group_id"]},
            },
        )
        enc = client.call(
            "mls.encrypt",
            {
                "identity_id": "alice",
                "group_id": created["group_id"],
                "plaintext": base64.b64encode(b"group-secret").decode(),
            },
        )
        gpub = eng.publish(
            "id-alice",
            {
                "sender_identity_id": "id-alice",
                "source_domain_id": "dom-e2e",
                "target_domain_id": "dom-e2e",
                "channel_type": "group",
                "group_id": "grp-e2e",
                "message_type": "mls.application",
                "ciphertext": enc["ciphertext"],
                "encryption_metadata": {"alg": "mls", "group_id": created["group_id"]},
            },
        )
        report["checks"]["mls_publish"] = bool(gpub.get("ok"))
        dec = client.call(
            "mls.decrypt",
            {"identity_id": "bob", "group_id": created["group_id"], "ciphertext": enc["ciphertext"]},
        )
        report["checks"]["mls_member_decrypt"] = base64.b64decode(dec["plaintext"]) == b"group-secret"

        removed = client.call(
            "mls.remove",
            {"identity_id": "alice", "group_id": created["group_id"], "target_identity_id": "bob"},
        )
        enc2 = client.call(
            "mls.encrypt",
            {
                "identity_id": "alice",
                "group_id": created["group_id"],
                "plaintext": base64.b64encode(b"after-remove").decode(),
            },
        )
        eng.publish(
            "id-alice",
            {
                "sender_identity_id": "id-alice",
                "source_domain_id": "dom-e2e",
                "target_domain_id": "dom-e2e",
                "channel_type": "group",
                "group_id": "grp-e2e",
                "ciphertext": enc2["ciphertext"],
                "encryption_metadata": {"alg": "mls", "group_id": created["group_id"], "after_remove": True},
            },
        )
        try:
            client.call(
                "mls.decrypt",
                {"identity_id": "bob", "group_id": created["group_id"], "ciphertext": enc2["ciphertext"]},
            )
            report["checks"]["mls_removed_denied"] = False
        except SidecarError:
            report["checks"]["mls_removed_denied"] = True
        report["checks"]["mls_remove_meta"] = bool(removed)

        time.sleep(0.2)
        sealed2 = client.call(
            "hpke.seal",
            {
                "recipient_public_key": bob["public_key"],
                "aad": "",
                "plaintext": base64.b64encode(b"after-pause").decode(),
            },
        )
        pub2 = eng.publish(
            "id-alice",
            {
                "sender_identity_id": "id-alice",
                "recipient_identity_id": "id-bob",
                "source_domain_id": "dom-e2e",
                "target_domain_id": "dom-e2e",
                "ciphertext": sealed2["ciphertext"],
                "encryption_metadata": {
                    "alg": "HPKE",
                    "encapsulated_key": sealed2["encapsulated_key"],
                },
            },
        )
        opened2 = client.call(
            "hpke.open",
            {
                "identity_id": "id-bob",
                "encapsulated_key": sealed2["encapsulated_key"],
                "ciphertext": sealed2["ciphertext"],
                "aad": "",
            },
        )
        report["checks"]["recover_after_pause"] = pub2.get("ok") and base64.b64decode(opened2["plaintext"]) == b"after-pause"

        report["ok"] = all(bool(v) for v in report["checks"].values())
        report["sidecar"] = "real-endpoint-crypto-sidecar"
        report["note"] = "ciphertext routed via Pulse+NATS; decrypt only in sidecar"
    finally:
        eng.close()
        broker.close()
        proc.terminate()
        try:
            proc.wait(timeout=3)
        except Exception:
            proc.kill()
        tmp.cleanup()

    print(json.dumps(report, indent=2, ensure_ascii=False))
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
