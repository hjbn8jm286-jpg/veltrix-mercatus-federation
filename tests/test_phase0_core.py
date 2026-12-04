"""Core health/config/HTTP smoke tests (Phase 0 surface retained in Phase 1)."""
from __future__ import annotations

import json
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "core"))

from veltrix_federation_core.config import config_digest, load_config  # noqa: E402
from veltrix_federation_core.server import build_health, create_server  # noqa: E402


class TestConfig(unittest.TestCase):
    def test_load_default_yaml(self):
        cfg = load_config(ROOT / "config" / "default.yaml")
        self.assertEqual(cfg["project"]["name"], "veltrix-federation")
        self.assertEqual(cfg["server"]["host"], "127.0.0.1")
        self.assertFalse(cfg["server"]["bind_public"])
        self.assertFalse(cfg["security"]["allow_remote_commands"])

    def test_load_json(self):
        cfg = load_config(ROOT / "config" / "default.json")
        self.assertEqual(cfg["project"]["phase"], 6)
        self.assertTrue(len(config_digest(cfg)) == 16)

    def test_health_payload(self):
        cfg = load_config(ROOT / "config" / "default.json")
        h = build_health(cfg)
        self.assertTrue(h["ok"])
        self.assertEqual(h["phase"], 6)
        self.assertIn("version", h)
        self.assertIn("config_digest", h)
        self.assertEqual(h["security"]["allow_remote_commands"], False)
        self.assertEqual(h["genesis"]["identity_crypto"], "phase2-identity-0.1.0")
        self.assertEqual(h["identity"]["version"], "0.1.0")
        self.assertEqual(h["pulse"]["version"], "0.1.1")


class TestHttpServer(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cfg = load_config(ROOT / "config" / "default.json")
        cfg = json.loads(json.dumps(cfg))
        cfg["server"]["port"] = 18787
        cls._tmpdir = tempfile.TemporaryDirectory()
        cfg["genesis"]["data_dir"] = cls._tmpdir.name
        cls.cfg = cfg
        cls.httpd = create_server(cfg)
        cls.thread = threading.Thread(target=cls.httpd.serve_forever, daemon=True)
        cls.thread.start()
        time.sleep(0.2)

    @classmethod
    def tearDownClass(cls):
        cls.httpd.shutdown()
        cls.httpd.server_close()
        cls._tmpdir.cleanup()

    def _get(self, path: str) -> dict:
        url = f"http://127.0.0.1:18787{path}"
        with urllib.request.urlopen(url, timeout=3) as resp:
            return json.loads(resp.read().decode("utf-8"))

    def test_health(self):
        body = self._get("/health")
        self.assertTrue(body["ok"])
        self.assertEqual(body["service"], "veltrix-federation-core")
        self.assertEqual(body["phase"], 6)
        self.assertIn("pulse", body)

    def test_version(self):
        body = self._get("/version")
        self.assertTrue(body["ok"])
        self.assertIn("0.1.0", body["version"])

    def test_404(self):
        with self.assertRaises(urllib.error.HTTPError) as ctx:
            self._get("/nope")
        self.assertEqual(ctx.exception.code, 404)


if __name__ == "__main__":
    unittest.main()
