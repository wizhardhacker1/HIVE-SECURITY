"""I1: one application source tree for the four installer packages."""
from __future__ import annotations

import hashlib
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from scripts.build_installers import (  # noqa: E402
    PLATFORMS,
    assert_tree_shippable,
    forbidden_reason,
    verify_archives,
)


class SingleSourceTests(unittest.TestCase):
    def test_packaging_rejects_a_key_file(self):
        self.assertEqual(forbidden_reason("payload/data/.hms.key"), "key file")
        self.assertEqual(forbidden_reason("app/__pycache__/main.pyc"), "bytecode directory")
        self.assertEqual(forbidden_reason("app/mod.pyc"), "bytecode file")
        self.assertEqual(forbidden_reason("data/hive.db"), "database file")
        self.assertEqual(forbidden_reason("app/.env"), "environment file")
        self.assertIsNone(forbidden_reason("app/main.py"))
        tmp = Path(tempfile.mkdtemp(prefix="hive-pack-"))
        self.addCleanup(shutil.rmtree, tmp, True)
        planted = tmp / "data" / ".hms.key"
        planted.parent.mkdir()
        planted.write_bytes(b"dummy-not-a-real-key")
        with self.assertRaises(SystemExit):
            assert_tree_shippable(tmp)

    def test_archives_are_built_from_one_tree(self):
        verify_archives()
        blobs = []
        for platform in PLATFORMS:
            with zipfile.ZipFile(ROOT / platform["archive"]) as zf:
                blobs.append(zf.read(f"{platform['app_dir']}/main.py"))
                blobs.append(zf.read(f"{platform['app_dir']}/providers.py"))
                blobs.append(zf.read(f"{platform['app_dir']}/static/app.js"))
        self.assertEqual(len({blobs[0], blobs[3], blobs[6], blobs[9]}), 1)
        self.assertEqual(len(set(blobs[1::3])), 1)
        self.assertEqual(len(set(blobs[2::3])), 1)

    def test_checksum_rejects_a_changed_byte(self):
        path = ROOT / PLATFORMS[0]["archive"]
        published = None
        for line in (ROOT / "checksums" / "SHA256SUMS").read_text(encoding="utf-8").splitlines():
            if line.endswith(path.name):
                published = line.split()[0]
        self.assertIsNotNone(published)
        original = path.read_bytes()
        self.assertEqual(hashlib.sha256(original).hexdigest(), published)
        altered = bytearray(original)
        altered[-20] ^= 0x01
        self.assertNotEqual(hashlib.sha256(altered).hexdigest(), published)

    def test_loopback_defaults_and_host_check(self):
        env = os.environ.copy()
        env.pop("HMS_ALLOWED_HOSTS", None)
        env.pop("HMS_OLLAMA_URL", None)
        env.pop("OLLAMA_HOST", None)
        env.pop("HMS_OLLAMA_MODEL", None)
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        env["HMS_DATA_DIR"] = tempfile.mkdtemp(prefix="hive-i1-")
        self.addCleanup(shutil.rmtree, env["HMS_DATA_DIR"], True)
        script = r"""
import os, sys
from pathlib import Path
root = Path(sys.argv[1])
sys.path.insert(0, str(root / "hive"))
import app.main as main
from fastapi.testclient import TestClient
assert main.ALLOWED_HOSTS == {"127.0.0.1", "localhost", "::1"}, main.ALLOWED_HOSTS
assert main.OLLAMA_BASE == "http://127.0.0.1:11434"
assert main.OLLAMA_MODEL == "llama3.2:3b"
assert main.VERSION == "0.8.0"
assert main.is_public_path("/api/health")
assert not main.is_public_path("/api/health/")
assert not main.is_public_path("/api/healthx")
assert main.request_hostname("[::1]:8765") == "::1"
assert main.request_hostname("127.0.0.1:8765") == "127.0.0.1"
with TestClient(main.app, base_url="http://127.0.0.1") as client:
    ok = client.get("/api/health")
    assert ok.status_code == 200, ok.text
    foreign = client.get("/api/health", headers={"host": "evil.example"})
    assert foreign.status_code == 400, foreign.status_code
    local_v6 = client.get("/api/health", headers={"host": "[::1]:8765"})
    assert local_v6.status_code == 200, local_v6.text
routes = sorted((tuple(sorted(getattr(route, "methods", []) or [])), getattr(route, "path", "")) for route in main.app.routes)
print(len(routes))
"""
        completed = subprocess.run(
            [sys.executable, "-c", script, str(ROOT)],
            cwd=ROOT,
            env=env,
            text=True,
            capture_output=True,
            check=False,
        )
        if completed.returncode != 0:
            self.fail(completed.stdout + "\n" + completed.stderr)
        launcher = (ROOT / "hive" / "run.py").read_text(encoding="utf-8")
        self.assertIn('DEFAULT_BIND_HOST = "127.0.0.1"', launcher)


if __name__ == "__main__":
    unittest.main()
