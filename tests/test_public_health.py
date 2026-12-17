"""I3: /api/health is an exact public path with a minimal body."""
from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def _scenarios() -> None:
    sys.path.insert(0, str(ROOT / "hive"))
    import app.main as main
    from fastapi.testclient import TestClient

    assert main.is_public_path("/api/health")
    assert not main.is_public_path("/api/health/")
    assert not main.is_public_path("/api/Health")
    assert not main.is_public_path("/api/healthx")
    assert not main.is_public_path("/api/health/status")
    with TestClient(main.app, base_url="http://127.0.0.1") as client:
        ok = client.get("/api/health")
        assert ok.status_code == 200, ok.text
        body = ok.json()
        assert set(body) == {"status", "product"}
        assert "data_dir" not in body and "version" not in body and "database" not in body
        for path in ("/api/health/", "/api/Health", "/api/healthx", "/api/health/status", "/api/health/../system"):
            missed = client.get(path)
            assert missed.status_code == 401, (path, missed.status_code, missed.text)
        posted = client.post("/api/health")
        assert posted.status_code == 405, posted.text
    archive = ROOT / "HIVE_SECURITY_DOCKER_PODMAN_0_7_45.zip"
    with zipfile.ZipFile(archive) as zf:
        docker = zf.read("HIVE_SECURITY_DOCKER_PODMAN_0_7_45/hive/Dockerfile").decode()
    assert "http://127.0.0.1:8765/api/health" in docker


class PublicHealthTests(unittest.TestCase):
    def test_exact_health_path_and_minimal_body(self):
        data = tempfile.mkdtemp(prefix="hive-i3-")
        self.addCleanup(shutil.rmtree, data, True)
        env = os.environ.copy()
        env["HMS_DATA_DIR"] = data
        env.pop("HMS_ALLOWED_HOSTS", None)
        env["HMS_HEALTH_TEST"] = "1"
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        completed = subprocess.run(
            [sys.executable, str(Path(__file__).resolve())],
            cwd=ROOT,
            env=env,
            text=True,
            capture_output=True,
            check=False,
        )
        if completed.returncode != 0:
            self.fail(completed.stdout + "\n" + completed.stderr)


if __name__ == "__main__":
    if os.environ.get("HMS_HEALTH_TEST") == "1":
        _scenarios()
    else:
        unittest.main()
