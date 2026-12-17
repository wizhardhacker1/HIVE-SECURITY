"""F1: authorized scan diff with host-supplied text encoded."""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MARKER = "hive-banner-marker-77"


def _result(banner: str, hosts: int = 1) -> dict:
    rows = []
    for index in range(hosts):
        rows.append(
            {
                "host": f"192.0.2.{index % 250}",
                "open_ports": [{"port": 80, "service": "http", "banner": banner if index == 0 else "ok"}],
            }
        )
    return {"hosts": rows}


def _scenarios() -> None:
    sys.path.insert(0, str(ROOT / "hive"))
    import app.main as main
    from fastapi.testclient import TestClient

    main.SCAN_WORKER_ENABLED = False
    data = Path(os.environ["HMS_DATA_DIR"])
    token = (data / ".hms_setup_token").read_text(encoding="utf-8").strip()
    password = "correct-horse-battery"
    with TestClient(main.app) as admin:
        created = admin.post(
            "/api/auth/setup",
            json={"username": "admin", "password": password, "setup_token": token},
        )
        assert created.status_code == 200, created.text
        csrf = created.json()["csrf_token"]
        viewer = admin.post(
            "/api/users",
            json={"username": "viewer-a", "password": password, "role": "viewer"},
            headers={"X-CSRF-Token": csrf},
        )
        assert viewer.status_code == 200, viewer.text

    def store(scan_id: str, created_at: str, banner: str, hosts: int = 1, raw: str | None = None) -> None:
        payload = raw if raw is not None else json.dumps(_result(banner, hosts))
        with main.conn() as con:
            con.execute(
                "insert into pentest_scans(id,name,target,profile,status,result_enc,created_by,created_at) values(?,?,?,?,?,?,?,?)",
                (scan_id, scan_id, "192.0.2.10", "quick", "complete", main.enc(payload), "admin", created_at),
            )

    store("scan-old", "2026-01-01 00:00:00", f"<b>{MARKER}</b>")
    store("scan-new", "2026-01-02 00:00:00", f"<b>{MARKER}-changed</b>")
    store("scan-bad", "2026-01-03 00:00:00", "", raw="[]")
    started = time.monotonic()
    store("scan-big-old", "2026-02-01 00:00:00", "plain", hosts=1024)
    store("scan-big-new", "2026-02-02 00:00:00", "plain-2", hosts=1024)
    assert time.monotonic() - started < 20

    with TestClient(main.app) as client:
        logged = client.post("/api/auth/login", json={"username": "viewer-a", "password": password})
        assert logged.status_code == 200, logged.text
        diff = client.get("/api/pentest-scans/scan-new/changes")
        assert diff.status_code == 200, diff.text
        body = diff.json()
        assert body["previous_scan_id"] == "scan-old"
        rendered = json.dumps(body["changes"])
        assert "<b>" not in rendered
        assert MARKER in rendered
        assert "&lt;b&gt;" in rendered
        assert body["changes"]["changed"], body
        assert body["changes"]["changed"][0]["state"] == "changed"
        missing = client.get("/api/pentest-scans/missing-scan/changes")
        assert missing.status_code == 404
        viewer_post = client.post("/api/pentest-scans/scan-new/changes")
        assert viewer_post.status_code in (403, 405)
    with TestClient(main.app) as admin:
        logged = admin.post("/api/auth/login", json={"username": "admin", "password": password})
        assert logged.status_code == 200, logged.text
        token_header = {"X-CSRF-Token": logged.json()["csrf_token"]}
        rejected = admin.post("/api/pentest-scans/scan-new/changes", headers=token_header)
        assert rejected.status_code == 405, rejected.text
        removed = admin.delete("/api/pentest-scans/scan-new/changes", headers=token_header)
        assert removed.status_code == 405, removed.text
        bad = admin.get("/api/pentest-scans/scan-bad/changes")
        assert bad.status_code == 422, bad.text
        assert "MALFORMED_RESULT" in bad.text
        assert "Traceback" not in bad.text
        began = time.monotonic()
        large = admin.get("/api/pentest-scans/scan-big-new/changes")
        elapsed = time.monotonic() - began
        assert large.status_code == 200, large.text
        assert elapsed < main.DIFF_BUDGET_SECONDS, elapsed
    blob = (data / "hive_mind_security.db").read_bytes()
    assert MARKER.encode() not in blob
    with main.conn() as con:
        tables = {row[0] for row in con.execute("select name from sqlite_master where type='table'")}
    assert "scan_diffs" not in tables


class ScanDiffTests(unittest.TestCase):
    def test_diff_encodes_banners_and_stays_within_budget(self):
        data = tempfile.mkdtemp(prefix="hive-f1-")
        self.addCleanup(shutil.rmtree, data, True)
        env = os.environ.copy()
        env["HMS_DATA_DIR"] = data
        env["HMS_ALLOWED_HOSTS"] = "testserver,localhost,127.0.0.1"
        env["HMS_DIFF_TEST"] = "1"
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
    if os.environ.get("HMS_DIFF_TEST") == "1":
        _scenarios()
    else:
        unittest.main()
