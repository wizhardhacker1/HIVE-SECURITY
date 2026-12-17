"""I2: queued scans, per-user limits, and a fail-closed worker."""
from __future__ import annotations

import os
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CANARY = "canary-password-example"


def _scenarios() -> None:
    sys.path.insert(0, str(ROOT / "hive"))
    import app.main as main
    from fastapi.testclient import TestClient

    main.SCAN_WORKER_ENABLED = False
    data = Path(os.environ["HMS_DATA_DIR"])
    token = (data / ".hms_setup_token").read_text(encoding="utf-8").strip()
    password = "correct-horse-battery"

    def csrf(client: TestClient) -> str:
        return client.cookies.get("hms_session") and client.get("/api/auth/me").json()["csrf_token"]

    with TestClient(main.app) as admin:
        created = admin.post(
            "/api/auth/setup",
            json={"username": "admin", "password": password, "setup_token": token},
        )
        assert created.status_code == 200, created.text
        admin_csrf = created.json()["csrf_token"]

        def add_user(name: str, role: str) -> None:
            response = admin.post(
                "/api/users",
                json={"username": name, "password": password, "role": role},
                headers={"X-CSRF-Token": admin_csrf},
            )
            assert response.status_code == 200, response.text

        add_user("analyst-a", "analyst")
        add_user("analyst-b", "analyst")
        add_user("viewer-a", "viewer")
        saved = admin.patch(
            "/api/users/analyst-a/scan-credentials",
            json={"cred_type": "ssh", "target_username": "lab", "secret": CANARY, "verify_host_key": True},
            headers={"X-CSRF-Token": admin_csrf},
        )
        assert saved.status_code == 200, saved.text

    def login(name: str) -> tuple[TestClient, str]:
        client = TestClient(main.app)
        response = client.post("/api/auth/login", json={"username": name, "password": password})
        assert response.status_code == 200, response.text
        return client, response.json()["csrf_token"]

    analyst_a, csrf_a = login("analyst-a")
    analyst_b, csrf_b = login("analyst-b")
    viewer, csrf_v = login("viewer-a")
    try:
        denied = viewer.post(
            "/api/pentest-scans",
            json={"target": "192.0.2.9", "authorized": True, "profile": "quick"},
            headers={"X-CSRF-Token": csrf_v},
        )
        assert denied.status_code == 403, denied.text
        other = analyst_a.post(
            "/api/pentest-scans",
            json={"target": "192.0.2.10", "authorized": True, "profile": "quick", "credential_user": "analyst-b"},
            headers={"X-CSRF-Token": csrf_a},
        )
        assert other.status_code == 403, other.text
        queued = []
        for host in ("192.0.2.10", "192.0.2.11", "192.0.2.12"):
            response = analyst_a.post(
                "/api/pentest-scans",
                json={"target": host, "authorized": True, "profile": "quick", "credential_user": "analyst-a"},
                headers={"X-CSRF-Token": csrf_a},
            )
            assert response.status_code == 200, response.text
            body = response.json()
            assert body["status"] == "queued" and body["scan_id"] and body["job_id"]
            assert "summary" not in body
            queued.append(body)
        limited = analyst_a.post(
            "/api/pentest-scans",
            json={"target": "192.0.2.13", "authorized": True, "profile": "quick"},
            headers={"X-CSRF-Token": csrf_a},
        )
        assert limited.status_code == 429, limited.text
        other_ok = analyst_b.post(
            "/api/pentest-scans",
            json={"target": "192.0.2.20", "authorized": True, "profile": "quick"},
            headers={"X-CSRF-Token": csrf_b},
        )
        assert other_ok.status_code == 200, other_ok.text
        calls = []

        def explode(scan_id, request, actor, hosts=None):
            calls.append(list(hosts or []))
            raise RuntimeError(CANARY)

        main._run_builtin_scan = explode
        with sqlite3.connect(data / "hive_mind_security.db") as con:
            con.execute("update users set enabled=0 where username='analyst-a'")
        ran = main.run_due_jobs(limit=10)
        assert ran == 4, ran
        assert calls == [["192.0.2.20"]], calls
        blob = (data / "hive_mind_security.db").read_bytes()
        assert CANARY.encode() not in blob
        with sqlite3.connect(data / "hive_mind_security.db") as con:
            rows = con.execute("select owner,status,error_code from scan_jobs").fetchall()
            codes = {row[2] for row in rows if row[0] == "analyst-a"}
            assert codes == {"AUTH_REVOKED"}, rows
            failed = con.execute("select error_code from scan_jobs where owner='analyst-b'").fetchone()[0]
            assert failed == "SCAN_FAILED", failed
            stored = " ".join(row[0] or "" for row in con.execute("select summary_json from pentest_scans").fetchall())
            details = " ".join(row[0] or "" for row in con.execute("select detail from audit").fetchall())
        assert CANARY not in stored and CANARY not in details
        assert "AUTH_REVOKED" in details and "SCAN_FAILED" in details
        with TestClient(main.app) as admin:
            admin.post("/api/auth/login", json={"username": "admin", "password": password})
            status = admin.get("/api/system")
            assert status.status_code == 200, status.text
            assert status.json()["failed_jobs"] >= 4
            assert status.json()["operator_alerts"] >= 4
        with sqlite3.connect(data / "hive_mind_security.db") as con:
            con.execute("update users set enabled=1 where username='analyst-a'")
            con.execute("update scan_jobs set status='complete' where owner='analyst-a'")
        fresh = analyst_a.post(
            "/api/pentest-scans",
            json={"target": "192.0.2.30", "authorized": True, "profile": "quick"},
            headers={"X-CSRF-Token": csrf_a},
        )
        assert fresh.status_code == 200, fresh.text
        with sqlite3.connect(data / "hive_mind_security.db") as con:
            con.execute("update scan_jobs set hosts_json=? where scan_id=?", ('["192.0.2.50"]', fresh.json()["scan_id"]))
        seen = []

        def record(scan_id, request, actor, hosts=None):
            seen.append(list(hosts or []))
            with main.conn() as c:
                c.execute(
                    "update pentest_scans set status='complete',summary_json='{}',finished_at=CURRENT_TIMESTAMP where id=?",
                    (scan_id,),
                )
            return {"summary": {"hosts": len(hosts or [])}}

        main._run_builtin_scan = record
        assert main.run_due_jobs(limit=5) == 1
        assert seen == [["192.0.2.50"]], seen
        main._enqueue_scheduled({"id": 9, "name": "nightly", "target": "192.0.2.40", "profile": "quick", "credential_user": "", "interval_hours": 24, "created_by": ""})
        with sqlite3.connect(data / "hive_mind_security.db") as con:
            detail = con.execute("select detail from audit where action='scheduled_scan.failed' order by id desc limit 1").fetchone()[0]
        assert detail == "9:NO_OWNER", detail
        assert CANARY not in detail

        def writer(i: int) -> None:
            with main.conn() as c:
                c.execute(
                    "insert into audit(action,detail,actor,source_ip) values(?,?,?,?)",
                    ("queue.write", str(i), "tester", "local"),
                )

        threads = [threading.Thread(target=writer, args=(i,)) for i in range(12)]
        threads.append(threading.Thread(target=lambda: main._backup_archive("queue_test")))
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        with sqlite3.connect(data / "hive_mind_security.db") as con:
            count = con.execute("select count(*) from audit where action='queue.write'").fetchone()[0]
        assert count == 12, count
    finally:
        analyst_a.close()
        analyst_b.close()
        viewer.close()


class ScanQueueTests(unittest.TestCase):
    def test_queue_limits_recheck_and_backup(self):
        data = tempfile.mkdtemp(prefix="hive-i2-")
        self.addCleanup(shutil.rmtree, data, True)
        env = os.environ.copy()
        env["HMS_DATA_DIR"] = data
        env["HMS_ALLOWED_HOSTS"] = "testserver,localhost,127.0.0.1"
        env["HMS_QUEUE_TEST"] = "1"
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        env.pop("HMS_HTTPS", None)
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
    if os.environ.get("HMS_QUEUE_TEST") == "1":
        _scenarios()
    else:
        unittest.main()
