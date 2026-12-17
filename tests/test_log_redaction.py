"""I4: failure logs keep a canary secret out of the file."""
from __future__ import annotations

import asyncio
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CANARY = "canary-password-example"


def _scenarios() -> None:
    sys.path.insert(0, str(ROOT / "hive"))
    import app.main as main

    data = Path(os.environ["HMS_DATA_DIR"])
    log_path = data / "logs" / "hive.log"
    mode = stat.S_IMODE(log_path.stat().st_mode)
    assert mode == 0o600, oct(mode)
    with main.conn() as con:
        con.execute(
            "insert into scan_credentials(username,cred_type,target_username,secret_enc,domain,key_enc) values(?,?,?,?,?,?)",
            ("lab", "ssh", "root", main.enc(CANARY), "", ""),
        )
    cred = main._get_scan_credential("lab")
    assert cred["secret"] == CANARY
    main.logutil.logger().warning("failure %s", CANARY)
    main.audit("scan.target", "host\r\nFAKE-LINE injected")
    main.logutil.log_failure("ssh.failed", RuntimeError(CANARY), host="192.0.2.10")
    winrm_cred = dict(cred)
    winrm_cred["cred_type"] = "winrm"
    import winrm

    class BoomSession:
        def __init__(self, *args, **kwargs):
            raise RuntimeError(CANARY)

    winrm.Session = BoomSession
    main._credentialed_scan("192.0.2.11", winrm_cred)

    import httpx

    class BoomClient:
        def __init__(self, *args, **kwargs):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            return False

        async def get(self, *args, **kwargs):
            raise RuntimeError(CANARY)

        async def post(self, *args, **kwargs):
            raise RuntimeError(CANARY)

    httpx.AsyncClient = BoomClient
    asyncio.run(main.ai_status())

    async def boom(*args, **kwargs):
        raise RuntimeError(CANARY)

    main.send_test = boom

    class Note:
        message = "synthetic notice"

    try:
        asyncio.run(main.send_notification_test("smtp", Note()))
    except Exception:
        pass
    for handler in main.logutil.logger().handlers:
        handler.flush()

    def read_logs() -> str:
        chunks = []
        for path in log_path.parent.glob("hive.log*"):
            chunks.append(path.read_text(encoding="utf-8", errors="replace"))
        return "".join(chunks)

    early = read_logs()
    assert CANARY not in early
    assert "FAKE-LINE injected" in early
    assert "\nFAKE-LINE" not in early
    assert "\rFAKE" not in early
    for _ in range(40):
        main.logutil.logger().info("rotation pad")
    assert any(path.name.startswith("hive.log.") for path in log_path.parent.iterdir())
    assert CANARY not in read_logs()


class LogRedactionTests(unittest.TestCase):
    def test_canary_stays_out_of_logs(self):
        data = tempfile.mkdtemp(prefix="hive-i4-")
        self.addCleanup(shutil.rmtree, data, True)
        env = os.environ.copy()
        env["HMS_DATA_DIR"] = data
        env["HMS_ALLOWED_HOSTS"] = "testserver,localhost,127.0.0.1"
        env["HMS_LOG_MAX_BYTES"] = "400"
        env["HMS_LOG_TEST"] = "1"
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
    if os.environ.get("HMS_LOG_TEST") == "1":
        _scenarios()
    else:
        unittest.main()
