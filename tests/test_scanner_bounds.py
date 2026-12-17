"""Guards for the Semgrep and CodeQL findings in the shared application."""
from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def _scenarios() -> None:
    sys.path.insert(0, str(ROOT / "hive"))
    import app.main as main

    source = (ROOT / "hive" / "app" / "main.py").read_text(encoding="utf-8")
    assert "ProgramFiles" not in source
    assert "AutoAddPolicy" not in source
    assert "minimum_version=ssl.TLSVersion.TLSv1_2" in source
    assert main._backup_name_ok("hive_ok.zip")
    assert not main._backup_name_ok("../hive.zip")
    assert not main._backup_name_ok("hive.zip/evil")
    assert not main._backup_name_ok("a" * 200 + ".zip")
    base = Path(os.environ["HMS_DATA_DIR"]) / "backups"
    inside = main._path_inside(base, base / "hive_ok.zip")
    assert inside.name == "hive_ok.zip"
    try:
        main._path_inside(base, base / ".." / "outside.zip")
    except Exception as exc:
        assert getattr(exc, "status_code", None) == 400
    else:
        raise SystemExit("path escape was accepted")
    try:
        main._bounded_pattern("(a+)+")
    except ValueError:
        pass
    else:
        raise SystemExit("nested repetition was accepted")
    assert main._bounded_pattern(r"error=\d+") == r"error=\d+"


class ScannerBoundTests(unittest.TestCase):
    def test_paths_tls_and_patterns_are_bounded(self):
        data = tempfile.mkdtemp(prefix="hive-bounds-")
        self.addCleanup(shutil.rmtree, data, True)
        env = os.environ.copy()
        env["HMS_DATA_DIR"] = data
        env["HMS_ALLOWED_HOSTS"] = "testserver,localhost,127.0.0.1"
        env["HMS_BOUNDS_TEST"] = "1"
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
    if os.environ.get("HMS_BOUNDS_TEST") == "1":
        _scenarios()
    else:
        unittest.main()
