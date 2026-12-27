#!/usr/bin/env python3
"""Prove a new data/.hms.key is flagged and the withdrawn blob is allowed.

Uses the repository gitleaks config. Secret bytes are not printed.
"""
from __future__ import annotations

import base64
import io
import os
import secrets
import shutil
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
GATE = ROOT / "scripts" / "gitleaks_gate.py"
CONFIG = ROOT / ".gitleaks.toml"


def _run_gitleaks(binary: str, source: Path, report: Path) -> None:
    completed = subprocess.run(
        [
            binary, "detect", "--no-git", "--source", str(source),
            "--config", str(CONFIG), "--exit-code", "0",
            "--report-format", "json", "--report-path", str(report),
        ],
        cwd=ROOT,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        check=False,
    )
    if completed.returncode != 0 or not report.is_file():
        raise SystemExit("gitleaks failed while checking the key allowlist")


def _gate(report: Path) -> int:
    completed = subprocess.run(
        [sys.executable, str(GATE), str(report)],
        cwd=ROOT,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        check=False,
    )
    return completed.returncode


def _historical_key() -> bytes:
    commits = subprocess.check_output(["git", "rev-list", "--all"], cwd=ROOT, text=True).split()
    for commit in commits:
        names = subprocess.check_output(
            ["git", "ls-tree", "-r", "--name-only", commit], cwd=ROOT, text=True
        ).splitlines()
        for name in names:
            if not name.endswith(".zip"):
                continue
            raw = subprocess.check_output(["git", "show", f"{commit}:{name}"], cwd=ROOT)
            if not zipfile.is_zipfile(io.BytesIO(raw)):
                continue
            with zipfile.ZipFile(io.BytesIO(raw)) as archive:
                for member in archive.namelist():
                    if Path(member).name == ".hms.key":
                        return archive.read(member)
    raise SystemExit("no historical .hms.key blob is available to test the allowlist")


def _scan(binary: str, payload: bytes) -> int:
    temp = Path(tempfile.mkdtemp(prefix="hms-key-allow-"))
    report = temp / "report.json"
    try:
        dest = temp / "data" / ".hms.key"
        dest.parent.mkdir()
        dest.write_bytes(payload)
        os.chmod(dest, 0o600)
        _run_gitleaks(binary, temp, report)
        return _gate(report)
    finally:
        shutil.rmtree(temp, ignore_errors=True)


def main(argv: list[str]) -> int:
    binary = argv[1] if len(argv) == 2 else "gitleaks"
    fresh = base64.urlsafe_b64encode(secrets.token_bytes(32))
    fresh_code = _scan(binary, fresh)
    if fresh_code == 0:
        print("a new data/.hms.key was not flagged", file=sys.stderr)
        return 1
    known_code = _scan(binary, _historical_key())
    if known_code != 0:
        print("the withdrawn installer key blob was not allowlisted", file=sys.stderr)
        return 1
    # The fresh report must have been a real finding, not a broken scan.
    print("Gitleaks allowlist self-check passed: a new data/.hms.key is flagged.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
