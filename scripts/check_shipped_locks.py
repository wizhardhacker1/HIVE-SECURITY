#!/usr/bin/env python3
"""Fail if a shipped requirements file is not the hash-locked file from requirements/."""
from __future__ import annotations

import sys
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
RUNTIME = ROOT / "requirements" / "runtime.lock"
WINDOWS = ROOT / "requirements" / "windows.lock"
HASH_MARK = "--hash=sha256:"


def _expected(archive_name: str) -> bytes:
    if "Windows" in archive_name:
        return WINDOWS.read_bytes()
    return RUNTIME.read_bytes()


def _requirement_members(names: list[str]) -> list[str]:
    found = []
    for name in names:
        base = name.rstrip("/").split("/")[-1]
        if base.startswith("requirements") and (base.endswith(".txt") or base.endswith(".lock")):
            found.append(name)
    return found


def main() -> int:
    problems: list[str] = []
    for path in (RUNTIME, WINDOWS):
        text = path.read_text(encoding="utf-8")
        if HASH_MARK not in text:
            problems.append(f"{path.relative_to(ROOT)} is not hash-locked")
    archives = sorted(ROOT.glob("HIVE_SECURITY_*.zip"))
    if len(archives) != 4:
        problems.append(f"expected 4 release zips, found {len(archives)}")
    for archive in archives:
        expected = _expected(archive.name)
        with zipfile.ZipFile(archive) as zf:
            members = _requirement_members(zf.namelist())
            if not members:
                problems.append(f"{archive.name}: no requirements file")
                continue
            for member in members:
                data = zf.read(member)
                if HASH_MARK.encode() not in data:
                    problems.append(f"{archive.name}: {member} is not hash-locked")
                elif data != expected:
                    label = "windows.lock" if "Windows" in archive.name else "runtime.lock"
                    problems.append(f"{archive.name}: {member} does not match requirements/{label}")
    if problems:
        print("Shipped lock check failed:", file=sys.stderr)
        for item in problems:
            print(f"  {item}", file=sys.stderr)
        return 1
    print(f"Shipped lock check passed ({len(archives)} archive(s)).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
