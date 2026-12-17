#!/usr/bin/env python3
"""Fail if a release zip contains key material, databases, bytecode, or a .env file."""
from __future__ import annotations

import hashlib
import sys
import zipfile
from pathlib import Path

COMPROMISED_KEY_SHA256 = "".join((
    "63528283",
    "7db04e52",
    "b1dfe7dc",
    "f7f57980",
    "89899e58",
    "051ee1b4",
    "0af4b515",
    "a91ab40c",
))


def _bad_member(name: str) -> str | None:
    parts = [part for part in name.split("/") if part]
    if not parts:
        return None
    if "__pycache__" in parts:
        return "bytecode directory"
    base = parts[-1]
    if base.endswith(".pyc") or base.endswith(".pyo"):
        return "bytecode file"
    if base.endswith(".key"):
        return "key file"
    if base.endswith(".db"):
        return "database file"
    if base == ".env":
        return "environment file"
    return None


def check_zip(path: Path) -> list[str]:
    problems: list[str] = []
    with zipfile.ZipFile(path) as zf:
        for info in zf.infolist():
            reason = _bad_member(info.filename)
            if reason:
                problems.append(f"{path.name}: {info.filename} ({reason})")
                continue
            if info.is_dir() or info.file_size > 4096:
                continue
            raw = zf.read(info)
            fingerprints = {hashlib.sha256(raw).hexdigest()}
            stripped = raw.strip()
            if stripped != raw:
                fingerprints.add(hashlib.sha256(stripped).hexdigest())
            if COMPROMISED_KEY_SHA256 in fingerprints:
                problems.append(f"{path.name}: {info.filename} matches the compromised key fingerprint")
    return problems


def main(argv: list[str]) -> int:
    if argv:
        paths = [Path(item) for item in argv]
    else:
        paths = sorted(Path(".").glob("HIVE_SECURITY_*.zip"))
    if not paths:
        print("No release archives to check.", file=sys.stderr)
        return 1
    problems: list[str] = []
    for path in paths:
        problems.extend(check_zip(path))
    if problems:
        print("Release archive check failed:", file=sys.stderr)
        for item in problems:
            print(f"  {item}", file=sys.stderr)
        return 1
    print(f"Release archive check passed ({len(paths)} archive(s)).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
