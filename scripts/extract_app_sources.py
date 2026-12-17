#!/usr/bin/env python3
"""Extract application source from release zips for CI scanners."""
from __future__ import annotations

import zipfile
from pathlib import Path

SUFFIXES = {".py", ".txt", ".lock", ".yaml", ".yml", ".sh", ".ps1", ".Dockerfile"}
NAMES = {"Dockerfile", ".dockerignore", "compose.yaml", "compose.standalone-macvlan.yaml", ".env.example"}


def wanted(name: str) -> bool:
    parts = name.split("/")
    if "__pycache__" in parts or name.endswith(".pyc"):
        return False
    base = parts[-1]
    return base in NAMES or Path(base).suffix in SUFFIXES


def main() -> None:
    dest = Path("scan-src")
    if dest.exists():
        for child in sorted(dest.rglob("*"), reverse=True):
            if child.is_file():
                child.unlink()
            elif child.is_dir():
                child.rmdir()
    dest.mkdir(parents=True, exist_ok=True)
    for archive in sorted(Path(".").glob("HIVE_SECURITY_*.zip")):
        with zipfile.ZipFile(archive) as zf:
            for info in zf.infolist():
                if info.is_dir() or not wanted(info.filename):
                    continue
                target = dest / archive.stem / info.filename
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(zf.read(info))
    print(f"Extracted application source under {dest}")


if __name__ == "__main__":
    main()
