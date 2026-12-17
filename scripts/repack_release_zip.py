#!/usr/bin/env python3
"""Rebuild a release zip from an extracted tree.

Unchanged members keep their original ZipInfo metadata. New members are added
deflated. Key files, databases, bytecode, and .env files are left out.
"""
from __future__ import annotations

import sys
import zipfile
from pathlib import Path


def drop(name: str) -> bool:
    parts = [part for part in name.split("/") if part]
    if not parts:
        return False
    if "__pycache__" in parts:
        return True
    base = parts[-1]
    if base.endswith(".pyc") or base.endswith(".pyo"):
        return True
    if base.endswith(".key") or base.endswith(".db"):
        return True
    return base == ".env"


def clone(info: zipfile.ZipInfo) -> zipfile.ZipInfo:
    cloned = zipfile.ZipInfo(filename=info.filename, date_time=info.date_time)
    cloned.compress_type = info.compress_type
    cloned.external_attr = info.external_attr
    cloned.create_system = info.create_system
    cloned.internal_attr = info.internal_attr
    cloned.flag_bits = info.flag_bits & ~0x8
    return cloned


def repack(original: Path, extract_root: Path, dest: Path) -> None:
    with zipfile.ZipFile(original) as zin, zipfile.ZipFile(dest, "w") as zout:
        original_names = {info.filename for info in zin.infolist()}
        for info in zin.infolist():
            if drop(info.filename):
                continue
            if info.is_dir() or info.filename.endswith("/"):
                zout.writestr(clone(info), b"")
                continue
            disk = extract_root / info.filename
            data = disk.read_bytes() if disk.is_file() else zin.read(info)
            zout.writestr(clone(info), data)
        for disk in sorted(extract_root.rglob("*")):
            if not disk.is_file():
                continue
            rel = disk.relative_to(extract_root).as_posix()
            if rel in original_names or drop(rel):
                continue
            info = zipfile.ZipInfo(rel, date_time=(2026, 12, 17, 6, 30, 0))
            info.compress_type = zipfile.ZIP_DEFLATED
            info.create_system = 3
            mode = 0o100755 if disk.stat().st_mode & 0o111 else 0o100644
            info.external_attr = mode << 16
            zout.writestr(info, disk.read_bytes())
    with zipfile.ZipFile(dest) as zf:
        bad = zf.testzip()
        if bad:
            raise SystemExit(f"{dest} failed zip test at {bad}")


def main() -> None:
    if len(sys.argv) != 4:
        raise SystemExit("usage: repack_release_zip.py ORIGINAL EXTRACT_ROOT DEST")
    repack(Path(sys.argv[1]), Path(sys.argv[2]), Path(sys.argv[3]))


if __name__ == "__main__":
    main()
