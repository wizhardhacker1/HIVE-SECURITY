#!/usr/bin/env python3
"""Write historical .hms.key members to a tree for gitleaks.

Every copy in this repository's history is the same withdrawn installer key.
A member whose SHA-256 is not that fingerprint fails the job. The key bytes
are not printed.
"""
from __future__ import annotations

import hashlib
import io
import subprocess
import sys
import zipfile
from pathlib import Path

FINGERPRINT = "".join((
    "63528283",
    "7db04e52",
    "b1dfe7dc",
    "f7f57980",
    "89899e58",
    "051ee1b4",
    "0af4b515",
    "a91ab40c",
))


def main(argv: list[str]) -> int:
    if len(argv) != 2:
        print("usage: materialize_historical_keys.py OUT_DIR", file=sys.stderr)
        return 2
    out = Path(argv[1])
    out.mkdir(parents=True, exist_ok=True)
    commits = subprocess.check_output(["git", "rev-list", "--all"], text=True).split()
    written = 0
    for commit in commits:
        names = subprocess.check_output(
            ["git", "ls-tree", "-r", "--name-only", commit], text=True
        ).splitlines()
        for name in names:
            if not name.endswith(".zip"):
                continue
            raw = subprocess.check_output(["git", "show", f"{commit}:{name}"])
            if not zipfile.is_zipfile(io.BytesIO(raw)):
                continue
            with zipfile.ZipFile(io.BytesIO(raw)) as zf:
                for member in zf.namelist():
                    if Path(member).name != ".hms.key":
                        continue
                    blob = zf.read(member)
                    digest = hashlib.sha256(blob).hexdigest()
                    if digest != FINGERPRINT:
                        print(
                            f"historical key {commit[:12]}:{name}:{member} is not the withdrawn installer blob",
                            file=sys.stderr,
                        )
                        return 1
                    dest = out / commit / member
                    dest.parent.mkdir(parents=True, exist_ok=True)
                    dest.write_bytes(blob)
                    written += 1
    if written == 0:
        print("No historical .hms.key members were found.", file=sys.stderr)
        return 1
    print(f"Materialized {written} historical .hms.key member(s) for gitleaks.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
