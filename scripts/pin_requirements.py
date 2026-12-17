#!/usr/bin/env python3
"""Resolve requirements ranges to the versions pip would install.

Trivy does not evaluate unpinned ranges, so the dependency gate scans these
pins. The release archives are not modified.
"""
import argparse
import hashlib
import json
import subprocess
import sys
from pathlib import Path


def requirements_files(root):
    return sorted(path for path in Path(root).rglob("requirements*.txt") if path.is_file())


def resolve(path, report_path):
    cmd = [
        sys.executable, "-m", "pip", "install",
        "--disable-pip-version-check",
        "--dry-run", "--ignore-installed",
        "--report", str(report_path),
        "-r", str(path),
    ]
    proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
    if proc.returncode != 0 or not report_path.is_file():
        sys.stderr.write(proc.stdout[-4000:])
        sys.stderr.write(proc.stderr[-4000:])
        print(f"::error::pip could not resolve {path}", file=sys.stderr)
        return None
    data = json.loads(report_path.read_text(encoding="utf-8"))
    pins = set()
    for item in data.get("install") or []:
        meta = item.get("metadata") or {}
        name, version = meta.get("name"), meta.get("version")
        if name and version:
            pins.add(f"{name}=={version}")
    report_path.unlink(missing_ok=True)
    if not pins:
        print(f"::error::pip resolved no packages for {path}", file=sys.stderr)
        return None
    return sorted(pins)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--root", required=True)
    ap.add_argument("--out", required=True)
    args = ap.parse_args()
    files = requirements_files(args.root)
    if not files:
        print("::error::no requirements files to resolve", file=sys.stderr)
        return 1
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    failed = 0
    for req in files:
        digest = hashlib.sha256(str(req).encode()).hexdigest()[:12]
        pins = resolve(req, out / f"{digest}.json")
        if pins is None:
            failed += 1
            continue
        # Trivy only treats a file named requirements.txt as a Python manifest.
        pinned_dir = out / digest
        pinned_dir.mkdir(parents=True, exist_ok=True)
        (pinned_dir / "requirements.txt").write_text("\n".join(pins) + "\n", encoding="utf-8")
        (pinned_dir / "source.txt").write_text(str(req) + "\n", encoding="utf-8")
        print(f"Resolved {req} ({len(pins)} packages)")
    if failed:
        print(f"::error::{failed} requirements file(s) could not be resolved")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
