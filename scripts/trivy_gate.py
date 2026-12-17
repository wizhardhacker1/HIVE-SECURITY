#!/usr/bin/env python3
"""Fail Trivy JSON on every CRITICAL finding and on HIGH findings that have a fix.

Also checks security/trivyignore: every entry needs an unexpired exp: date.
An empty ignore file is valid.
"""
from __future__ import annotations

import json
import sys
from datetime import date, datetime
from pathlib import Path


def check_ignore(path: Path, today: date) -> list[str]:
    if not path.is_file():
        return [f"missing ignore file {path}"]
    problems: list[str] = []
    for lineno, raw in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split()
        if len(parts) != 2 or not parts[1].startswith("exp:"):
            problems.append(f"{path}:{lineno}: exception must be 'ID exp:YYYY-MM-DD'")
            continue
        try:
            expires = datetime.strptime(parts[1][4:], "%Y-%m-%d").date()
        except ValueError:
            problems.append(f"{path}:{lineno}: expiry is not YYYY-MM-DD")
            continue
        if expires < today:
            problems.append(f"{path}:{lineno}: exception {parts[0]} expired on {expires.isoformat()}")
    return problems


def blocking(vuln: dict) -> str | None:
    severity = str(vuln.get("Severity") or "").upper()
    fixed = str(vuln.get("FixedVersion") or "").strip()
    status = str(vuln.get("Status") or "").lower()
    has_fix = bool(fixed) or status == "fixed"
    vid = vuln.get("VulnerabilityID") or vuln.get("PkgName") or "finding"
    pkg = vuln.get("PkgName") or ""
    label = f"{vid} {pkg} {severity}".strip()
    if severity == "CRITICAL":
        return label
    if severity == "HIGH" and has_fix:
        return label
    return None


def findings_from_report(path: Path) -> list[str]:
    data = json.loads(path.read_text(encoding="utf-8"))
    found: list[str] = []
    for result in data.get("Results") or []:
        target = result.get("Target") or path.name
        for vuln in result.get("Vulnerabilities") or []:
            label = blocking(vuln)
            if label:
                found.append(f"{target}: {label}")
    return found


def main(argv: list[str]) -> int:
    if len(argv) < 3:
        print("usage: trivy_gate.py IGNORE_FILE REPORT.json ...", file=sys.stderr)
        return 2
    ignore = Path(argv[1])
    problems = check_ignore(ignore, date.today())
    for report in argv[2:]:
        problems.extend(findings_from_report(Path(report)))
    if problems:
        print("Trivy gate failed:", file=sys.stderr)
        for item in problems:
            print(f"  {item}", file=sys.stderr)
        return 1
    print(f"Trivy gate passed ({len(argv) - 2} report(s); no active exceptions).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
