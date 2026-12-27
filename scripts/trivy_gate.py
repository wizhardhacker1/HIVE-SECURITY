#!/usr/bin/env python3
"""Fail Trivy JSON on every CRITICAL finding and on HIGH findings that have a fix.

Misconfiguration results block on HIGH and CRITICAL. Vulnerability HIGH
results still block only when a fix is available.

security/trivyignore: every entry needs an unexpired exp: date and a
non-empty justification. An empty ignore file is valid.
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
        parts = line.split(None, 2)
        if len(parts) < 3 or not parts[1].startswith("exp:") or not parts[2].startswith("justification:"):
            problems.append(
                f"{path}:{lineno}: exception must be 'ID exp:YYYY-MM-DD justification: reason'"
            )
            continue
        reason = parts[2][len("justification:"):].strip()
        if not reason:
            problems.append(f"{path}:{lineno}: justification is empty")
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


def misconfig_blocking(item: dict) -> str | None:
    severity = str(item.get("Severity") or "").upper()
    status = str(item.get("Status") or "FAIL").upper()
    if status not in {"FAIL", ""}:
        return None
    if severity not in {"HIGH", "CRITICAL"}:
        return None
    vid = item.get("ID") or item.get("AVDID") or "misconfig"
    title = item.get("Title") or ""
    return f"{vid} {title} {severity}".strip()


def walk(path: Path) -> tuple[list[str], list[str]]:
    data = json.loads(path.read_text(encoding="utf-8"))
    blocked: list[str] = []
    unfixed_high: list[str] = []
    for result in data.get("Results") or []:
        target = result.get("Target") or path.name
        for vuln in result.get("Vulnerabilities") or []:
            label = blocking(vuln)
            if label:
                blocked.append(f"{target}: {label}")
                continue
            severity = str(vuln.get("Severity") or "").upper()
            if severity == "HIGH":
                vid = vuln.get("VulnerabilityID") or "finding"
                pkg = vuln.get("PkgName") or ""
                unfixed_high.append(f"{target}: {vid} {pkg} HIGH unfixed")
        for item in result.get("Misconfigurations") or []:
            label = misconfig_blocking(item)
            if label:
                blocked.append(f"{target}: {label}")
    return blocked, unfixed_high


def main(argv: list[str]) -> int:
    if len(argv) < 3:
        print("usage: trivy_gate.py IGNORE_FILE REPORT.json ...", file=sys.stderr)
        return 2
    ignore = Path(argv[1])
    problems = check_ignore(ignore, date.today())
    unfixed: list[str] = []
    for report in argv[2:]:
        blocked, leftover = walk(Path(report))
        problems.extend(blocked)
        unfixed.extend(leftover)
    for item in unfixed:
        print(f"Trivy remaining {item}")
    if problems:
        print("Trivy gate failed:", file=sys.stderr)
        for item in problems:
            print(f"  {item}", file=sys.stderr)
        return 1
    print(f"Trivy gate passed ({len(argv) - 2} report(s); no active exceptions).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
