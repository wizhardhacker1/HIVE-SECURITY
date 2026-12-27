#!/usr/bin/env python3
"""Hard gate for Trivy JSON.

Two callers share this file:

- `.github/workflows/security.yml` passes an ignore file and one or more
  reports. Every CRITICAL finding blocks, and a HIGH finding blocks when a
  fix exists. Unfixed HIGH findings are printed and do not fail that caller.
  Misconfiguration results block on HIGH and CRITICAL. The ignore file must
  be present, and every entry needs an unexpired exp: date and a non-empty
  justification.
- `security-gates` passes `--exceptions-summary`. Every CRITICAL or HIGH
  result blocks, including unfixed findings and misconfigurations, unless an
  active exception covers its id.
"""
from __future__ import annotations

import argparse
import json
import sys
from datetime import date, datetime
from pathlib import Path

_SCRIPTS = str(Path(__file__).resolve().parent)
if _SCRIPTS not in sys.path:
    sys.path.insert(0, _SCRIPTS)

from gate_exceptions import load_exceptions, matches

BLOCK = {"CRITICAL", "HIGH"}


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


def collect(report):
    findings = []
    for res in report.get("Results") or []:
        target = res.get("Target", "")
        for vuln in res.get("Vulnerabilities") or []:
            aliases = [str(a) for a in (vuln.get("VendorIDs") or [])]
            findings.append({
                "id": vuln.get("VulnerabilityID", ""),
                "aliases": aliases,
                "pkg": vuln.get("PkgName", ""),
                "installed": vuln.get("InstalledVersion", ""),
                "severity": str(vuln.get("Severity") or "UNKNOWN").upper(),
                "target": target,
                "title": vuln.get("Title") or vuln.get("VulnerabilityID") or "",
            })
        for misc in res.get("Misconfigurations") or []:
            ident = misc.get("ID") or misc.get("AVDID") or ""
            aliases = [misc.get("AVDID")] if misc.get("AVDID") and misc.get("AVDID") != ident else []
            findings.append({
                "id": ident,
                "aliases": [a for a in aliases if a],
                "pkg": "",
                "installed": "",
                "severity": str(misc.get("Severity") or "UNKNOWN").upper(),
                "target": target,
                "title": misc.get("Title") or misc.get("Message") or ident,
            })
    return findings


def covered(finding, exceptions):
    ids = [finding["id"], *finding["aliases"]]
    for ident in ids:
        exc = matches(ident, exceptions, package=finding["pkg"] or None)
        if exc:
            return exc
    return None


def security_main(argv: list[str]) -> int:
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


def deploy_main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("report")
    ap.add_argument("--exceptions-summary", required=True)
    args = ap.parse_args(argv[1:])
    exceptions = load_exceptions(args.exceptions_summary)
    with open(args.report, encoding="utf-8") as fh:
        findings = collect(json.load(fh))

    blocked = excepted = 0
    for finding in findings:
        if finding["severity"] not in BLOCK:
            continue
        where = finding["pkg"] or finding["target"]
        label = f"{finding['id']} {where} [{finding['severity']}] ({finding['target']}) {finding['title']}"
        exc = covered(finding, exceptions)
        if exc:
            excepted += 1
            print(f"::notice::{label}: covered by approved exception expiring {exc['expires']}")
            continue
        blocked += 1
        print(f"::error::{label}")
    print(
        f"Trivy gate: {len(findings)} result(s), {blocked} blocking CRITICAL/HIGH, "
        f"{excepted} covered by an active exception."
    )
    return 1 if blocked else 0


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv if argv is None else argv)
    if "--exceptions-summary" in argv:
        return deploy_main(argv)
    return security_main(argv)


if __name__ == "__main__":
    sys.exit(main())
