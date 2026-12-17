#!/usr/bin/env python3
"""SAST gate for Semgrep JSON.

Two callers share this file:

- `.github/workflows/security.yml` passes only the report. ERROR, HIGH, and
  CRITICAL block, including a WARNING whose metadata impact is HIGH or CRITICAL.
- `security-gates` passes `--exceptions-summary`. ERROR maps to HIGH, WARNING
  to MEDIUM, and INFO to LOW. HIGH and CRITICAL block unless an active
  exception id equals the check id. MEDIUM is a warning.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from gate_exceptions import load_exceptions, matches

MAP = {"ERROR": "HIGH", "WARNING": "MEDIUM", "INFO": "LOW"}


def _impacts(metadata: object) -> set[str]:
    if not isinstance(metadata, dict):
        return set()
    raw = metadata.get("impact")
    if raw is None:
        raw = metadata.get("security-severity")
    values = raw if isinstance(raw, list) else [raw]
    return {str(item).upper() for item in values if item}


def blocking(result: dict) -> bool:
    extra = result.get("extra") or {}
    severity = str(extra.get("severity") or "").upper()
    if severity in {"ERROR", "HIGH", "CRITICAL"}:
        return True
    return bool(_impacts(extra.get("metadata")) & {"HIGH", "CRITICAL"})


def severity(result):
    extra = result.get("extra") or {}
    raw = str(extra.get("severity", "INFO")).upper()
    meta = extra.get("metadata") or {}
    impact = str(meta.get("impact", "")).upper()
    if raw == "CRITICAL" or impact == "CRITICAL":
        return "CRITICAL"
    sev = MAP.get(raw, raw)
    if impact == "HIGH" and sev in ("HIGH", "MEDIUM", "LOW", "INFO"):
        return "HIGH"
    return sev


def security_main(argv: list[str]) -> int:
    if len(argv) != 2:
        print("usage: semgrep_gate.py REPORT.json", file=sys.stderr)
        return 2
    report = json.loads(Path(argv[1]).read_text(encoding="utf-8"))
    results = report.get("results") or []
    blocked = [item for item in results if blocking(item)]
    if not blocked:
        print(f"Semgrep gate passed ({len(results)} non-blocking result(s)).")
        return 0
    print("Semgrep gate failed:", file=sys.stderr)
    for item in blocked:
        extra = item.get("extra") or {}
        path = item.get("path")
        line = (item.get("start") or {}).get("line")
        print(
            f"  {extra.get('severity')} {item.get('check_id')} {path}:{line}",
            file=sys.stderr,
        )
    return 1


def deploy_main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("report")
    ap.add_argument("--exceptions-summary", required=True)
    ap.add_argument("--block", default="CRITICAL,HIGH")
    args = ap.parse_args(argv[1:])
    block = {s.strip().upper() for s in args.block.split(",") if s.strip()}
    exceptions = load_exceptions(args.exceptions_summary)

    with open(args.report, encoding="utf-8") as fh:
        data = json.load(fh)

    fatal = [e for e in data.get("errors", []) if str(e.get("level", "")).lower() in ("error", "fatal")]
    blocked = excepted = medium = 0
    for result in data.get("results", []):
        sev = severity(result)
        path = result.get("path", "")
        line = (result.get("start") or {}).get("line", 1)
        check = result.get("check_id", "")
        msg = (result.get("extra") or {}).get("message", check).replace("\n", " ")
        if sev in block:
            exc = matches(check, exceptions)
            if exc:
                excepted += 1
                print(f"::notice file={path},line={line}::[SAST {sev}] {check} covered until {exc['expires']}")
                continue
            blocked += 1
            print(f"::error file={path},line={line}::[SAST {sev}] {check}: {msg}")
        elif sev == "MEDIUM":
            medium += 1
            print(f"::warning file={path},line={line}::[SAST MEDIUM] {check}: {msg}")
    for err in fatal:
        print(f"::error::Semgrep error: {err.get('message')}")
    print(f"SAST gate: {blocked} blocking, {excepted} excepted, {medium} MEDIUM annotation(s).")
    return 1 if blocked or fatal else 0


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv if argv is None else argv)
    if "--exceptions-summary" in argv:
        return deploy_main(argv)
    return security_main(argv)


if __name__ == "__main__":
    sys.exit(main())
