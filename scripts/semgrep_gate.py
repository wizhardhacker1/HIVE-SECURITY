#!/usr/bin/env python3
"""Fail when Semgrep reports an ERROR finding or a HIGH/CRITICAL impact.

Semgrep's CLI severity filter accepts INFO, WARNING, and ERROR. ERROR is its
highest bucket. Rules that Semgrep labels WARNING can still carry
metadata.impact HIGH, and those block as well.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path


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


def main() -> None:
    if len(sys.argv) != 2:
        raise SystemExit("usage: semgrep_gate.py REPORT.json")
    report = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
    results = report.get("results") or []
    blocked = [item for item in results if blocking(item)]
    if not blocked:
        print(f"Semgrep gate passed ({len(results)} non-blocking result(s)).")
        return
    print("Semgrep gate failed:", file=sys.stderr)
    for item in blocked:
        extra = item.get("extra") or {}
        path = item.get("path")
        line = (item.get("start") or {}).get("line")
        print(
            f"  {extra.get('severity')} {item.get('check_id')} {path}:{line}",
            file=sys.stderr,
        )
    raise SystemExit(1)


if __name__ == "__main__":
    main()
