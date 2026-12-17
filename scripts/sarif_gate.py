#!/usr/bin/env python3
"""Fail when a SARIF file contains a high or critical alert.

GitHub's scale: critical is security-severity >= 9.0, high is >= 7.0.
A result with level "error" and no security-severity is treated as high.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path


def _score(result: dict) -> float | None:
    props = result.get("properties") or {}
    raw = props.get("security-severity")
    if raw is None:
        return None
    try:
        return float(raw)
    except (TypeError, ValueError):
        return None


def _blocking(result: dict) -> str | None:
    score = _score(result)
    level = str(result.get("level") or "").lower()
    rule = ((result.get("ruleId") or result.get("rule") or {}) if isinstance(result.get("rule"), dict) else result.get("ruleId")) or "alert"
    if isinstance(rule, dict):
        rule = rule.get("id") or "alert"
    if score is not None and score >= 9.0:
        return f"critical {rule} ({score})"
    if score is not None and score >= 7.0:
        return f"high {rule} ({score})"
    if score is None and level == "error":
        return f"high {rule} (level=error)"
    return None


def scan_file(path: Path) -> list[str]:
    data = json.loads(path.read_text(encoding="utf-8"))
    found: list[str] = []
    for run in data.get("runs") or []:
        for result in run.get("results") or []:
            label = _blocking(result)
            if label:
                found.append(f"{path}: {label}")
    return found


def main(argv: list[str]) -> int:
    if len(argv) != 2:
        print("usage: sarif_gate.py RESULTS_DIR", file=sys.stderr)
        return 2
    root = Path(argv[1])
    files = sorted(root.rglob("*.sarif")) if root.is_dir() else [root]
    if not files:
        print(f"No SARIF results under {root}", file=sys.stderr)
        return 1
    problems: list[str] = []
    for path in files:
        problems.extend(scan_file(path))
    if problems:
        print("CodeQL gate failed:", file=sys.stderr)
        for item in problems:
            print(f"  {item}", file=sys.stderr)
        return 1
    print(f"CodeQL gate passed ({len(files)} SARIF file(s); no high or critical alerts).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
