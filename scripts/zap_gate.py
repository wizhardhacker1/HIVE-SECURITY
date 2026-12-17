#!/usr/bin/env python3
"""Fail the ZAP baseline when a High-risk alert is present.

The baseline image exits 2 for every remaining alert, including informational
notices. The job removes -I so those alerts stay in the report, and this gate
fails the job only for High risk (riskcode 3).
"""
from __future__ import annotations

import json
import sys
from pathlib import Path


def _alerts(report: dict) -> list[dict]:
    site = report.get("site") or []
    if isinstance(site, dict):
        site = [site]
    found: list[dict] = []
    for entry in site:
        found.extend(entry.get("alerts") or [])
    return found


def _high(alert: dict) -> bool:
    try:
        risk = int(alert.get("riskcode") or 0)
    except (TypeError, ValueError):
        risk = 0
    desc = str(alert.get("riskdesc") or "")
    return risk >= 3 or desc.lower().startswith("high")


def main() -> None:
    if len(sys.argv) != 2:
        raise SystemExit("usage: zap_gate.py REPORT.json")
    path = Path(sys.argv[1])
    if not path.is_file():
        raise SystemExit(f"ZAP report missing: {path}")
    alerts = _alerts(json.loads(path.read_text(encoding="utf-8")))
    high = [alert for alert in alerts if _high(alert)]
    for alert in alerts:
        if alert in high:
            continue
        print(
            f"ZAP remaining {alert.get('riskdesc')}: "
            f"[{alert.get('pluginid')}] {alert.get('alert')} x{alert.get('count')}"
        )
    if not high:
        print(f"ZAP gate passed ({len(alerts)} alert(s), none High).")
        return
    print("ZAP gate failed:", file=sys.stderr)
    for alert in high:
        print(
            f"  {alert.get('riskdesc')} [{alert.get('pluginid')}] {alert.get('alert')}",
            file=sys.stderr,
        )
    raise SystemExit(1)


if __name__ == "__main__":
    main()
