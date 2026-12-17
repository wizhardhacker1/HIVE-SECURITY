#!/usr/bin/env python3
"""DAST gate for an OWASP ZAP baseline JSON report.

Two callers share this file:

- `.github/workflows/security.yml` passes only the report. High risk
  (riskcode >= 3, or a risk description that starts with High) fails the job.
  Lower risks are printed and do not fail that caller.
- `security-gates` passes `--exceptions-summary`. High risk blocks at every
  confidence unless an active exception names the plugin id. Medium risk is
  a warning.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from gate_exceptions import load_exceptions, matches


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


def sites(data):
    if isinstance(data, dict):
        return data.get("site") or []
    if isinstance(data, list):
        return data
    return []


def security_main(argv: list[str]) -> int:
    if len(argv) != 2:
        print("usage: zap_gate.py REPORT.json", file=sys.stderr)
        return 2
    path = Path(argv[1])
    if not path.is_file():
        print(f"ZAP report missing: {path}", file=sys.stderr)
        return 1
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
        return 0
    print("ZAP gate failed:", file=sys.stderr)
    for alert in high:
        print(
            f"  {alert.get('riskdesc')} [{alert.get('pluginid')}] {alert.get('alert')}",
            file=sys.stderr,
        )
    return 1


def deploy_main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("report")
    ap.add_argument("--exceptions-summary", required=True)
    ap.add_argument("--block-risk", type=int, default=3)
    args = ap.parse_args(argv[1:])
    exceptions = load_exceptions(args.exceptions_summary)
    with open(args.report, encoding="utf-8") as fh:
        data = json.load(fh)

    blocked = warned = excepted = 0
    for site in sites(data):
        for alert in site.get("alerts") or []:
            try:
                risk = int(alert.get("riskcode", 0))
            except (TypeError, ValueError):
                risk = 0
            name = alert.get("alert") or alert.get("name") or "alert"
            plugin = str(alert.get("pluginid") or "")
            if risk >= args.block_risk:
                exc = matches(plugin, exceptions) or matches(name, exceptions)
                if exc:
                    excepted += 1
                    print(f"::notice::[DAST] {name} covered until {exc['expires']} (plugin {plugin})")
                    continue
                blocked += 1
                print(f"::error::[DAST] {name} risk={alert.get('riskdesc')} (plugin {plugin})")
            elif risk == 2:
                warned += 1
                print(f"::warning::[DAST] {name} risk={alert.get('riskdesc')} (plugin {plugin})")
    print(f"DAST gate: {blocked} blocking High risk, {excepted} excepted, {warned} Medium warning(s).")
    return 1 if blocked else 0


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv if argv is None else argv)
    if "--exceptions-summary" in argv:
        return deploy_main(argv)
    return security_main(argv)


if __name__ == "__main__":
    sys.exit(main())
