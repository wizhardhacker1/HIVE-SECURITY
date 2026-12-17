#!/usr/bin/env python3
"""Secrets gate: any gitleaks finding blocks. The secret value is never printed."""
import json
import sys


def load(path):
    with open(path, encoding="utf-8") as fh:
        data = json.load(fh)
    if data is None:
        return []
    if isinstance(data, list):
        return data
    if isinstance(data, dict):
        for key in ("findings", "results", "Leaks"):
            if isinstance(data.get(key), list):
                return data[key]
    raise SystemExit(f"unrecognized gitleaks report shape in {path}")


def main():
    path = sys.argv[1]
    findings = load(path)
    for finding in findings:
        location = finding.get("File") or finding.get("file") or ""
        line = finding.get("StartLine") or finding.get("startLine") or 1
        rule = finding.get("RuleID") or finding.get("rule") or "secret"
        commit = str(finding.get("Commit") or finding.get("commit") or "")[:12]
        print(f"::error file={location},line={line}::[SECRET] {rule} in commit {commit}")
    if findings:
        print(f"::error::{len(findings)} secret finding(s). Rotate the leaked credential(s) "
              "and remove them from the release archives and git history.")
        return 1
    print("Secrets gate: no gitleaks findings.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
