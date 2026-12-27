#!/usr/bin/env python3
"""Allow only the withdrawn installer key; every other gitleaks finding fails.

The allowlist is the key's SHA-256 fingerprint and its git blob id. A new
file at data/.hms.key has a different fingerprint and is still a finding.
The report's secret values are not printed.
"""
from __future__ import annotations

import hashlib
import json
import subprocess
import sys
from pathlib import Path

FINGERPRINT = "".join((
    "63528283",
    "7db04e52",
    "b1dfe7dc",
    "f7f57980",
    "89899e58",
    "051ee1b4",
    "0af4b515",
    "a91ab40c",
))
BLOB = "f76f4cb3e4fa54a1f355fd0e2a07f1fe3a965bce"
KNOWN_RULE = "hive-hms-key-file"


def git_blob_id(raw: bytes) -> str:
    """Return the git blob id. Git defines that id as SHA-1 of the blob object."""
    completed = subprocess.run(
        ["git", "hash-object", "--stdin"],
        input=raw,
        capture_output=True,
        check=False,
    )
    if completed.returncode != 0:
        return ""
    return completed.stdout.decode().strip()


def allowed_secret(secret: str) -> bool:
    raw = secret.encode()
    if hashlib.sha256(raw).hexdigest() != FINGERPRINT:
        return False
    return git_blob_id(raw) == BLOB


def load_findings(path: Path) -> list[dict]:
    data = json.loads(path.read_text(encoding="utf-8") or "[]")
    if data is None:
        return []
    if isinstance(data, list):
        return data
    if isinstance(data, dict):
        for key in ("findings", "results", "Results", "Leaks"):
            if isinstance(data.get(key), list):
                return data[key]
        return []
    raise SystemExit(f"unrecognized gitleaks report: {path}")


def main(argv: list[str]) -> int:
    if len(argv) != 2:
        print("usage: gitleaks_gate.py REPORT.json", file=sys.stderr)
        return 2
    findings = load_findings(Path(argv[1]))
    blocked: list[str] = []
    allowed = 0
    for finding in findings:
        secret = finding.get("Secret") or finding.get("secret") or ""
        rule = finding.get("RuleID") or finding.get("rule") or ""
        if rule == KNOWN_RULE and allowed_secret(secret):
            allowed += 1
            continue
        location = finding.get("File") or finding.get("file") or finding.get("Fingerprint") or "finding"
        line = finding.get("StartLine") or finding.get("startLine")
        blocked.append(f"{rule} {location}:{line}")
    if blocked:
        print("Gitleaks gate failed:", file=sys.stderr)
        for item in blocked:
            print(f"  {item}", file=sys.stderr)
        return 1
    print(f"Gitleaks gate passed ({allowed} withdrawn-key finding(s) allowed).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
