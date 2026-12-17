"""Shared loader for the active-exception summary written by validate_exceptions.py."""
import json
import sys


def load_exceptions(path):
    try:
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
    except FileNotFoundError:
        print(f"::error::exceptions summary not found: {path}", file=sys.stderr)
        raise SystemExit(1)
    except json.JSONDecodeError as err:
        print(f"::error::exceptions summary is not JSON: {err}", file=sys.stderr)
        raise SystemExit(1)
    entries = data.get("security")
    if not isinstance(entries, list):
        print("::error::exceptions summary is missing the security list", file=sys.stderr)
        raise SystemExit(1)
    return entries


def matches(finding_id, exceptions, package=None):
    wanted = str(finding_id or "").upper()
    if not wanted:
        return None
    for exc in exceptions:
        if str(exc.get("id", "")).upper() != wanted:
            continue
        pkg = exc.get("package")
        if pkg and package and str(pkg) != str(package):
            continue
        return exc
    return None
