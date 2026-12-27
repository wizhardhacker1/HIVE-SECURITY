#!/usr/bin/env python3
"""Validate security/exceptions.yaml.

A finding may be suppressed only by an entry that is complete, approved by
the owner, and unexpired. Expired or invalid entries fail the gate and are
omitted from the active summary so a later step cannot use them.
"""
import argparse
import datetime as dt
import json
import os
import sys

import yaml

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from owner_config import THRESHOLDS, norm, owner_handle  # noqa: E402

REQUIRED = ["id", "severity", "justification", "compensating_control",
            "owner", "approver", "created", "expires"]


def parse_date(value):
    if isinstance(value, dt.datetime):
        return value.date()
    if isinstance(value, dt.date):
        return value
    return dt.date.fromisoformat(str(value).strip())


def max_days():
    with open(THRESHOLDS, encoding="utf-8") as fh:
        data = yaml.safe_load(fh) or {}
    days = (data.get("exceptions") or {}).get("max_days") or {}
    if not days:
        raise SystemExit("security/thresholds.yml is missing exceptions.max_days")
    return {str(k).upper(): int(v) for k, v in days.items()}


def validate(entries, owner, today, label, limits):
    errors = []
    active = []
    seen = set()
    for idx, exc in enumerate(entries or []):
        where = f"{label}[{idx}]"
        entry_errors = []
        if not isinstance(exc, dict):
            errors.append(f"{where}: entry must be a mapping")
            continue
        missing = [f for f in REQUIRED if not str(exc.get(f, "")).strip()]
        if missing:
            errors.append(f"{where}: missing required field(s): {', '.join(missing)}")
            continue
        eid = str(exc["id"]).strip()
        where = f"{label}[{eid}]"
        sev = str(exc["severity"]).strip().upper()
        if sev not in limits:
            entry_errors.append(f"{where}: unknown severity '{sev}'")
        if len(str(exc["justification"]).strip()) < 15:
            entry_errors.append(f"{where}: justification must explain the exception")
        if len(str(exc["compensating_control"]).strip()) < 10:
            entry_errors.append(f"{where}: compensating_control is required")
        if norm(exc["approver"]) != owner:
            entry_errors.append(
                f"{where}: approver '{exc['approver']}' is not the owner '{owner}'")
        if norm(exc["approver"]) == norm(exc["owner"]):
            entry_errors.append(f"{where}: approver equals exception owner (self-approval)")
        if not re_login(exc["owner"]):
            entry_errors.append(f"{where}: owner '{exc['owner']}' is not a login")
        try:
            created = parse_date(exc["created"])
            expires = parse_date(exc["expires"])
        except ValueError as err:
            entry_errors.append(f"{where}: invalid date: {err}")
            errors.extend(entry_errors)
            continue
        if expires <= created:
            entry_errors.append(
                f"{where}: expires ({expires}) must be after created ({created})")
        elif sev in limits and (expires - created).days > limits[sev]:
            entry_errors.append(
                f"{where}: duration {(expires - created).days}d exceeds max "
                f"{limits[sev]}d for {sev}")
        if expires < today:
            entry_errors.append(f"{where}: expired on {expires}")
        if created > today:
            entry_errors.append(f"{where}: created date {created} is in the future")
        key = (eid, str(exc.get("package", "")), str(exc.get("rule", "")))
        if key in seen:
            entry_errors.append(f"{where}: duplicate exception")
        seen.add(key)
        errors.extend(entry_errors)
        if not entry_errors:
            active.append({
                "id": eid,
                "severity": sev,
                "package": exc.get("package"),
                "rule": exc.get("rule"),
                "expires": expires.isoformat(),
                "owner": norm(exc["owner"]),
                "approver": norm(exc["approver"]),
            })
    return errors, active


def re_login(value):
    import re
    return re.fullmatch(r"[A-Za-z0-9-]+", str(value).lstrip("@").strip()) is not None


def load_yaml(path):
    with open(path, encoding="utf-8") as fh:
        return yaml.safe_load(fh) or {}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--exceptions", default="security/exceptions.yaml")
    ap.add_argument("--today", default=None, help="override today (YYYY-MM-DD), for tests")
    ap.add_argument("--out", default=None, help="write JSON summary of active exceptions")
    args = ap.parse_args()

    owner = owner_handle()
    today = dt.date.fromisoformat(args.today) if args.today else dt.datetime.now(dt.timezone.utc).date()
    limits = max_days()
    errors = []
    summary = {"owner": owner, "today": today.isoformat(), "security": []}

    if not os.path.exists(args.exceptions):
        errors.append(f"{args.exceptions}: file not found")
    else:
        data = load_yaml(args.exceptions)
        errs, active = validate(data.get("exceptions"), owner, today, args.exceptions, limits)
        errors.extend(errs)
        summary["security"] = active

    if args.out:
        parent = os.path.dirname(args.out)
        if parent:
            os.makedirs(parent, exist_ok=True)
        with open(args.out, "w", encoding="utf-8") as fh:
            json.dump(summary, fh, indent=2)
            fh.write("\n")

    for err in errors:
        print(f"::error::{err}")
    if errors:
        print(f"Exception validation FAILED with {len(errors)} error(s).")
        return 1
    print(f"Exception validation passed: {len(summary['security'])} active security exception(s).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
