#!/usr/bin/env python3
"""Dockerfile policy for images extracted from the release bundle.

The final stage must be a numeric non-root user. Every base image must be
pinned by digest and must not use the tag latest. Findings can be suppressed
only by an active exception whose id is the rule id below.
"""
import argparse
import os
import re
import sys

from gate_exceptions import load_exceptions, matches

ROOT_USERS = {"root", "0"}


def instructions(path):
    out = []
    buf = ""
    with open(path, encoding="utf-8") as fh:
        for raw in fh:
            line = raw.rstrip("\n")
            if not buf and (not line.strip() or line.lstrip().startswith("#")):
                continue
            if line.rstrip().endswith("\\"):
                buf += line.rstrip()[:-1] + " "
                continue
            buf += line
            parts = buf.strip().split(None, 1)
            if parts:
                out.append((parts[0].upper(), parts[1] if len(parts) > 1 else ""))
            buf = ""
    return out


def check(path):
    errors = []
    stages = {}
    current_user = None
    last_stage_user = None
    in_stage = False
    for ins, arg in instructions(path):
        if ins != "FROM":
            if ins == "USER":
                current_user = arg.strip()
            continue
        tokens = [t for t in arg.split() if not t.startswith("--")]
        if not tokens:
            errors.append(("dockerfile-empty-from", f"{path}: empty FROM"))
            continue
        image = tokens[0]
        alias = tokens[2] if len(tokens) >= 3 and tokens[1].upper() == "AS" else None
        if in_stage:
            last_stage_user = current_user
        in_stage = True
        if image in stages:
            current_user = stages[image]
        elif image.lower() == "scratch":
            current_user = None
        else:
            current_user = None
            base = image.split("@")[0]
            name = base.rsplit("/", 1)[-1]
            if "@sha256:" not in image:
                errors.append((
                    "dockerfile-unpinned-base",
                    f"{path}: base image '{image}' is not pinned by digest",
                ))
            if ":" in name and name.rsplit(":", 1)[1] == "latest":
                errors.append((
                    "dockerfile-latest-tag",
                    f"{path}: base image '{image}' uses the 'latest' tag",
                ))
        if alias:
            stages[alias] = current_user
    if in_stage:
        last_stage_user = current_user
    if not last_stage_user:
        errors.append(("dockerfile-missing-user", f"{path}: final stage has no USER instruction (runs as root)"))
    else:
        user = last_stage_user.split(":")[0].strip()
        if user.lower() in ROOT_USERS or user.lower().startswith("root"):
            errors.append(("dockerfile-root-user", f"{path}: final stage runs as root (USER {last_stage_user})"))
        elif user.startswith("$"):
            errors.append(("dockerfile-variable-user", f"{path}: final stage USER is a variable; use a numeric non-root UID"))
        elif not re.fullmatch(r"[1-9][0-9]*", user):
            errors.append(("dockerfile-non-numeric-user", f"{path}: final stage USER '{user}' is not a numeric non-root UID"))
    return errors


def find_dockerfiles(root):
    found = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in {".git", "__pycache__"}]
        for name in filenames:
            if name == "Dockerfile" or name.startswith("Dockerfile."):
                found.append(os.path.join(dirpath, name))
    return sorted(found)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--root", default=None)
    ap.add_argument("--exceptions-summary", required=True)
    ap.add_argument("--list", action="store_true", help="print Dockerfile paths and do not evaluate")
    ap.add_argument("paths", nargs="*")
    args = ap.parse_args()
    files = list(args.paths)
    if args.root:
        files.extend(find_dockerfiles(args.root))
    files = sorted(set(files))
    if args.list:
        for path in files:
            print(path)
        return 0 if files else 1
    if not files:
        print("::error::No Dockerfile found in the release bundle.")
        return 1
    exceptions = load_exceptions(args.exceptions_summary)
    blocked = 0
    for path in files:
        for rule, message in check(path):
            exc = matches(rule, exceptions)
            if exc:
                print(f"::notice::{message}: covered until {exc['expires']}")
                continue
            blocked += 1
            print(f"::error::{message} [{rule}]")
    if blocked:
        print(f"Dockerfile policy failed with {blocked} blocking finding(s).")
        return 1
    print(f"Dockerfile policy passed for: {', '.join(files)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
