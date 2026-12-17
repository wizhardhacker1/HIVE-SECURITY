#!/usr/bin/env python3
"""Refuse an approval document that is not bound to the expected digests.

Signature checks are performed by verify_signal.sh before this runs. This
script refuses a document whose commit, run, scan list, or image digests
do not match the deploy that is about to happen.
"""
import argparse
import json
import os
import re
import sys

import yaml

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from owner_config import THRESHOLDS, approval_workflow  # noqa: E402

DIGEST = re.compile(r"^sha256:[0-9a-f]{64}$")


def load_required():
    with open(THRESHOLDS, encoding="utf-8") as fh:
        data = yaml.safe_load(fh) or {}
    return list(data.get("required_scans") or [])


def evaluate(document, expected):
    errors = []
    if document.get("version") != 1:
        errors.append("approval version is not 1")
    if document.get("workflow") != approval_workflow():
        errors.append("approval workflow path does not match pipeline config")
    if document.get("commit_sha") != expected["sha"]:
        errors.append("approval commit sha does not match the commit being deployed")
    if str(document.get("run_id")) != str(expected["run_id"]):
        errors.append("approval run id does not match this workflow run")
    if str(document.get("run_attempt")) != str(expected["run_attempt"]):
        errors.append("approval run attempt does not match this workflow run")
    required = load_required()
    if document.get("required_scans") != required:
        errors.append("approval scan list does not match security/thresholds.yml")
    images = {img.get("name"): img for img in document.get("images") or []}
    if set(images) != {"hive", "ollama"}:
        errors.append("approval must name exactly the hive and ollama images")
    else:
        for name, digest_key, image_key in (
            ("hive", "hive_digest", "hive_image_id"),
            ("ollama", "ollama_digest", "ollama_image_id"),
        ):
            img = images[name]
            if img.get("digest") != expected[digest_key] or not DIGEST.fullmatch(str(img.get("digest", ""))):
                errors.append(f"approval {name} digest does not match the digest selected for deploy")
            if img.get("image_id") != expected[image_key] or not DIGEST.fullmatch(str(img.get("image_id", ""))):
                errors.append(f"approval {name} image id does not match the scanned image")
    return errors


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--approval", required=True)
    ap.add_argument("--sha", required=True)
    ap.add_argument("--run-id", required=True)
    ap.add_argument("--run-attempt", required=True)
    ap.add_argument("--hive-digest", required=True)
    ap.add_argument("--ollama-digest", required=True)
    ap.add_argument("--hive-image-id", required=True)
    ap.add_argument("--ollama-image-id", required=True)
    args = ap.parse_args()
    with open(args.approval, encoding="utf-8") as fh:
        document = json.load(fh)
    errors = evaluate(document, {
        "sha": args.sha,
        "run_id": args.run_id,
        "run_attempt": args.run_attempt,
        "hive_digest": args.hive_digest,
        "ollama_digest": args.ollama_digest,
        "hive_image_id": args.hive_image_id,
        "ollama_image_id": args.ollama_image_id,
    })
    for err in errors:
        print(f"::error::{err}")
    if errors:
        print("Approval document rejected.")
        return 1
    print("Approval document matches this commit, run, and image digests.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
