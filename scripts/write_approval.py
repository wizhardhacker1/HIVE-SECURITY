#!/usr/bin/env python3
"""Write the canonical approval document bound to the scanned image digests."""
import argparse
import json
import os
import re
import sys

import yaml

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from owner_config import THRESHOLDS, approval_workflow  # noqa: E402

DIGEST = re.compile(r"^sha256:[0-9a-f]{64}$")


def canonical(document):
    return json.dumps(document, sort_keys=True, separators=(",", ":")) + "\n"


def required_scans():
    with open(THRESHOLDS, encoding="utf-8") as fh:
        data = yaml.safe_load(fh) or {}
    scans = data.get("required_scans") or []
    if not scans:
        raise SystemExit("security/thresholds.yml has no required_scans")
    return list(scans)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--binding", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--sha", required=True)
    ap.add_argument("--run-id", required=True)
    ap.add_argument("--run-attempt", required=True)
    args = ap.parse_args()
    if not re.fullmatch(r"[0-9a-f]{40}", args.sha):
        print("::error::commit sha must be 40 hex characters")
        return 1
    if not re.fullmatch(r"[0-9]+", args.run_id) or not re.fullmatch(r"[0-9]+", args.run_attempt):
        print("::error::run id and run attempt must be numeric")
        return 1
    with open(args.binding, encoding="utf-8") as fh:
        binding = json.load(fh)
    if binding.get("commit_sha") != args.sha:
        print("::error::scan binding is for a different commit than this approval")
        return 1
    by_name = {img.get("name"): img for img in binding.get("images") or []}
    images = []
    for name in ("hive", "ollama"):
        img = by_name.get(name)
        if not img or not DIGEST.fullmatch(str(img.get("digest", ""))) or not DIGEST.fullmatch(str(img.get("image_id", ""))):
            print(f"::error::scan binding is missing a verified digest for {name}")
            return 1
        images.append({"digest": img["digest"], "image_id": img["image_id"], "name": name})
    document = {
        "commit_sha": args.sha,
        "images": images,
        "required_scans": required_scans(),
        "run_attempt": args.run_attempt,
        "run_id": args.run_id,
        "version": 1,
        "workflow": approval_workflow(),
    }
    payload = canonical(document)
    with open(args.out, "w", encoding="utf-8") as fh:
        fh.write(payload)
    digest_out = os.environ.get("GITHUB_OUTPUT")
    lines = [
        f"hive_digest={images[0]['digest']}",
        f"hive_image_id={images[0]['image_id']}",
        f"ollama_digest={images[1]['digest']}",
        f"ollama_image_id={images[1]['image_id']}",
    ]
    if digest_out:
        with open(digest_out, "a", encoding="utf-8") as fh:
            fh.write("\n".join(lines) + "\n")
    else:
        print("\n".join(lines))
    print(f"Wrote approval for {args.sha} hive={images[0]['digest']} ollama={images[1]['digest']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
