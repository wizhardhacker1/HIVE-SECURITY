#!/usr/bin/env python3
"""Write a canonical staging or production receipt from a verified approval."""
import argparse
import hashlib
import json
import os
import re
import sys

DIGEST = re.compile(r"^sha256:[0-9a-f]{64}$")


def canonical(document):
    return json.dumps(document, sort_keys=True, separators=(",", ":")) + "\n"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--approval", required=True)
    ap.add_argument("--environment", required=True, choices=("staging", "production"))
    ap.add_argument("--out", required=True)
    ap.add_argument("--sha", required=True)
    ap.add_argument("--run-id", required=True)
    ap.add_argument("--run-attempt", required=True)
    args = ap.parse_args()
    raw = open(args.approval, "rb").read()
    document = json.loads(raw.decode("utf-8"))
    if document.get("commit_sha") != args.sha:
        print("::error::refusing to receipt an approval for a different commit")
        return 1
    if str(document.get("run_id")) != str(args.run_id):
        print("::error::refusing to receipt an approval from a different workflow run")
        return 1
    images = {img["name"]: img for img in document.get("images") or []}
    for name in ("hive", "ollama"):
        img = images.get(name) or {}
        if not DIGEST.fullmatch(str(img.get("digest", ""))) or not DIGEST.fullmatch(str(img.get("image_id", ""))):
            print(f"::error::approval is missing a digest for {name}")
            return 1
    receipt = {
        "approval_sha256": hashlib.sha256(raw).hexdigest(),
        "commit_sha": args.sha,
        "environment": args.environment,
        "hive_digest": images["hive"]["digest"],
        "hive_image_id": images["hive"]["image_id"],
        "ollama_digest": images["ollama"]["digest"],
        "ollama_image_id": images["ollama"]["image_id"],
        "result": "success",
        "run_attempt": str(args.run_attempt),
        "run_id": str(args.run_id),
        "version": 1,
    }
    parent = os.path.dirname(args.out)
    if parent:
        os.makedirs(parent, exist_ok=True)
    with open(args.out, "w", encoding="utf-8") as fh:
        fh.write(canonical(receipt))
    print(f"Wrote {args.environment} receipt for {args.sha}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
