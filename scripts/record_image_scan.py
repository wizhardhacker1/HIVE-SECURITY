#!/usr/bin/env python3
"""Record the digest of an image that Trivy just scanned.

The manifest digest is the value the approval signature binds. The image id
must equal the ImageID in the Trivy report, so the signature cannot name a
different image than the one that was scanned.
"""
import argparse
import json
import os
import re
import sys

DIGEST = re.compile(r"^sha256:[0-9a-f]{64}$")
NAMES = {"hive", "ollama"}


def digest(value, label):
    value = str(value or "").strip().lower()
    if not DIGEST.fullmatch(value):
        raise SystemExit(f"{label} is not a sha256 digest: {value!r}")
    return value


def trivy_image_id(path):
    with open(path, encoding="utf-8") as fh:
        report = json.load(fh)
    meta = report.get("Metadata") or {}
    image_id = meta.get("ImageID") or report.get("ImageID") or ""
    image_id = digest(image_id, f"{path} ImageID")
    repo_digests = meta.get("RepoDigests") or []
    return image_id, [str(item) for item in repo_digests]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--binding", required=True)
    ap.add_argument("--name", required=True, choices=sorted(NAMES))
    ap.add_argument("--manifest-digest", required=True)
    ap.add_argument("--image-id", required=True)
    ap.add_argument("--trivy", required=True)
    ap.add_argument("--sha", required=True)
    args = ap.parse_args()
    if not re.fullmatch(r"[0-9a-f]{40}", args.sha):
        raise SystemExit("commit sha must be 40 hex characters")
    manifest = digest(args.manifest_digest, f"{args.name} manifest digest")
    image_id = digest(args.image_id, f"{args.name} image id")
    scanned_id, repo_digests = trivy_image_id(args.trivy)
    if scanned_id != image_id:
        print(f"::error::{args.name}: Trivy ImageID {scanned_id} does not match docker image id {image_id}")
        return 1
    if repo_digests:
        shorts = [item.split("@", 1)[-1].lower() for item in repo_digests]
        if manifest not in shorts:
            print(f"::error::{args.name}: manifest digest {manifest} is not in Trivy RepoDigests")
            return 1

    binding = {"commit_sha": args.sha, "images": []}
    if os.path.exists(args.binding):
        with open(args.binding, encoding="utf-8") as fh:
            binding = json.load(fh)
    if binding.get("commit_sha") != args.sha:
        print("::error::image binding commit sha does not match this job")
        return 1
    images = [img for img in binding.get("images", []) if img.get("name") != args.name]
    images.append({"name": args.name, "digest": manifest, "image_id": image_id})
    images.sort(key=lambda item: item["name"])
    binding["images"] = images
    parent = os.path.dirname(args.binding)
    if parent:
        os.makedirs(parent, exist_ok=True)
    with open(args.binding, "w", encoding="utf-8") as fh:
        json.dump(binding, fh, indent=2, sort_keys=True)
        fh.write("\n")
    print(f"Recorded {args.name} manifest {manifest} image id {image_id}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
