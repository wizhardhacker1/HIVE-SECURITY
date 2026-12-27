#!/usr/bin/env python3
"""Production promotion check.

The staging receipt must be the one just signed in this run: same commit,
same run, same image digests, and a cosign certificate from this workflow
for a push to the trusted ref.
"""
import argparse
import json
import os
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from owner_config import deploy_event, deploy_workflow, oidc_issuer, trusted_ref, workflow_identity  # noqa: E402


def receipt_matches(receipt, approval):
    errors = []
    if receipt.get("version") != 1:
        errors.append("staging receipt version is not 1")
    if receipt.get("environment") != "staging":
        errors.append("receipt is not a staging deployment")
    if receipt.get("result") != "success":
        errors.append("staging receipt is not successful")
    if receipt.get("commit_sha") != approval.get("commit_sha"):
        errors.append("staging receipt commit does not match the approval")
    if not receipt.get("run_id") or str(receipt.get("run_id")) != str(approval.get("run_id") or ""):
        errors.append("staging receipt is from a different workflow run than the approval")
    images = {img.get("name"): img for img in approval.get("images") or []}
    for name, digest_key, image_key in (
        ("hive", "hive_digest", "hive_image_id"),
        ("ollama", "ollama_digest", "ollama_image_id"),
    ):
        img = images.get(name) or {}
        if receipt.get(digest_key) != img.get("digest"):
            errors.append(f"staging receipt {name} digest does not match the approved digest")
        if receipt.get(image_key) != img.get("image_id"):
            errors.append(f"staging receipt {name} image id does not match the approved image")
    return errors


def verify_cosign(blob_path, bundle_path, repository, sha):
    identity = workflow_identity(repository, deploy_workflow(), trusted_ref())
    cmd = [
        "cosign", "verify-blob",
        "--bundle", bundle_path,
        "--certificate-identity", identity,
        "--certificate-oidc-issuer", oidc_issuer(),
        "--certificate-github-workflow-repository", repository,
        "--certificate-github-workflow-ref", trusted_ref(),
        "--certificate-github-workflow-sha", sha,
        "--certificate-github-workflow-trigger", deploy_event(),
        blob_path,
    ]
    proc = subprocess.run(cmd, check=False)
    return proc.returncode == 0


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--approval", required=True)
    ap.add_argument("--receipt", required=True)
    ap.add_argument("--bundle", required=True)
    ap.add_argument("--repo", default=os.environ.get("GITHUB_REPOSITORY"))
    args = ap.parse_args()
    if not args.repo:
        print("::error::repository is required to verify the staging receipt")
        return 1
    with open(args.approval, encoding="utf-8") as fh:
        approval = json.load(fh)
    with open(args.receipt, encoding="utf-8") as fh:
        receipt = json.load(fh)
    errors = receipt_matches(receipt, approval)
    for err in errors:
        print(f"::error::{err}")
    if errors:
        print("Staging receipt rejected.")
        return 1
    if not verify_cosign(args.receipt, args.bundle, args.repo, approval.get("commit_sha")):
        print("::error::staging receipt signature is missing, mismatched, or not from a push of this workflow")
        return 1
    print(f"Staging receipt verified for {approval.get('commit_sha')}.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
