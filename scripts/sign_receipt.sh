#!/usr/bin/env bash
# Sign a deployment receipt with the deploy workflow's keyless identity.
set -euo pipefail

environment="${1:?staging or production}"
approval="${APPROVAL_FILE:?}"
repository="${GITHUB_REPOSITORY:?}"
expect_sha="${EXPECT_SHA:?}"
expect_run_id="${EXPECT_RUN_ID:?}"
expect_run_attempt="${EXPECT_RUN_ATTEMPT:?}"
trigger="${OIDC_TRIGGER:?}"
require_ref="$(python3 scripts/owner_config.py trusted-ref)"
out="${environment}-receipt.json"
bundle="${environment}-receipt.cosign.bundle"

python3 scripts/write_receipt.py \
  --approval "${approval}" \
  --environment "${environment}" \
  --out "${out}" \
  --sha "${expect_sha}" \
  --run-id "${expect_run_id}" \
  --run-attempt "${expect_run_attempt}"

cosign sign-blob --yes --bundle "${bundle}" "${out}"

identity="$(python3 scripts/owner_config.py identity "${repository}" deploy "${require_ref}")"
issuer="$(python3 scripts/owner_config.py issuer)"
cosign verify-blob \
  --bundle "${bundle}" \
  --certificate-identity "${identity}" \
  --certificate-oidc-issuer "${issuer}" \
  --certificate-github-workflow-repository "${repository}" \
  --certificate-github-workflow-ref "${require_ref}" \
  --certificate-github-workflow-sha "${expect_sha}" \
  --certificate-github-workflow-trigger "${trigger}" \
  "${out}"
