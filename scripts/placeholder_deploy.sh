#!/usr/bin/env bash
# PLACEHOLDER deploy. No cloud target is configured.
# This script refuses to run unless the verified approval names the digests
# in the environment, and it does not contact a host or read a credential.
set -euo pipefail

environment="${1:?staging or production}"
case "${environment}" in
  staging|production) ;;
  *)
    echo "::error::unknown deploy environment ${environment}"
    exit 1
    ;;
esac

: "${APPROVAL_FILE:?}"
: "${EXPECT_SHA:?}"
: "${EXPECT_RUN_ID:?}"
: "${EXPECT_RUN_ATTEMPT:?}"
: "${EXPECT_HIVE:?}"
: "${EXPECT_OLLAMA:?}"
: "${EXPECT_HIVE_IMAGE_ID:?}"
: "${EXPECT_OLLAMA_IMAGE_ID:?}"

python3 scripts/verify_approval.py \
  --approval "${APPROVAL_FILE}" \
  --sha "${EXPECT_SHA}" \
  --run-id "${EXPECT_RUN_ID}" \
  --run-attempt "${EXPECT_RUN_ATTEMPT}" \
  --hive-digest "${EXPECT_HIVE}" \
  --ollama-digest "${EXPECT_OLLAMA}" \
  --hive-image-id "${EXPECT_HIVE_IMAGE_ID}" \
  --ollama-image-id "${EXPECT_OLLAMA_IMAGE_ID}"

cat <<EOF
PLACEHOLDER: ${environment} deploy target is not configured.
No host is contacted and no credential is read.
When a target exists, replace this step with a deploy that uses only these
already verified digests:
  hive=${EXPECT_HIVE}
  ollama=${EXPECT_OLLAMA}
EOF
