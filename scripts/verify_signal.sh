#!/usr/bin/env bash
# Verify the automated approval signal for the digest about to be deployed.
# Fails closed on an invalid signature, a foreign workflow, or a digest mismatch.
set -euo pipefail

approval="${APPROVAL_FILE:?}"
cosign_bundle="${COSIGN_BUNDLE:?}"
hive_attest="${HIVE_ATTESTATION:?}"
ollama_attest="${OLLAMA_ATTESTATION:?}"
expect_sha="${EXPECT_SHA:?}"
expect_run_id="${EXPECT_RUN_ID:?}"
expect_run_attempt="${EXPECT_RUN_ATTEMPT:?}"
expect_hive="${EXPECT_HIVE:?}"
expect_ollama="${EXPECT_OLLAMA:?}"
expect_hive_id="${EXPECT_HIVE_IMAGE_ID:?}"
expect_ollama_id="${EXPECT_OLLAMA_IMAGE_ID:?}"
trigger="${OIDC_TRIGGER:?}"
repository="${GITHUB_REPOSITORY:?}"

if [[ -n "${ALLOW_CURRENT_REF:-}" ]]; then
  require_ref="${GITHUB_REF:?}"
else
  require_ref="$(python3 scripts/owner_config.py trusted-ref)"
fi

identity="$(python3 scripts/owner_config.py identity "${repository}" approval "${require_ref}")"
issuer="$(python3 scripts/owner_config.py issuer)"
workflow_path="$(python3 scripts/owner_config.py workflow approval)"
predicate="https://slsa.dev/provenance/v1"

cosign verify-blob \
  --bundle "${cosign_bundle}" \
  --certificate-identity "${identity}" \
  --certificate-oidc-issuer "${issuer}" \
  --certificate-github-workflow-repository "${repository}" \
  --certificate-github-workflow-ref "${require_ref}" \
  --certificate-github-workflow-sha "${expect_sha}" \
  --certificate-github-workflow-trigger "${trigger}" \
  "${approval}"

verify_digest_attestation() {
  bundle="$1"
  digest="$2"
  hex="${digest#sha256:}"
  work="$(mktemp -d)"
  python3 scripts/split_bundles.py "${bundle}" "${work}" >/dev/null
  ok=0
  for bundle_file in "${work}"/*; do
    if cosign verify-blob-attestation \
      --bundle "${bundle_file}" \
      --certificate-identity "${identity}" \
      --certificate-oidc-issuer "${issuer}" \
      --certificate-github-workflow-repository "${repository}" \
      --certificate-github-workflow-ref "${require_ref}" \
      --certificate-github-workflow-sha "${expect_sha}" \
      --certificate-github-workflow-trigger "${trigger}" \
      --type "${predicate}" \
      --digest "${hex}" \
      --digestAlg sha256 \
      --check-claims=true; then
      ok=1
      break
    fi
  done
  rm -rf "${work}"
  if [[ "${ok}" != 1 ]]; then
    echo "::error::No valid attestation for digest ${digest} from ${identity}"
    return 1
  fi
}

verify_digest_attestation "${hive_attest}" "${expect_hive}"
verify_digest_attestation "${ollama_attest}" "${expect_ollama}"

verified=0
for _attempt in 1 2 3 4 5 6; do
  # gh attestation verify rejects --signer-workflow and --cert-identity together.
  # Check both identities separately so neither constraint is dropped.
  if gh attestation verify "${approval}" \
    --repo "${repository}" \
    --signer-workflow "${repository}/${workflow_path}" \
    --cert-oidc-issuer "${issuer}" \
    --source-ref "${require_ref}" \
    --deny-self-hosted-runners \
  && gh attestation verify "${approval}" \
    --repo "${repository}" \
    --cert-identity "${identity}" \
    --cert-oidc-issuer "${issuer}" \
    --source-ref "${require_ref}" \
    --deny-self-hosted-runners; then
    verified=1
    break
  fi
  echo "GitHub attestation for the approval file is not visible yet; retrying."
  sleep 5
done
if [[ "${verified}" != 1 ]]; then
  echo "::error::GitHub artifact attestation for the approval file did not verify."
  exit 1
fi

python3 scripts/verify_approval.py \
  --approval "${approval}" \
  --sha "${expect_sha}" \
  --run-id "${expect_run_id}" \
  --run-attempt "${expect_run_attempt}" \
  --hive-digest "${expect_hive}" \
  --ollama-digest "${expect_ollama}" \
  --hive-image-id "${expect_hive_id}" \
  --ollama-image-id "${expect_ollama_id}"
