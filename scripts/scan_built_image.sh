#!/usr/bin/env bash
# Scan one locally loaded image and record the digest Trivy actually saw.
set -euo pipefail

: "${IMAGE:?}"
: "${NAME:?}"
: "${MANIFEST_DIGEST:?}"
: "${COMMIT_SHA:?}"

mkdir -p reports
image_id="$(docker image inspect "${IMAGE}" --format '{{.Id}}')"
trivy image --scanners vuln --format json --output "reports/trivy-${NAME}.json" "${IMAGE}"
python3 scripts/validate_exceptions.py --out reports/exceptions.json
python3 scripts/record_image_scan.py \
  --binding reports/image-binding.json \
  --name "${NAME}" \
  --manifest-digest "${MANIFEST_DIGEST}" \
  --image-id "${image_id}" \
  --trivy "reports/trivy-${NAME}.json" \
  --sha "${COMMIT_SHA}"
python3 scripts/trivy_gate.py "reports/trivy-${NAME}.json" --exceptions-summary reports/exceptions.json
