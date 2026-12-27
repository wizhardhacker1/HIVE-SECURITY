#!/usr/bin/env bash
# Run one ZAP baseline scan and apply the High-risk gate. Missing output fails.
set -euo pipefail
target="${1:?target url}"
outfile="${2:?report file name}"
: "${ZAP_IMAGE:?}"
mkdir -p reports
python3 scripts/validate_exceptions.py --out reports/exceptions.json
chmod 777 reports
set +e
docker run --rm --network host \
  -v "${PWD}/reports:/zap/wrk:rw" \
  "${ZAP_IMAGE}" \
  zap-baseline.py -t "${target}" -J "${outfile}" -m 5
rc=$?
set -e
if [[ ! -s "reports/${outfile}" ]]; then
  echo "::error::ZAP produced no report for ${target} (exit ${rc})"
  exit 1
fi
if [[ "${rc}" -ge 3 ]]; then
  echo "::error::ZAP could not scan ${target} (exit ${rc})"
  exit 1
fi
python3 scripts/zap_gate.py "reports/${outfile}" --exceptions-summary reports/exceptions.json
