#!/usr/bin/env bash
set -euo pipefail
root="${1:?extracted tree}"
mkdir -p reports
python3 scripts/validate_exceptions.py --out reports/exceptions.json
fail=0
python3 scripts/dockerfile_policy.py --root "${root}" --exceptions-summary reports/exceptions.json || fail=1
while IFS= read -r dockerfile; do
  [[ -n "${dockerfile}" ]] || continue
  hadolint --failure-threshold error "${dockerfile}" || fail=1
done < <(python3 scripts/dockerfile_policy.py --root "${root}" --exceptions-summary reports/exceptions.json --list)
if [[ "${fail}" -ne 0 ]]; then
  echo "::error::Dockerfile policy or hadolint failed."
  exit 1
fi
