#!/usr/bin/env bash
set -euo pipefail
root="${1:?extracted tree}"
mkdir -p reports
python3 scripts/validate_exceptions.py --out reports/exceptions.json
set +e
semgrep scan --config p/default --metrics off --timeout 120 --json --output reports/semgrep.json \
  --include '*.py' --exclude '__pycache__' --exclude '*.pyc' "${root}"
rc=$?
set -e
if [[ ! -s reports/semgrep.json ]]; then
  echo "::error::Semgrep produced no report (exit ${rc})"
  exit 1
fi
if [[ "${rc}" -ge 2 ]]; then
  echo "::error::Semgrep failed (exit ${rc})"
  exit 1
fi
python3 scripts/semgrep_gate.py reports/semgrep.json --exceptions-summary reports/exceptions.json
