#!/usr/bin/env bash
# Secret scan of git history, extracted release files, and archive member names.
set -euo pipefail
root="${1:?extracted tree}"
mkdir -p reports
gitleaks git --no-banner --redact --config .gitleaks.toml --report-format json \
  --report-path reports/gitleaks-git.json --exit-code 0 .
gitleaks detect --no-git --no-banner --config .gitleaks.toml --redact --source "${root}" \
  --report-format json --report-path reports/gitleaks-files.json --exit-code 0
test -s reports/gitleaks-git.json
test -s reports/gitleaks-files.json
fail=0
python3 scripts/gitleaks_gate.py reports/gitleaks-git.json || fail=1
python3 scripts/gitleaks_gate.py reports/gitleaks-files.json || fail=1
python3 scripts/release_secret_gate.py --root . || fail=1
if [[ "${fail}" -ne 0 ]]; then
  echo "::error::Secrets scan failed."
  exit 1
fi
