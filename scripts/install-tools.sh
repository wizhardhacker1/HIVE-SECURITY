#!/usr/bin/env bash
# Install pinned scanner binaries with SHA-256 verification (linux/amd64).
set -euo pipefail

TOOL="${1:?usage: install-tools.sh <trivy|gitleaks|hadolint>}"
DEST="${TOOLS_DIR:-${RUNNER_TEMP:-/tmp}/gated-tools}"
mkdir -p "${DEST}"

fetch() { # url sha256 outfile
  curl -sSfL --retry 3 -o "$3" "$1"
  echo "$2  $3" | sha256sum -c -
}

case "${TOOL}" in
  trivy)
    fetch "https://github.com/aquasecurity/trivy/releases/download/v0.77.0/trivy_0.77.0_Linux-64bit.tar.gz" \
      "c9504e6ff8184b91e8e7266c84ad8538f76347f1e5488e07cb083855883cd9a6" "${DEST}/trivy.tgz"
    tar -xzf "${DEST}/trivy.tgz" -C "${DEST}" trivy
    ;;
  gitleaks)
    fetch "https://github.com/gitleaks/gitleaks/releases/download/v8.30.1/gitleaks_8.30.1_linux_x64.tar.gz" \
      "551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb" "${DEST}/gitleaks.tgz"
    tar -xzf "${DEST}/gitleaks.tgz" -C "${DEST}" gitleaks
    ;;
  hadolint)
    fetch "https://github.com/hadolint/hadolint/releases/download/v2.16.1/hadolint-Linux-x86_64" \
      "a61d39d96e6567f80066a978f37374116392ebae7024f1e09130eb1c96402244" "${DEST}/hadolint"
    chmod +x "${DEST}/hadolint"
    ;;
  *)
    echo "unknown tool ${TOOL}" >&2
    exit 2
    ;;
esac

if [[ -n "${GITHUB_PATH:-}" ]]; then
  echo "${DEST}" >> "${GITHUB_PATH}"
else
  echo "Installed ${TOOL} into ${DEST}"
fi
