#!/usr/bin/env bash
# Start the Hive image built from the release bundle and wait for /api/health.
# That path is public. curl -f accepts only a 2xx response, so 401 still fails closed.
set -euo pipefail
image="${1:?image tag}"
port="${2:-8765}"
docker rm -f dast-target >/dev/null 2>&1 || true
# The image runs as uid 10001 and creates /data/backups on startup.
# A fresh tmpfs replaces the image's /data and is root-owned unless mode is open.
docker run -d --name dast-target \
  --tmpfs /data:rw,nosuid,nodev,mode=1777 \
  -p "127.0.0.1:${port}:8765" \
  "${image}"
for _ in $(seq 1 40); do
  if curl -fsS "http://127.0.0.1:${port}/api/health" >/dev/null; then
    curl -fsS "http://127.0.0.1:${port}/api/health"
    exit 0
  fi
  sleep 3
done
echo "::error::Hive did not become healthy on /api/health"
docker logs dast-target || true
exit 1
