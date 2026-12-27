#!/usr/bin/env bash
# Drop local images and builder cache so the next image fits on a hosted runner.
set -u
docker image rm -f hive-security:ci hive-ollama:ci >/dev/null 2>&1 || true
docker builder prune -af >/dev/null 2>&1 || true
docker buildx prune -af >/dev/null 2>&1 || true
exit 0
