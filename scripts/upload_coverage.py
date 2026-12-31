#!/usr/bin/env python3
"""Sign and POST coverage totals to Overwatch. Stdlib only."""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path
from urllib.parse import urlparse

TIMEOUT_S = 15
DEFAULT_REPO = "wizhardhacker1/HIVE-SECURITY"
DEFAULT_COVERAGE = "coverage.json"
REQUIRED = (
    "OVERWATCH_URL",
    "OVERWATCH_USER",
    "OVERWATCH_BOT_ID",
    "OVERWATCH_BOT_SECRET",
)


def sign_payload(secret: str, timestamp: str, raw_body: str) -> str:
    """HMAC-SHA256 hex digest of `{timestamp}.{rawBody}`, matching Overwatch."""
    return hmac.new(
        secret.encode("utf-8"),
        f"{timestamp}.{raw_body}".encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()


def signature_header(secret: str, timestamp: str, raw_body: str) -> str:
    return "sha256=" + sign_payload(secret, timestamp, raw_body)


def _skip(message: str) -> int:
    print(message)
    return 0


def _https_origin(url: str) -> str | None:
    parsed = urlparse(url)
    if parsed.scheme != "https" or not parsed.netloc or parsed.username or parsed.password:
        return None
    return url.rstrip("/")


def _read_percent(path: Path) -> float:
    payload = json.loads(path.read_text(encoding="utf-8"))
    totals = payload.get("totals") if isinstance(payload, dict) else None
    if not isinstance(totals, dict) or "percent_covered" not in totals:
        raise ValueError("coverage JSON is missing totals.percent_covered")
    coverage = float(totals["percent_covered"])
    if coverage < 0 or coverage > 100:
        raise ValueError("coverage percent must be between 0 and 100")
    return coverage


def main(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    coverage_path = Path(args[0]) if args else Path(DEFAULT_COVERAGE)
    repo = os.environ.get("GITHUB_REPOSITORY") or DEFAULT_REPO

    values = {name: (os.environ.get(name) or "").strip() for name in REQUIRED}
    if not all(values.values()):
        return _skip(
            "Coverage upload skipped: OVERWATCH_URL, OVERWATCH_USER, "
            "OVERWATCH_BOT_ID, and OVERWATCH_BOT_SECRET are required."
        )

    origin = _https_origin(values["OVERWATCH_URL"])
    if origin is None:
        print("Coverage upload failed: OVERWATCH_URL must be an https URL.", file=sys.stderr)
        return 1
    if "/" not in repo:
        print("Coverage upload failed: repo must be owner/name.", file=sys.stderr)
        return 1

    try:
        coverage = _read_percent(coverage_path)
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"Coverage upload failed: {exc}", file=sys.stderr)
        return 1

    body_obj = {
        "id": f"coverage-{int(time.time() * 1000)}-{secrets.token_hex(4)}",
        "repo": repo,
        "coverage": coverage,
    }
    raw_body = json.dumps(body_obj, separators=(",", ":"))
    timestamp = str(int(time.time() * 1000))
    request = urllib.request.Request(
        f"{origin}/api/coverage/ingest",
        data=raw_body.encode("utf-8"),
        method="POST",
        headers={
            "Content-Type": "application/json",
            "x-ow-user": values["OVERWATCH_USER"],
            "x-ow-bot-id": values["OVERWATCH_BOT_ID"],
            "x-ow-timestamp": timestamp,
            "x-ow-signature": signature_header(
                values["OVERWATCH_BOT_SECRET"], timestamp, raw_body
            ),
        },
    )
    opener = urllib.request.build_opener(urllib.request.HTTPSHandler)
    try:
        with opener.open(request, timeout=TIMEOUT_S) as response:
            status = getattr(response, "status", 200)
            if status < 200 or status >= 300:
                print(f"Coverage upload failed: HTTP {status}", file=sys.stderr)
                return 1
    except urllib.error.HTTPError as exc:
        print(f"Coverage upload failed: HTTP {exc.code}", file=sys.stderr)
        return 1
    except urllib.error.URLError:
        print("Coverage upload failed: request error.", file=sys.stderr)
        return 1

    print(f"Coverage uploaded for {repo}: {coverage}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
