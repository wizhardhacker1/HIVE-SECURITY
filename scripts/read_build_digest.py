#!/usr/bin/env python3
"""Normalize the manifest digest emitted by docker/build-push-action."""
import json
import os
import re
import sys

DIGEST = re.compile(r"^sha256:[0-9a-f]{64}$")


def main():
    digest = (os.environ.get("DIGEST") or "").strip()
    if not digest:
        raw = (os.environ.get("METADATA") or "").strip()
        if raw:
            meta = json.loads(raw)
            digest = str(meta.get("containerimage.digest") or "").strip()
    digest = digest.lower()
    if not DIGEST.fullmatch(digest):
        print("::error::image build did not produce a sha256 manifest digest", file=sys.stderr)
        return 1
    handle = os.environ.get("GITHUB_OUTPUT")
    line = f"digest={digest}\n"
    if handle:
        with open(handle, "a", encoding="utf-8") as fh:
            fh.write(line)
    else:
        print(digest)
    return 0


if __name__ == "__main__":
    sys.exit(main())
