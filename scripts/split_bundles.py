#!/usr/bin/env python3
"""Split a Sigstore bundle file or JSONL bundle list into one file per bundle."""
import json
import os
import sys


def bundles(path):
    raw = open(path, "rb").read()
    text = raw.decode("utf-8").strip()
    if not text:
        raise SystemExit(f"empty attestation bundle: {path}")
    lines = [ln for ln in text.splitlines() if ln.strip()]
    if len(lines) > 1 and all(ln.lstrip().startswith("{") for ln in lines):
        return lines
    json.loads(text)
    return [text]


def main():
    source, dest = sys.argv[1], sys.argv[2]
    os.makedirs(dest, exist_ok=True)
    written = []
    for idx, line in enumerate(bundles(source)):
        # Parse once so a non-object document fails closed, then store the
        # original text so whitespace inside the bundle is preserved.
        if not isinstance(json.loads(line), (dict, list)):
            raise SystemExit("attestation bundle is not a JSON object")
        path = os.path.join(dest, f"bundle-{idx}.json")
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(line if line.endswith("\n") else line + "\n")
        written.append(path)
    if not written:
        raise SystemExit("no attestation bundles found")
    for path in written:
        print(path)
    return 0


if __name__ == "__main__":
    sys.exit(main())
