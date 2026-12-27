#!/usr/bin/env python3
"""Block shipped key material and databases inside release archives.

Filename rules only, plus a PEM-header check that never prints file contents.
These findings are not eligible for security/exceptions.yaml.
"""
import argparse
import glob
import os
import sys
import zipfile

KEY_SUFFIXES = (".key", ".pem", ".p12", ".pfx", ".jks", ".keystore")
DATA_SUFFIXES = (".db", ".sqlite", ".sqlite3")
PRIVATE_NAMES = {"id_rsa", "id_dsa", "id_ecdsa", "id_ed25519", ".hms.key"}
ENV_ALLOW = (".env.example", ".env.sample", ".env.template")
# Built at runtime so this source file does not contain a PEM banner.
def _pem_markers():
    begin = b"-----BEGIN "
    end = b"-----"
    kinds = (
        b"PRIVATE KEY",
        b"RSA PRIVATE KEY",
        b"OPENSSH PRIVATE KEY",
        b"EC PRIVATE KEY",
        b"DSA PRIVATE KEY",
        b"ENCRYPTED PRIVATE KEY",
    )
    return tuple(begin + kind + end for kind in kinds)


def classify(name):
    base = os.path.basename(name.rstrip("/")).lower()
    if not base or name.endswith("/"):
        return None
    if base.endswith(ENV_ALLOW):
        return None
    if base in PRIVATE_NAMES or base.endswith(".hms.key"):
        return "shipped-private-key"
    if base.endswith(KEY_SUFFIXES):
        return "shipped-key-file"
    if base == ".env" or base.endswith(".env"):
        return "shipped-env-file"
    if base.endswith(DATA_SUFFIXES):
        return "shipped-database"
    return None


def pem_header(blob):
    if len(blob) > 1_000_000:
        return False
    return any(marker in blob for marker in _pem_markers())


def scan_zip(path):
    findings = []
    with zipfile.ZipFile(path) as zf:
        for info in zf.infolist():
            rule = classify(info.filename)
            if rule:
                findings.append((path, info.filename, rule))
                continue
            if info.is_dir() or info.file_size > 1_000_000:
                continue
            with zf.open(info, "r") as fh:
                blob = fh.read(1_000_001)
            if pem_header(blob):
                findings.append((path, info.filename, "pem-private-key"))
    return findings


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--root", default=".")
    args = ap.parse_args()
    zips = sorted(glob.glob(os.path.join(args.root, "HIVE_SECURITY_*.zip")))
    zips = [z for z in zips if zipfile.is_zipfile(z)]
    if not zips:
        print("::error::No HIVE_SECURITY_*.zip archives to scan for shipped secrets.")
        return 1
    findings = []
    for path in zips:
        findings.extend(scan_zip(path))
    for archive, member, rule in findings:
        print(f"::error::{rule}: {os.path.basename(archive)} contains {member}")
    if findings:
        print(f"::error::{len(findings)} shipped secret or database file(s) in release archives.")
        return 1
    print(f"Release archive gate: no shipped keys or databases in {len(zips)} archive(s).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
