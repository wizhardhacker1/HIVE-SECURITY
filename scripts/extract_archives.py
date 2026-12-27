#!/usr/bin/env python3
"""Extract HIVE_SECURITY_*.zip archives with zip-slip protection.

Prints the Docker bundle paths used by image build, IaC, and DAST jobs.
"""
import argparse
import glob
import json
import os
import sys
import zipfile
from pathlib import Path


def archives(root):
    found = sorted(glob.glob(os.path.join(root, "HIVE_SECURITY_*.zip")))
    return [p for p in found if zipfile.is_zipfile(p)]


def safe_target(dest, name):
    if name.startswith("/") or name.startswith("\\"):
        raise SystemExit(f"refusing absolute zip entry: {name}")
    parts = Path(name).parts
    if ".." in parts:
        raise SystemExit(f"refusing zip entry that escapes the destination: {name}")
    dest = dest.resolve()
    target = (dest / name).resolve()
    if target != dest and dest not in target.parents:
        raise SystemExit(f"refusing zip entry that escapes the destination: {name}")
    return target


def extract_one(zip_path, dest):
    with zipfile.ZipFile(zip_path) as zf:
        for info in zf.infolist():
            safe_target(dest, info.filename)
        # Re-check then extract member-by-member so a symlink or odd name
        # cannot land outside dest.
        for info in zf.infolist():
            target = safe_target(dest, info.filename)
            if info.is_dir() or info.filename.endswith("/"):
                target.mkdir(parents=True, exist_ok=True)
                continue
            target.parent.mkdir(parents=True, exist_ok=True)
            with zf.open(info, "r") as src, open(target, "wb") as out:
                out.write(src.read())


def bundle_paths(dest):
    hive = sorted(p for p in dest.rglob("Dockerfile") if p.parent.name == "hive")
    ollama = sorted(p for p in dest.rglob("Dockerfile") if p.parent.name == "ollama")
    if len(hive) != 1 or len(ollama) != 1:
        raise SystemExit(
            f"expected exactly one hive/Dockerfile and one ollama/Dockerfile, "
            f"found hive={len(hive)} ollama={len(ollama)}")
    bundle = hive[0].parent.parent
    compose = bundle / "compose.yaml"
    if not compose.is_file():
        raise SystemExit(f"compose.yaml not found next to the Docker bundle: {bundle}")
    if not (hive[0].parent / "appsrc" / "requirements.txt").is_file():
        raise SystemExit("hive image context is missing appsrc/requirements.txt")
    return {
        "hive_context": str(hive[0].parent),
        "hive_dockerfile": str(hive[0]),
        "ollama_context": str(ollama[0].parent),
        "ollama_dockerfile": str(ollama[0]),
        "bundle_dir": str(bundle),
    }


def emit_output(paths):
    handle = os.environ.get("GITHUB_OUTPUT")
    if not handle:
        for key, value in paths.items():
            print(f"{key}={value}")
        return
    with open(handle, "a", encoding="utf-8") as fh:
        for key, value in paths.items():
            fh.write(f"{key}={value}\n")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--root", default=".")
    ap.add_argument("--out", required=True)
    args = ap.parse_args()
    root = Path(args.root).resolve()
    dest = Path(args.out).resolve()
    zips = archives(str(root))
    if not zips:
        print("::error::No HIVE_SECURITY_*.zip archives found to scan.", file=sys.stderr)
        return 1
    if dest.exists():
        # A fresh extract avoids mixing trees from a previous run.
        import shutil
        shutil.rmtree(dest)
    dest.mkdir(parents=True)
    for zp in zips:
        extract_one(zp, dest / Path(zp).stem)
    paths = bundle_paths(dest)
    py_files = [p for p in dest.rglob("*.py") if "__pycache__" not in p.parts]
    reqs = list(dest.rglob("requirements*.txt"))
    if not py_files:
        print("::error::No Python files extracted from release archives.", file=sys.stderr)
        return 1
    if not reqs:
        print("::error::No requirements files extracted from release archives.", file=sys.stderr)
        return 1
    manifest = {
        "archives": [os.path.basename(z) for z in zips],
        "python_files": len(py_files),
        "requirements_files": [str(p.relative_to(dest)) for p in reqs],
        **paths,
    }
    (dest / "extract-manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    emit_output(paths)
    print(
        f"Extracted {len(zips)} archives, {len(py_files)} Python files, "
        f"{len(reqs)} requirements files."
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
