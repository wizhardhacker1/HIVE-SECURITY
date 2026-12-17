#!/usr/bin/env python3
"""Build the four HIVE installer zips from hive/ and verify they match.

Platform wrappers (install scripts, Dockerfiles, compose files) stay in the
existing archives. Application code, the launcher, and VERSION are replaced
from this repository so every package ships the same app.
"""
from __future__ import annotations

import hashlib
import json
import sys
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
HIVE = ROOT / "hive"
APP = HIVE / "app"
SECURITY_MODULE = ROOT / "security" / "hms_security.py"
RUNTIME_LOCK = ROOT / "requirements" / "runtime.lock"
WINDOWS_LOCK = ROOT / "requirements" / "windows.lock"
CHECKSUMS = ROOT / "checksums" / "SHA256SUMS"
SBOM = ROOT / "checksums" / "sbom.json"
ZIP_TIME = (2026, 12, 17, 6, 30, 0)

LOOPBACK_ENV = (
    "Environment=HMS_BIND_HOST=127.0.0.1\n"
    "Environment=HMS_ALLOWED_HOSTS=127.0.0.1,localhost,::1\n"
    "Environment=HMS_OLLAMA_URL=http://127.0.0.1:11434\n"
    "Environment=HMS_OLLAMA_MODEL=llama3.2:3b\n"
)

PLATFORMS = (
    {
        "name": "windows",
        "archive": "HIVE_SECURITY_0_7_37_Windows_INSTALL.zip",
        "app_dir": "hive0736_pkg/payload/app",
        "run_py": "hive0736_pkg/payload/run.py",
        "version_file": "hive0736_pkg/payload/VERSION",
        "build_info": "hive0736_pkg/build-info.json",
        "lock": "windows",
        "bind": "loopback",
    },
    {
        "name": "linux",
        "archive": "HIVE_SECURITY_0_7_49_LINUX_INSTALL.zip",
        "app_dir": "HIVE_SECURITY_0_7_49_LINUX/payload/app",
        "run_py": "HIVE_SECURITY_0_7_49_LINUX/payload/run.py",
        "version_file": "HIVE_SECURITY_0_7_49_LINUX/payload/VERSION",
        "build_info": "HIVE_SECURITY_0_7_49_LINUX/build-info.json",
        "lock": "runtime",
        "bind": "loopback",
        "installer": "HIVE_SECURITY_0_7_49_LINUX/INSTALL_HIVE_SECURITY.sh",
    },
    {
        "name": "rhel",
        "archive": "HIVE_SECURITY_0_7_50_RHEL_INSTALL.zip",
        "app_dir": "HIVE_SECURITY_0_7_50_RHEL/payload/app",
        "run_py": "HIVE_SECURITY_0_7_50_RHEL/payload/run.py",
        "version_file": "HIVE_SECURITY_0_7_50_RHEL/payload/VERSION",
        "build_info": "HIVE_SECURITY_0_7_50_RHEL/build-info.json",
        "lock": "runtime",
        "bind": "loopback",
        "installer": "HIVE_SECURITY_0_7_50_RHEL/INSTALL_HIVE_SECURITY.sh",
        "stig_family": "rhel",
    },
    {
        "name": "docker",
        "archive": "HIVE_SECURITY_DOCKER_PODMAN_0_7_45.zip",
        "app_dir": "HIVE_SECURITY_DOCKER_PODMAN_0_7_45/hive/appsrc/app",
        "run_py": "HIVE_SECURITY_DOCKER_PODMAN_0_7_45/hive/appsrc/run.py",
        "version_file": "HIVE_SECURITY_DOCKER_PODMAN_0_7_45/hive/appsrc/VERSION",
        "build_info": "HIVE_SECURITY_DOCKER_PODMAN_0_7_45/build-info.json",
        "lock": "runtime",
        "bind": "container",
    },
)


def forbidden_reason(name: str) -> str | None:
    parts = [part for part in name.replace("\\", "/").split("/") if part]
    if not parts:
        return None
    if "__pycache__" in parts:
        return "bytecode directory"
    base = parts[-1]
    if base.endswith(".pyc") or base.endswith(".pyo"):
        return "bytecode file"
    if base.endswith(".key") or base == ".hms.key":
        return "key file"
    if base.endswith(".db"):
        return "database file"
    if base == ".env":
        return "environment file"
    return None


def assert_tree_shippable(root: Path) -> None:
    problems: list[str] = []
    for path in root.rglob("*"):
        if not path.is_file():
            continue
        reason = forbidden_reason(path.relative_to(root).as_posix())
        if reason:
            problems.append(f"{path.relative_to(root).as_posix()} ({reason})")
    if problems:
        print("Packaging refused these source files:", file=sys.stderr)
        for item in problems:
            print(f"  {item}", file=sys.stderr)
        raise SystemExit(1)


def source_tree_sha256() -> str:
    digest = hashlib.sha256()
    files = [path for path in HIVE.rglob("*") if path.is_file()]
    files.append(SECURITY_MODULE)
    for path in sorted(files, key=lambda item: item.as_posix()):
        rel = path.relative_to(ROOT).as_posix()
        digest.update(rel.encode())
        digest.update(b"\0")
        digest.update(path.read_bytes())
        digest.update(b"\0")
    return digest.hexdigest()


def app_version() -> str:
    text = (HIVE / "VERSION").read_text(encoding="utf-8").strip().split()
    if not text:
        raise SystemExit("hive/VERSION is empty")
    return text[0]


def app_files() -> dict[str, bytes]:
    found: dict[str, bytes] = {}
    for path in sorted(APP.rglob("*")):
        if not path.is_file():
            continue
        rel = path.relative_to(APP).as_posix()
        if rel == "hms_security.py":
            continue
        reason = forbidden_reason(rel)
        if reason:
            raise SystemExit(f"hive/app/{rel} is a {reason}")
        found[rel] = path.read_bytes()
    module = SECURITY_MODULE.read_bytes()
    packaged = (APP / "hms_security.py").read_bytes()
    if packaged != module:
        raise SystemExit("hive/app/hms_security.py must match security/hms_security.py")
    found["hms_security.py"] = module
    if "main.py" not in found:
        raise SystemExit("hive/app/main.py is missing")
    return found


def lock_bytes(kind: str) -> bytes:
    path = WINDOWS_LOCK if kind == "windows" else RUNTIME_LOCK
    data = path.read_bytes()
    if b"--hash=sha256:" not in data:
        raise SystemExit(f"{path.name} is not hash-locked")
    return data


def patch_installer(name: str, data: bytes, stig_family: str) -> bytes:
    text = data.decode("utf-8")
    needle = "Environment=HMS_DATA_DIR=$DATADIR\n"
    extra = LOOPBACK_ENV
    if stig_family:
        extra += f"Environment=HMS_STIG_FAMILY={stig_family}\n"
    if needle not in text:
        raise SystemExit(f"{name} has no HMS_DATA_DIR unit environment")
    if "Environment=HMS_BIND_HOST=127.0.0.1\n" not in text:
        text = text.replace(needle, needle + extra, 1)
    elif stig_family and f"Environment=HMS_STIG_FAMILY={stig_family}\n" not in text:
        text = text.replace(
            "Environment=HMS_BIND_HOST=127.0.0.1\n",
            "Environment=HMS_BIND_HOST=127.0.0.1\n" + f"Environment=HMS_STIG_FAMILY={stig_family}\n",
            1,
        )
    return text.encode("utf-8")


def build_info(platform: dict) -> bytes:
    payload = {
        "product": "HIVE SECURITY",
        "version": app_version(),
        "platform": platform["name"],
        "bind": platform["bind"],
        "source_tree_sha256": source_tree_sha256(),
        "app_source": "hive/",
    }
    return (json.dumps(payload, indent=2, sort_keys=True) + "\n").encode()


def controlled_members(platform: dict, skeleton: zipfile.ZipFile) -> dict[str, bytes]:
    files = app_files()
    out: dict[str, bytes] = {}
    for rel, data in files.items():
        out[f"{platform['app_dir']}/{rel}"] = data
    out[platform["run_py"]] = (HIVE / "run.py").read_bytes()
    out[platform["version_file"]] = (HIVE / "VERSION").read_bytes()
    out[platform["build_info"]] = build_info(platform)
    expected_lock = lock_bytes(platform["lock"])
    for info in skeleton.infolist():
        base = info.filename.rstrip("/").split("/")[-1]
        if base.startswith("requirements") and (base.endswith(".txt") or base.endswith(".lock")):
            out[info.filename] = expected_lock
    installer = platform.get("installer")
    if installer:
        out[installer] = patch_installer(
            installer,
            skeleton.read(installer),
            platform.get("stig_family", ""),
        )
    for name, data in out.items():
        reason = forbidden_reason(name)
        if reason:
            raise SystemExit(f"refusing to package {name} ({reason})")
    return out


def _info(name: str, executable: bool) -> zipfile.ZipInfo:
    info = zipfile.ZipInfo(name, date_time=ZIP_TIME)
    info.compress_type = zipfile.ZIP_DEFLATED
    info.create_system = 3
    mode = 0o100755 if executable else 0o100644
    info.external_attr = mode << 16
    return info


def write_archive(platform: dict, dest: Path) -> None:
    assert_tree_shippable(HIVE)
    source = ROOT / platform["archive"]
    if not source.is_file():
        raise SystemExit(f"missing skeleton archive {source.name}")
    with zipfile.ZipFile(source) as skeleton:
        replacements = controlled_members(platform, skeleton)
        original = list(skeleton.infolist())
        blobs = {info.filename: skeleton.read(info) for info in original if not info.is_dir()}
    dest.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(dest, "w") as zout:
        seen: set[str] = set()
        for info in original:
            name = info.filename
            if forbidden_reason(name):
                continue
            if info.is_dir() or name.endswith("/"):
                cloned = zipfile.ZipInfo(name, date_time=ZIP_TIME)
                cloned.compress_type = zipfile.ZIP_STORED
                cloned.external_attr = info.external_attr
                zout.writestr(cloned, b"")
                seen.add(name)
                continue
            data = replacements.get(name, blobs[name])
            executable = name.endswith(".sh") or bool(info.external_attr >> 16 & 0o111)
            zout.writestr(_info(name, executable), data)
            seen.add(name)
        for name, data in sorted(replacements.items()):
            if name in seen or forbidden_reason(name):
                continue
            executable = name.endswith(".sh")
            zout.writestr(_info(name, executable), data)
    with zipfile.ZipFile(dest) as zf:
        bad = zf.testzip()
        if bad:
            raise SystemExit(f"{dest} failed zip test at {bad}")
        for name in zf.namelist():
            reason = forbidden_reason(name)
            if reason:
                raise SystemExit(f"{dest.name} still contains {name} ({reason})")


def package_names(lock_text: str) -> list[dict[str, str]]:
    found: list[dict[str, str]] = []
    for raw in lock_text.splitlines():
        line = raw.strip()
        if "==" not in line or line.startswith("#"):
            continue
        name, version = line.split("==", 1)
        version = version.split("\\", 1)[0].strip()
        if name and version and not name.startswith("-"):
            found.append({"name": name.strip(), "version": version})
    return found


def write_sbom() -> None:
    document = {
        "spdxVersion": "SPDX-2.3",
        "dataLicense": "CC0-1.0",
        "SPDXID": "SPDXRef-DOCUMENT",
        "name": "hive-security-installers",
        "documentNamespace": "https://github.com/wizhardhacker1/HIVE-SECURITY/checksums/sbom",
        "packages": [],
    }
    for label, path in (("runtime", RUNTIME_LOCK), ("windows", WINDOWS_LOCK)):
        for package in package_names(path.read_text(encoding="utf-8")):
            document["packages"].append(
                {
                    "SPDXID": f"SPDXRef-{label}-{package['name']}",
                    "name": package["name"],
                    "versionInfo": package["version"],
                    "supplier": "NOASSERTION",
                    "downloadLocation": "NOASSERTION",
                    "filesAnalyzed": False,
                    "comment": f"Hash-locked {label} dependency shipped in the installers.",
                }
            )
    SBOM.parent.mkdir(parents=True, exist_ok=True)
    SBOM.write_text(json.dumps(document, indent=2) + "\n", encoding="utf-8")


def write_checksums(archives: list[Path]) -> None:
    lines = [f"# hive-source-sha256 {source_tree_sha256()}"]
    for path in archives:
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        lines.append(f"{digest}  {path.name}")
    CHECKSUMS.parent.mkdir(parents=True, exist_ok=True)
    CHECKSUMS.write_text("\n".join(lines) + "\n", encoding="utf-8")


def verify_checksums() -> None:
    if not CHECKSUMS.is_file():
        raise SystemExit("checksums/SHA256SUMS is missing")
    seen = 0
    for line in CHECKSUMS.read_text(encoding="utf-8").splitlines():
        if not line or line.startswith("#"):
            continue
        digest, name = line.split()
        path = ROOT / name
        actual = hashlib.sha256(path.read_bytes()).hexdigest()
        if actual != digest:
            raise SystemExit(f"checksum mismatch for {name}")
        seen += 1
    if seen != len(PLATFORMS):
        raise SystemExit(f"expected {len(PLATFORMS)} checksums, found {seen}")
    source_line = CHECKSUMS.read_text(encoding="utf-8").splitlines()[0]
    expected = f"# hive-source-sha256 {source_tree_sha256()}"
    if source_line != expected:
        raise SystemExit("checksums/SHA256SUMS does not record the current hive/ source hash")


def verify_archives() -> None:
    main_blobs: list[bytes] = []
    for platform in PLATFORMS:
        path = ROOT / platform["archive"]
        with zipfile.ZipFile(path) as zf:
            replacements = controlled_members(platform, zf)
            for name, expected in replacements.items():
                if name not in zf.namelist():
                    raise SystemExit(f"{path.name} is missing {name}")
                actual = zf.read(name)
                if actual != expected:
                    raise SystemExit(f"{path.name}:{name} was not built from hive/")
            for name in zf.namelist():
                reason = forbidden_reason(name)
                if reason:
                    raise SystemExit(f"{path.name} contains {name} ({reason})")
            main_name = f"{platform['app_dir']}/main.py"
            main_blobs.append(zf.read(main_name))
            if platform["bind"] == "loopback":
                run = zf.read(platform["run_py"]).decode()
                if 'DEFAULT_BIND_HOST = "127.0.0.1"' not in run:
                    raise SystemExit(f"{path.name} launcher does not default to loopback")
                installer = platform.get("installer")
                if installer and b"Environment=HMS_BIND_HOST=127.0.0.1\n" not in zf.read(installer):
                    raise SystemExit(f"{path.name} unit does not pin loopback")
            if platform["bind"] == "container":
                dockerfile = zf.read("HIVE_SECURITY_DOCKER_PODMAN_0_7_45/hive/Dockerfile")
                if b"HMS_BIND_HOST=0.0.0.0" not in dockerfile:
                    raise SystemExit("container image does not document HMS_BIND_HOST=0.0.0.0")
                compose = zf.read("HIVE_SECURITY_DOCKER_PODMAN_0_7_45/compose.yaml")
                if b"HMS_ALLOWED_HOSTS: ${HMS_ALLOWED_HOSTS:-*}" in compose or b"HMS_ALLOWED_HOSTS=*" in compose:
                    raise SystemExit("compose allows every Host header")
    if len(set(main_blobs)) != 1:
        raise SystemExit("packaged main.py files differ")
    verify_checksums()
    if not SBOM.is_file():
        raise SystemExit("checksums/sbom.json is missing")


def build_all() -> None:
    archives: list[Path] = []
    staging = ROOT / "checksums" / "staging"
    staging.mkdir(parents=True, exist_ok=True)
    try:
        for platform in PLATFORMS:
            dest = staging / platform["archive"]
            write_archive(platform, dest)
            archives.append(dest)
        for dest in archives:
            target = ROOT / dest.name
            target.write_bytes(dest.read_bytes())
        write_sbom()
        write_checksums([ROOT / item["archive"] for item in PLATFORMS])
    finally:
        for child in staging.glob("*"):
            child.unlink()
        staging.rmdir()
    verify_archives()
    print(f"Built {len(PLATFORMS)} installers from hive/ ({source_tree_sha256()[:12]}).")


def main(argv: list[str]) -> int:
    if argv not in ([], ["--check"]):
        raise SystemExit("usage: build_installers.py [--check]")
    if argv == ["--check"]:
        verify_archives()
        print(f"Installer build check passed ({source_tree_sha256()[:12]}).")
        return 0
    build_all()
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
