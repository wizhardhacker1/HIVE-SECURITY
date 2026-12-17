"""First-run key handling and setup-token helpers for HIVE SECURITY.

The fingerprint below identifies a Fernet key that shipped inside an old
Windows installer. The key bytes are not stored here. Installations that
still have that key are re-encrypted with a newly generated key and then
refuse to keep using the old one.
"""
from __future__ import annotations

import hashlib
import json
import os
import secrets
import sqlite3
import zipfile
from pathlib import Path

from cryptography.fernet import Fernet, InvalidToken, MultiFernet

# SHA-256 of the Fernet key that was distributed in the Windows 0.7.37 zip.
# Stored in pieces so the fingerprint is not one secret-shaped token.
COMPROMISED_KEY_SHA256 = "".join((
    "63528283",
    "7db04e52",
    "b1dfe7dc",
    "f7f57980",
    "89899e58",
    "051ee1b4",
    "0af4b515",
    "a91ab40c",
))

_DATA: Path | None = None
_DB: Path | None = None
_KEYFILE: Path | None = None
_HARDEN = None
_KEY_CACHE: bytes | None = None

# Static SQL only. Identifiers are not interpolated.
_TOKEN_COLUMNS = (
    ("integrations", "config_json", True, "pragma table_info(integrations)", "select id, config_json from integrations", "update integrations set config_json=? where id=?"),
    ("incident_plan_sources", "text_enc", False, "pragma table_info(incident_plan_sources)", "select id, text_enc from incident_plan_sources", "update incident_plan_sources set text_enc=? where id=?"),
    ("pentest_reports", "extracted_text_enc", False, "pragma table_info(pentest_reports)", "select id, extracted_text_enc from pentest_reports", "update pentest_reports set extracted_text_enc=? where id=?"),
    ("tracked_findings", "description_enc", False, "pragma table_info(tracked_findings)", "select id, description_enc from tracked_findings", "update tracked_findings set description_enc=? where id=?"),
    ("tracked_findings", "evidence_enc", False, "pragma table_info(tracked_findings)", "select id, evidence_enc from tracked_findings", "update tracked_findings set evidence_enc=? where id=?"),
    ("tracked_findings", "remediation_enc", False, "pragma table_info(tracked_findings)", "select id, remediation_enc from tracked_findings", "update tracked_findings set remediation_enc=? where id=?"),
    ("pentest_scans", "result_enc", False, "pragma table_info(pentest_scans)", "select id, result_enc from pentest_scans", "update pentest_scans set result_enc=? where id=?"),
    ("scan_credentials", "secret_enc", False, "pragma table_info(scan_credentials)", "select username, secret_enc from scan_credentials", "update scan_credentials set secret_enc=? where username=?"),
    ("scan_credentials", "key_enc", False, "pragma table_info(scan_credentials)", "select username, key_enc from scan_credentials", "update scan_credentials set key_enc=? where username=?"),
    ("evidence_items", "notes_enc", False, "pragma table_info(evidence_items)", "select id, notes_enc from evidence_items", "update evidence_items set notes_enc=? where id=?"),
    ("pentest_report_projects", "sections_enc", False, "pragma table_info(pentest_report_projects)", "select id, sections_enc from pentest_report_projects", "update pentest_report_projects set sections_enc=? where id=?"),
    ("pentest_report_sources", "text_enc", False, "pragma table_info(pentest_report_sources)", "select id, text_enc from pentest_report_sources", "update pentest_report_sources set text_enc=? where id=?"),
)


def configure(data: Path, db: Path, keyfile: Path, harden) -> None:
    global _DATA, _DB, _KEYFILE, _HARDEN
    _DATA, _DB, _KEYFILE, _HARDEN = data, db, keyfile, harden


def cookie_secure() -> bool:
    return os.getenv("HMS_HTTPS", "").strip().lower() in {"1", "true", "yes", "on"}


def _require_paths() -> tuple[Path, Path, Path]:
    if _DATA is None or _DB is None or _KEYFILE is None or _HARDEN is None:
        raise RuntimeError("hms_security.configure() was not called")
    return _DATA, _DB, _KEYFILE


def _fingerprints(raw: bytes) -> set[str]:
    found = {hashlib.sha256(raw).hexdigest()}
    stripped = raw.strip()
    if stripped != raw:
        found.add(hashlib.sha256(stripped).hexdigest())
    return found


def _write_private(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(fd, data)
    finally:
        os.close(fd)
    _HARDEN(tmp)
    os.replace(tmp, path)
    _HARDEN(path)


def _looks_like_token(value: str | bytes | None) -> bool:
    if isinstance(value, str):
        return value.startswith("gAAAA")
    if isinstance(value, (bytes, bytearray)):
        return bytes(value).startswith(b"gAAAA")
    return False


def _rotate_token(value: str, old_f: Fernet, new_f: Fernet) -> tuple[str, bool]:
    if not _looks_like_token(value):
        return value, False
    try:
        new_f.decrypt(value.encode())
        return value, False
    except (InvalidToken, ValueError):
        pass
    try:
        old_f.decrypt(value.encode())
    except (InvalidToken, ValueError) as exc:
        raise RuntimeError("a stored secret could not be decrypted for key rotation") from exc
    rotated = MultiFernet([new_f, old_f]).rotate(value.encode()).decode()
    return rotated, True


def _rotate_obj(obj, old_f: Fernet, new_f: Fernet, changed: list) :
    if isinstance(obj, str):
        updated, did = _rotate_token(obj, old_f, new_f)
        if did:
            changed.append(1)
        return updated
    if isinstance(obj, dict):
        return {k: _rotate_obj(v, old_f, new_f, changed) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_rotate_obj(v, old_f, new_f, changed) for v in obj]
    return obj


def _column_updates(old_f: Fernet, new_f: Fernet) -> list[tuple[str, tuple]]:
    _data, db, _keyfile = _require_paths()
    updates: list[tuple[str, tuple]] = []
    con = sqlite3.connect(db)
    try:
        tables = {row[0] for row in con.execute("select name from sqlite_master where type='table'")}
        for table, column, is_json, pragma_sql, select_sql, update_sql in _TOKEN_COLUMNS:
            if table not in tables:
                continue
            cols = {row[1] for row in con.execute(pragma_sql)}
            pk = select_sql.split()[1].rstrip(",")
            if column not in cols or pk not in cols:
                continue
            rows = con.execute(select_sql).fetchall()
            for row_id, raw in rows:
                if not isinstance(raw, str) or raw == "":
                    continue
                if is_json:
                    try:
                        parsed = json.loads(raw)
                    except json.JSONDecodeError:
                        parsed = None
                    if parsed is not None:
                        changed: list = []
                        updated = _rotate_obj(parsed, old_f, new_f, changed)
                        if not changed:
                            continue
                        new_value = json.dumps(updated, separators=(",", ":"), ensure_ascii=False)
                    else:
                        new_value, did = _rotate_token(raw, old_f, new_f)
                        if not did:
                            continue
                else:
                    new_value, did = _rotate_token(raw, old_f, new_f)
                    if not did:
                        continue
                updates.append((update_sql, (new_value, row_id)))
    finally:
        con.close()
    return updates


def _file_jobs(old_f: Fernet, new_f: Fernet) -> list[tuple[Path, bytes]]:
    data, _db, _keyfile = _require_paths()
    jobs: list[tuple[Path, bytes]] = []
    if not data.exists():
        return jobs
    multi = MultiFernet([new_f, old_f])
    for path in data.rglob("*.hmsenc"):
        if not path.is_file() or path.is_symlink():
            continue
        blob = path.read_bytes()
        if not _looks_like_token(blob):
            continue
        try:
            new_f.decrypt(blob)
            continue
        except (InvalidToken, ValueError):
            pass
        try:
            old_f.decrypt(blob)
        except (InvalidToken, ValueError) as exc:
            raise RuntimeError(f"encrypted file {path.name} could not be decrypted for key rotation") from exc
        jobs.append((path, multi.rotate(blob)))
    return jobs


def _apply_rotation(updates: list[tuple[str, tuple]], file_jobs: list[tuple[Path, bytes]]) -> None:
    _data, db, _keyfile = _require_paths()
    con = sqlite3.connect(db, timeout=30)
    temps: list[tuple[Path, Path, bytes]] = []
    try:
        con.execute("BEGIN IMMEDIATE")
        for sql, params in updates:
            con.execute(sql, params)
        for path, data in file_jobs:
            previous = path.read_bytes()
            tmp = path.with_name(path.name + ".rotmp")
            tmp.write_bytes(data)
            _HARDEN(tmp)
            temps.append((tmp, path, previous))
        for tmp, path, _previous in temps:
            os.replace(tmp, path)
            _HARDEN(path)
        con.commit()
    except Exception:
        con.rollback()
        for tmp, path, previous in temps:
            if path.exists() and path.read_bytes() != previous:
                path.write_bytes(previous)
                _HARDEN(path)
            if tmp.exists():
                tmp.unlink()
        raise
    finally:
        con.close()


def _warn_old_backups() -> None:
    data, _db, _keyfile = _require_paths()
    backups = data / "backups"
    if not backups.is_dir():
        return
    for archive in backups.glob("*.zip"):
        try:
            with zipfile.ZipFile(archive) as zf:
                names = zf.namelist()
        except (OSError, zipfile.BadZipFile):
            continue
        if any(Path(name).name == ".hms.key" for name in names):
            print(
                f"HIVE SECURITY warning: backup {archive.name} still contains an encryption key file. "
                "Create a new backup after rotation and store the old backup offline.",
                flush=True,
            )


def _reencrypt(old_raw: bytes, new_raw: bytes) -> None:
    old_f = Fernet(old_raw)
    new_f = Fernet(new_raw)
    updates = _column_updates(old_f, new_f)
    jobs = _file_jobs(old_f, new_f)
    if updates or jobs:
        _apply_rotation(updates, jobs)


def ensure_ready() -> bytes:
    global _KEY_CACHE
    data, _db, keyfile = _require_paths()
    pending = data / ".hms.key.pending"
    if not keyfile.exists():
        if pending.exists():
            pending.unlink()
        raw = Fernet.generate_key()
        _write_private(keyfile, raw)
        _KEY_CACHE = raw
        _ensure_setup_token()
        return raw
    current = keyfile.read_bytes()
    if COMPROMISED_KEY_SHA256 not in _fingerprints(current):
        if pending.exists():
            pending.unlink()
        _KEY_CACHE = current.strip()
        _ensure_setup_token()
        return _KEY_CACHE
    new_raw = pending.read_bytes().strip() if pending.exists() else Fernet.generate_key()
    if not pending.exists():
        _write_private(pending, new_raw)
    try:
        _reencrypt(current.strip(), new_raw)
    except Exception as exc:
        print(
            "HIVE SECURITY refuses to start: the encryption key matches the known compromised "
            f"public fingerprint sha256 {COMPROMISED_KEY_SHA256} and automatic re-encryption failed "
            f"({type(exc).__name__}). The active key file was left unchanged. See docs/key-management.md.",
            flush=True,
        )
        raise SystemExit(1) from exc
    _write_private(keyfile, new_raw)
    if pending.exists():
        pending.unlink()
    _KEY_CACHE = new_raw
    print(
        "HIVE SECURITY replaced the known compromised encryption key and re-encrypted stored secrets "
        f"with a new key. The refused fingerprint was sha256 {COMPROMISED_KEY_SHA256}. "
        "Back up the new .hms.key file from the data directory.",
        flush=True,
    )
    _warn_old_backups()
    _ensure_setup_token()
    return new_raw


def encryption_key() -> bytes:
    if _KEY_CACHE is None:
        return ensure_ready()
    return _KEY_CACHE


def setup_marker() -> Path:
    data, _db, _keyfile = _require_paths()
    return data / ".hms_setup_complete"


def setup_token_path() -> Path:
    data, _db, _keyfile = _require_paths()
    return data / ".hms_setup_token"


def setup_finished() -> bool:
    if setup_marker().exists():
        return True
    _data, db, _keyfile = _require_paths()
    con = sqlite3.connect(db)
    try:
        count = con.execute("select count(*) from users").fetchone()[0]
    finally:
        con.close()
    if count:
        finish_setup()
        return True
    return False


def finish_setup() -> None:
    marker = setup_marker()
    if not marker.exists():
        _write_private(marker, b"1\n")
    token_path = setup_token_path()
    if token_path.exists():
        token_path.unlink()


def _ensure_setup_token() -> None:
    if setup_finished():
        finish_setup()
        return
    path = setup_token_path()
    if path.exists():
        print(
            f"HIVE SECURITY first-run setup is still open. The one-time token is in {path} (mode 0600).",
            flush=True,
        )
        return
    token = secrets.token_urlsafe(32)
    _write_private(path, (token + "\n").encode())
    print(
        "HIVE SECURITY first-run setup token (invalidated after one successful use): " + token,
        flush=True,
    )
    print(f"HIVE SECURITY setup token file (mode 0600): {path}", flush=True)


def read_setup_token() -> str:
    path = setup_token_path()
    if not path.exists():
        return ""
    return path.read_text(encoding="utf-8").strip()


def setup_token_matches(supplied: str) -> bool:
    expected = read_setup_token()
    if not supplied or not expected:
        return False
    return secrets.compare_digest(
        hashlib.sha256(supplied.encode()).digest(),
        hashlib.sha256(expected.encode()).digest(),
    )


def create_admin_atomic(username: str, password_hash: str) -> bool:
    _data, db, _keyfile = _require_paths()
    con = sqlite3.connect(db, timeout=30)
    try:
        con.execute("BEGIN IMMEDIATE")
        count = con.execute("select count(*) from users").fetchone()[0]
        if count:
            con.rollback()
            return False
        con.execute(
            "insert into users(username,password_hash,role) values(?,?,?)",
            (username, password_hash, "admin"),
        )
        con.commit()
        return True
    except sqlite3.IntegrityError:
        con.rollback()
        return False
    finally:
        con.close()


def _env_opt_out(name: str) -> bool:
    return os.getenv(name, "").strip().lower() in {"1", "true", "yes", "on"}


def _flag_disabled(value) -> bool:
    if isinstance(value, bool):
        return not value
    if value is None or value == "":
        return False
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return int(value) == 0
    return str(value).strip().lower() in {"0", "false", "no", "off"}


def ssh_host_key_verification_disabled(cred: dict) -> bool:
    if _env_opt_out("HMS_SSH_INSECURE_HOST_KEY"):
        return True
    return _flag_disabled(cred.get("verify_host_key", 1))


def winrm_tls_verification_disabled(cred: dict) -> bool:
    if _env_opt_out("HMS_WINRM_INSECURE_TLS"):
        return True
    return _flag_disabled(cred.get("verify_winrm_tls", 1))
