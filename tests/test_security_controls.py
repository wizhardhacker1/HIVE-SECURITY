"""Security controls for the installer archives and the container application."""
from __future__ import annotations

import hashlib
import io
import os
import shutil
import sqlite3
import sys
import tempfile
import threading
import unittest
import zipfile
from pathlib import Path

from cryptography.fernet import Fernet

ROOT = Path(__file__).resolve().parents[1]
COMPROMISED = "".join((
    "63528283",
    "7db04e52",
    "b1dfe7dc",
    "f7f57980",
    "89899e58",
    "051ee1b4",
    "0af4b515",
    "a91ab40c",
))
ZIPS = (
    "HIVE_SECURITY_0_7_37_Windows_INSTALL.zip",
    "HIVE_SECURITY_0_7_49_LINUX_INSTALL.zip",
    "HIVE_SECURITY_0_7_50_RHEL_INSTALL.zip",
    "HIVE_SECURITY_DOCKER_PODMAN_0_7_45.zip",
)


def _bad(name: str) -> bool:
    parts = [part for part in name.split("/") if part]
    if "__pycache__" in parts:
        return True
    base = parts[-1] if parts else ""
    return base.endswith((".pyc", ".pyo", ".key", ".db")) or base == ".env"


class ArchiveTests(unittest.TestCase):
    def test_archives_exclude_secrets_and_bytecode(self):
        sys.path.insert(0, str(ROOT))
        from scripts.check_release_archives import check_zip

        for name in ZIPS:
            path = ROOT / name
            self.assertTrue(path.is_file(), name)
            self.assertEqual(check_zip(path), [], name)

    def test_shipped_security_module_matches_canonical_source(self):
        canonical = (ROOT / "security" / "hms_security.py").read_bytes()
        found = 0
        for name in ZIPS:
            with zipfile.ZipFile(ROOT / name) as zf:
                matches = [item for item in zf.namelist() if item.endswith("/app/hms_security.py")]
                self.assertEqual(len(matches), 1, name)
                self.assertEqual(zf.read(matches[0]), canonical, name)
                found += 1
                self.assertFalse(any(_bad(item) for item in zf.namelist()), name)
        self.assertEqual(found, 4)

    def test_checker_rejects_a_key_member(self):
        sys.path.insert(0, str(ROOT))
        from scripts.check_release_archives import check_zip

        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w") as zf:
            zf.writestr("payload/data/.hms.key", b"not-a-real-key")
        path = Path(tempfile.mkdtemp()) / "sample.zip"
        path.write_bytes(buffer.getvalue())
        self.addCleanup(shutil.rmtree, path.parent, True)
        problems = check_zip(path)
        self.assertTrue(any("key file" in item for item in problems))


class AppControlTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = Path(tempfile.mkdtemp(prefix="hive-sec-"))
        with zipfile.ZipFile(ROOT / "HIVE_SECURITY_DOCKER_PODMAN_0_7_45.zip") as zf:
            zf.extractall(cls.tmp)
        cls.appsrc = cls.tmp / "HIVE_SECURITY_DOCKER_PODMAN_0_7_45" / "hive" / "appsrc"
        cls.data = cls.tmp / "data"
        cls.data.mkdir()
        os.environ["HMS_DATA_DIR"] = str(cls.data)
        os.environ["HMS_ALLOWED_HOSTS"] = "testserver,localhost,127.0.0.1"
        os.environ.pop("HMS_HTTPS", None)
        os.environ.pop("HMS_SSH_INSECURE_HOST_KEY", None)
        os.environ.pop("HMS_WINRM_INSECURE_TLS", None)
        sys.path.insert(0, str(cls.appsrc))
        import app.main as main
        import app.hms_security as hms_security

        cls.main = main
        cls.hms = hms_security

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def test_01_fresh_key_is_not_the_compromised_fingerprint(self):
        raw = self.hms.encryption_key()
        self.assertNotIn(COMPROMISED, {hashlib.sha256(raw).hexdigest(), hashlib.sha256(raw.strip()).hexdigest()})
        self.assertEqual(self.hms.COMPROMISED_KEY_SHA256, COMPROMISED)
        mode = (self.data / ".hms.key").stat().st_mode & 0o777
        self.assertEqual(mode, 0o600)
        self.assertTrue((self.data / ".hms_setup_token").is_file())

    def test_02_setup_requires_token_once_and_then_disappears(self):
        from fastapi.testclient import TestClient

        token = (self.data / ".hms_setup_token").read_text(encoding="utf-8").strip()
        with TestClient(self.main.app) as client:
            missing = client.post("/api/auth/setup", json={"username": "admin", "password": "correct-horse-battery"})
            self.assertEqual(missing.status_code, 401)
            wrong = client.post(
                "/api/auth/setup",
                json={"username": "admin", "password": "correct-horse-battery", "setup_token": "nope"},
            )
            self.assertEqual(wrong.status_code, 401)
            created = client.post(
                "/api/auth/setup",
                json={"username": "admin", "password": "correct-horse-battery", "setup_token": token},
            )
            self.assertEqual(created.status_code, 200, created.text)
            self.assertFalse((self.data / ".hms_setup_token").exists())
            self.assertTrue((self.data / ".hms_setup_complete").is_file())
            again = client.post(
                "/api/auth/setup",
                json={"username": "other", "password": "correct-horse-battery", "setup_token": token},
            )
            self.assertEqual(again.status_code, 404)
            os.environ["HMS_HTTPS"] = "1"
            try:
                logged = client.post("/api/auth/login", json={"username": "admin", "password": "correct-horse-battery"})
            finally:
                os.environ.pop("HMS_HTTPS", None)
            self.assertEqual(logged.status_code, 200, logged.text)
            self.assertIn("secure", logged.headers.get("set-cookie", "").lower())

    def test_03_only_one_admin_wins_a_race(self):
        self.assertFalse(self.hms.create_admin_atomic("second", "hash-does-not-matter"))
        results = []

        def attempt(name: str):
            results.append(self.hms.create_admin_atomic(name, "x"))

        threads = [threading.Thread(target=attempt, args=(f"racer{i}",)) for i in range(4)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        self.assertEqual(results, [False, False, False, False])
        with sqlite3.connect(self.data / "hive_mind_security.db") as con:
            self.assertEqual(con.execute("select count(*) from users").fetchone()[0], 1)

    def test_04_compromised_fingerprint_is_replaced_and_secrets_rotate(self):
        old = Fernet.generate_key()
        token = Fernet(old).encrypt(b"scan-secret").decode()
        with sqlite3.connect(self.data / "hive_mind_security.db") as con:
            con.execute(
                "insert into scan_credentials(username,cred_type,target_username,secret_enc,domain,key_enc) values(?,?,?,?,?,?)",
                ("admin", "ssh", "root", token, "", ""),
            )
        keyfile = self.data / ".hms.key"
        keyfile.write_bytes(old)
        self.hms._KEY_CACHE = None
        previous = self.hms.COMPROMISED_KEY_SHA256
        self.hms.COMPROMISED_KEY_SHA256 = hashlib.sha256(old).hexdigest()
        try:
            new_raw = self.hms.ensure_ready()
        finally:
            self.hms.COMPROMISED_KEY_SHA256 = previous
        self.assertNotEqual(new_raw, old)
        self.assertEqual(hashlib.sha256(keyfile.read_bytes()).hexdigest(), hashlib.sha256(new_raw).hexdigest())
        with sqlite3.connect(self.data / "hive_mind_security.db") as con:
            stored = con.execute("select secret_enc from scan_credentials where username='admin'").fetchone()[0]
        self.assertEqual(Fernet(new_raw).decrypt(stored.encode()), b"scan-secret")
        with self.assertRaises(Exception):
            Fernet(old).decrypt(stored.encode())

    def test_05_unreadable_ciphertext_refuses_the_compromised_key(self):
        planted = Fernet.generate_key()
        keyfile = self.data / ".hms.key"
        original = keyfile.read_bytes()
        keyfile.write_bytes(planted)
        with sqlite3.connect(self.data / "hive_mind_security.db") as con:
            con.execute("update scan_credentials set secret_enc=? where username='admin'", ("gAAAA-not-a-token",))
        self.hms._KEY_CACHE = None
        previous = self.hms.COMPROMISED_KEY_SHA256
        self.hms.COMPROMISED_KEY_SHA256 = hashlib.sha256(planted).hexdigest()
        try:
            with self.assertRaises(SystemExit):
                self.hms.ensure_ready()
        finally:
            self.hms.COMPROMISED_KEY_SHA256 = previous
        self.assertEqual(keyfile.read_bytes(), planted)
        keyfile.write_bytes(original)
        self.hms._KEY_CACHE = original.strip()
        with sqlite3.connect(self.data / "hive_mind_security.db") as con:
            con.execute("update scan_credentials set secret_enc='' where username='admin'")

    def test_07_health_omits_paths_and_version(self):
        from fastapi.testclient import TestClient

        with TestClient(self.main.app) as client:
            response = client.get("/api/health")
        self.assertEqual(response.status_code, 200)
        body = response.json()
        self.assertEqual(set(body), {"status", "product"})
        self.assertEqual(body["status"], "ok")

    def test_06_transport_verification_defaults_on(self):
        self.assertFalse(self.hms.ssh_host_key_verification_disabled({}))
        self.assertFalse(self.hms.winrm_tls_verification_disabled({}))
        self.assertTrue(self.hms.ssh_host_key_verification_disabled({"verify_host_key": 0}))
        self.assertTrue(self.hms.winrm_tls_verification_disabled({"verify_winrm_tls": False}))
        os.environ["HMS_SSH_INSECURE_HOST_KEY"] = "1"
        os.environ["HMS_WINRM_INSECURE_TLS"] = "1"
        try:
            self.assertTrue(self.hms.ssh_host_key_verification_disabled({"verify_host_key": 1}))
            self.assertTrue(self.hms.winrm_tls_verification_disabled({"verify_winrm_tls": 1}))
        finally:
            os.environ.pop("HMS_SSH_INSECURE_HOST_KEY", None)
            os.environ.pop("HMS_WINRM_INSECURE_TLS", None)


if __name__ == "__main__":
    unittest.main()
