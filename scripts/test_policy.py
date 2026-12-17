#!/usr/bin/env python3
"""Unit tests for the deploy gate. These must pass even when the release scans fail."""
import datetime as dt
import hashlib
import json
import os
import subprocess
import sys
import tempfile
import textwrap
import unittest
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "scripts"
sys.path.insert(0, str(SCRIPTS))

import dockerfile_policy  # noqa: E402
import owner_config  # noqa: E402
import release_secret_gate  # noqa: E402
import trivy_gate  # noqa: E402
import validate_exceptions  # noqa: E402
import verify_staging_promotion  # noqa: E402

TODAY = dt.date(2026, 12, 17)
DIGEST_A = "sha256:" + "ab" * 32
DIGEST_B = "sha256:" + "cd" * 32
IMAGE_A = "sha256:" + "11" * 32
IMAGE_B = "sha256:" + "22" * 32


def run(script, args, cwd=ROOT):
    return subprocess.run(
        [sys.executable, str(SCRIPTS / script), *args],
        cwd=cwd, capture_output=True, text=True, check=False,
    )


def write_summary(path, entries):
    path.write_text(json.dumps({"owner": "wizhardhacker1", "security": entries}), encoding="utf-8")


class ExceptionsTest(unittest.TestCase):
    def test_committed_file_is_empty_and_valid(self):
        proc = run("validate_exceptions.py", ["--today", "2026-12-17", "--out", os.devnull])
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("0 active", proc.stdout)

    def test_expired_exception_fails_and_is_not_active(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "exceptions.yaml"
            path.write_text(textwrap.dedent("""
                exceptions:
                  - id: CVE-2024-9999
                    severity: HIGH
                    justification: "Waiting on an upstream release that is not out yet."
                    compensating_control: "The service is not exposed."
                    owner: remediation-owner
                    approver: wizhardhacker1
                    created: 2026-12-01
                    expires: 2026-12-16
            """).strip() + "\n", encoding="utf-8")
            out = Path(tmp) / "summary.json"
            proc = run("validate_exceptions.py", ["--exceptions", str(path), "--today", "2026-12-17", "--out", str(out)])
            self.assertNotEqual(proc.returncode, 0, proc.stdout)
            self.assertIn("expired", proc.stdout)
            self.assertEqual(json.loads(out.read_text())["security"], [])

    def test_wrong_approver_self_approval_and_duration(self):
        limits = validate_exceptions.max_days()
        owner = "wizhardhacker1"
        base = {
            "id": "CVE-2024-1111",
            "severity": "CRITICAL",
            "justification": "No upstream fix has been published for this issue.",
            "compensating_control": "Traffic is blocked at the edge.",
            "owner": "remediation-owner",
            "approver": "someone-else",
            "created": "2026-12-01",
            "expires": "2026-12-20",
        }
        errors, active = validate_exceptions.validate([base], owner, TODAY, "exceptions", limits)
        self.assertTrue(any("not the owner" in err for err in errors))
        self.assertEqual(active, [])

        base["approver"] = "wizhardhacker1"
        base["owner"] = "wizhardhacker1"
        errors, active = validate_exceptions.validate([base], owner, TODAY, "exceptions", limits)
        self.assertTrue(any("self-approval" in err for err in errors))
        self.assertEqual(active, [])

        base["owner"] = "remediation-owner"
        base["expires"] = "2026-02-15"
        base["created"] = "2026-01-01"
        errors, _active = validate_exceptions.validate([base], owner, dt.date(2026, 1, 10), "exceptions", limits)
        self.assertTrue(any("exceeds max" in err for err in errors))

    def test_valid_exception_is_active(self):
        entry = {
            "id": "CVE-2024-2222",
            "severity": "HIGH",
            "justification": "The vulnerable function is not called by this service.",
            "compensating_control": "The port is not published.",
            "owner": "remediation-owner",
            "approver": "wizhardhacker1",
            "created": "2026-12-01",
            "expires": "2026-12-31",
        }
        errors, active = validate_exceptions.validate(
            [entry], "wizhardhacker1", TODAY, "exceptions", validate_exceptions.max_days())
        self.assertEqual(errors, [])
        self.assertEqual(active[0]["id"], "CVE-2024-2222")


class TrivyTest(unittest.TestCase):
    def report(self, severity, fixed=""):
        return {
            "Results": [{
                "Target": "requirements.txt",
                "Vulnerabilities": [{
                    "VulnerabilityID": "CVE-2024-3333",
                    "PkgName": "example",
                    "InstalledVersion": "1.0.0",
                    "FixedVersion": fixed,
                    "Severity": severity,
                    "Title": "example",
                }],
            }],
        }

    def test_high_and_unfixed_high_block_medium_does_not(self):
        with tempfile.TemporaryDirectory() as tmp:
            summary = Path(tmp) / "summary.json"
            report = Path(tmp) / "trivy.json"
            write_summary(summary, [])
            report.write_text(json.dumps(self.report("HIGH", "")), encoding="utf-8")
            proc = run("trivy_gate.py", [str(report), "--exceptions-summary", str(summary)])
            self.assertNotEqual(proc.returncode, 0)
            report.write_text(json.dumps(self.report("MEDIUM", "9")), encoding="utf-8")
            proc = run("trivy_gate.py", [str(report), "--exceptions-summary", str(summary)])
            self.assertEqual(proc.returncode, 0, proc.stdout)

    def test_active_exception_suppresses_only_matching_id(self):
        findings = trivy_gate.collect(self.report("CRITICAL", "2"))
        exc = {"id": "CVE-2024-3333", "expires": "2026-12-31", "package": "example"}
        self.assertIsNotNone(trivy_gate.covered(findings[0], [exc]))
        self.assertIsNone(trivy_gate.covered(findings[0], [{"id": "CVE-other", "expires": "2026-12-31"}]))

    def test_misconfiguration_high_blocks(self):
        report = {"Results": [{"Target": "Dockerfile", "Misconfigurations": [
            {"ID": "DS002", "Severity": "HIGH", "Title": "root user"},
        ]}]}
        self.assertEqual(trivy_gate.collect(report)[0]["severity"], "HIGH")


class ZapAndDockerfileTest(unittest.TestCase):
    def test_high_risk_blocks_at_low_confidence(self):
        with tempfile.TemporaryDirectory() as tmp:
            summary = Path(tmp) / "summary.json"
            report = Path(tmp) / "zap.json"
            write_summary(summary, [])
            report.write_text(json.dumps({"site": [{"alerts": [
                {"alert": "XSS", "pluginid": "40012", "riskcode": "3", "confidence": "1", "riskdesc": "High"},
            ]}]}), encoding="utf-8")
            proc = run("zap_gate.py", [str(report), "--exceptions-summary", str(summary)])
            self.assertNotEqual(proc.returncode, 0)
            report.write_text(json.dumps({"site": [{"alerts": [
                {"alert": "Header", "pluginid": "10038", "riskcode": "2", "confidence": "3", "riskdesc": "Medium"},
            ]}]}), encoding="utf-8")
            proc = run("zap_gate.py", [str(report), "--exceptions-summary", str(summary)])
            self.assertEqual(proc.returncode, 0, proc.stdout)

    def test_dockerfile_rules(self):
        good = "FROM alpine:3@sha256:" + ("ab" * 32) + "\nUSER 10001\n"
        self.assertEqual(dockerfile_policy.check(self._write(good)), [])
        root = "FROM ollama/ollama:latest\nENTRYPOINT [\"/bin/sh\"]\n"
        rules = {rule for rule, _msg in dockerfile_policy.check(self._write(root))}
        self.assertIn("dockerfile-latest-tag", rules)
        self.assertIn("dockerfile-unpinned-base", rules)
        self.assertIn("dockerfile-missing-user", rules)
        named = "FROM python:3.13-slim\nUSER hive\n"
        rules = {rule for rule, _msg in dockerfile_policy.check(self._write(named))}
        self.assertIn("dockerfile-unpinned-base", rules)
        self.assertIn("dockerfile-non-numeric-user", rules)

    def _write(self, text):
        handle = tempfile.NamedTemporaryFile("w", suffix=".Dockerfile", delete=False, encoding="utf-8")
        self.addCleanup(lambda: os.unlink(handle.name))
        # NamedTemporaryFile name ending in .Dockerfile is not required; check() reads the path.
        handle.write(text)
        handle.close()
        return handle.name

    def test_shipped_bundle_dockerfiles_are_gated(self):
        # The policy runs on the Dockerfiles inside the release zip. The hive
        # image on main ends with USER hive, which is dockerfile-non-numeric-user.
        # A fully pinned numeric-user bundle is allowed to pass. Any failure
        # must be one of the known policy rules.
        with tempfile.TemporaryDirectory() as tmp:
            proc = run("extract_archives.py", ["--out", tmp])
            self.assertEqual(proc.returncode, 0, proc.stderr)
            summary = Path(tmp) / "summary.json"
            write_summary(summary, [])
            proc = run("dockerfile_policy.py", ["--root", tmp, "--exceptions-summary", str(summary)])
            if proc.returncode == 0:
                self.assertIn("Dockerfile policy passed", proc.stdout)
                return
            rules = (
                "dockerfile-latest-tag",
                "dockerfile-unpinned-base",
                "dockerfile-missing-user",
                "dockerfile-root-user",
                "dockerfile-non-numeric-user",
                "dockerfile-variable-user",
                "dockerfile-empty-from",
            )
            self.assertTrue(any(rule in proc.stdout for rule in rules), proc.stdout)


class SecretsTest(unittest.TestCase):
    def test_key_database_and_pem_rules(self):
        self.assertEqual(release_secret_gate.classify("payload/data/.hms.key"), "shipped-private-key")
        self.assertEqual(release_secret_gate.classify("data/hive.db"), "shipped-database")
        self.assertIsNone(release_secret_gate.classify(".env.example"))
        self.assertEqual(release_secret_gate.classify("app/.env"), "shipped-env-file")

    def test_zip_slip_and_synthetic_key(self):
        with tempfile.TemporaryDirectory() as tmp:
            archive = Path(tmp) / "HIVE_SECURITY_TEST.zip"
            with zipfile.ZipFile(archive, "w") as zf:
                zf.writestr("payload/data/.hms.key", b"not-a-real-key-value")
            proc = run("release_secret_gate.py", ["--root", tmp])
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn(".hms.key", proc.stdout)
            self.assertNotIn("not-a-real-key-value", proc.stdout + proc.stderr)

            bad = Path(tmp) / "HIVE_SECURITY_SLIP.zip"
            with zipfile.ZipFile(bad, "w") as zf:
                zf.writestr("../outside.txt", b"nope")
            dest = Path(tmp) / "out"
            with self.assertRaises(SystemExit):
                import extract_archives
                extract_archives.extract_one(str(bad), dest)

    def test_pem_banner_is_detected_without_printing_it(self):
        banner = b"-----BEGIN " + b"PRIVATE KEY-----\nMIIB-not-a-real-key\n"
        with tempfile.TemporaryDirectory() as tmp:
            archive = Path(tmp) / "HIVE_SECURITY_PEM.zip"
            with zipfile.ZipFile(archive, "w") as zf:
                zf.writestr("notes/readme.txt", banner)
            proc = run("release_secret_gate.py", ["--root", tmp])
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("pem-private-key", proc.stdout)
            self.assertNotIn("MIIB-not-a-real-key", proc.stdout + proc.stderr)

    def test_shipped_windows_archive_does_not_print_key_material(self):
        # main still ships hive0736_pkg/payload/data/.hms.key, so the gate must
        # fail and must not print the key. Pull request #1 removes that file.
        # A clean archive must not be reported as containing it.
        key_name = "hive0736_pkg/payload/data/.hms.key"
        with zipfile.ZipFile(ROOT / "HIVE_SECURITY_0_7_37_Windows_INSTALL.zip") as zf:
            present = key_name in zf.namelist()
            key = zf.read(key_name) if present else b""
        proc = run("release_secret_gate.py", ["--root", str(ROOT)])
        haystack = (proc.stdout + proc.stderr).encode()
        if present:
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn(".hms.key", proc.stdout)
            self.assertFalse(key in haystack, "secret material was printed by the release gate")
            self.assertNotIn(hashlib.sha256(key).hexdigest(), proc.stdout)
        else:
            self.assertNotIn(".hms.key", proc.stdout)
            self.assertNotIn(key_name, proc.stdout)


class ApprovalTest(unittest.TestCase):
    def binding(self, path, hive=DIGEST_A, ollama=DIGEST_B):
        path.write_text(json.dumps({
            "commit_sha": "a" * 40,
            "images": [
                {"name": "hive", "digest": hive, "image_id": IMAGE_A},
                {"name": "ollama", "digest": ollama, "image_id": IMAGE_B},
            ],
        }), encoding="utf-8")

    def test_round_trip_and_mismatch(self):
        with tempfile.TemporaryDirectory() as tmp:
            binding = Path(tmp) / "binding.json"
            approval = Path(tmp) / "approval.json"
            self.binding(binding)
            proc = run("write_approval.py", [
                "--binding", str(binding), "--out", str(approval),
                "--sha", "a" * 40, "--run-id", "10", "--run-attempt", "1",
            ])
            self.assertEqual(proc.returncode, 0, proc.stderr)
            common = [
                "--approval", str(approval), "--sha", "a" * 40,
                "--run-id", "10", "--run-attempt", "1",
                "--hive-digest", DIGEST_A, "--ollama-digest", DIGEST_B,
                "--hive-image-id", IMAGE_A, "--ollama-image-id", IMAGE_B,
            ]
            proc = run("verify_approval.py", common)
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            proc = run("verify_approval.py", [
                "--approval", str(approval), "--sha", "b" * 40,
                "--run-id", "10", "--run-attempt", "1",
                "--hive-digest", DIGEST_A, "--ollama-digest", DIGEST_B,
                "--hive-image-id", IMAGE_A, "--ollama-image-id", IMAGE_B,
            ])
            self.assertNotEqual(proc.returncode, 0)
            proc = run("verify_approval.py", [
                "--approval", str(approval), "--sha", "a" * 40,
                "--run-id", "10", "--run-attempt", "1",
                "--hive-digest", DIGEST_B, "--ollama-digest", DIGEST_B,
                "--hive-image-id", IMAGE_A, "--ollama-image-id", IMAGE_B,
            ])
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("digest", proc.stdout)

    def test_receipt_must_match_approval_digests(self):
        approval = {
            "commit_sha": "a" * 40,
            "images": [
                {"name": "hive", "digest": DIGEST_A, "image_id": IMAGE_A},
                {"name": "ollama", "digest": DIGEST_B, "image_id": IMAGE_B},
            ],
        }
        approval["run_id"] = "10"
        receipt = {
            "version": 1, "environment": "staging", "result": "success",
            "commit_sha": "a" * 40, "run_id": "10",
            "hive_digest": DIGEST_A, "hive_image_id": IMAGE_A,
            "ollama_digest": DIGEST_B, "ollama_image_id": IMAGE_B,
        }
        self.assertEqual(verify_staging_promotion.receipt_matches(receipt, approval), [])
        receipt["run_id"] = "99"
        approval["run_id"] = "10"
        self.assertTrue(any("different workflow run" in err for err in verify_staging_promotion.receipt_matches(receipt, approval)))
        receipt["run_id"] = "10"
        receipt["hive_digest"] = DIGEST_B
        self.assertTrue(verify_staging_promotion.receipt_matches(receipt, approval))
        receipt["hive_digest"] = DIGEST_A
        receipt["environment"] = "production"
        self.assertTrue(any("not a staging" in err for err in verify_staging_promotion.receipt_matches(receipt, approval)))

    def test_identity_is_pinned_to_the_workflow_file(self):
        ident = owner_config.workflow_identity(
            "wizhardhacker1/HIVE-SECURITY",
            owner_config.approval_workflow(),
            owner_config.trusted_ref(),
        )
        self.assertEqual(
            ident,
            "https://github.com/wizhardhacker1/HIVE-SECURITY/.github/workflows/security-gates.yml@refs/heads/main",
        )
        self.assertEqual(owner_config.deploy_workflow(), owner_config.approval_workflow())
        self.assertEqual(owner_config.deploy_event(), "push")
        self.assertEqual(owner_config.owner_handle(), "wizhardhacker1")


class BundleSplitTest(unittest.TestCase):
    def test_jsonl_is_split_without_rewriting_tokens(self):
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp) / "bundles.jsonl"
            source.write_text('{"mediaType":"bundle","payload":"abc"}\n{"mediaType":"bundle","payload":"def"}\n', encoding="utf-8")
            dest = Path(tmp) / "out"
            proc = run("split_bundles.py", [str(source), str(dest)])
            self.assertEqual(proc.returncode, 0, proc.stderr)
            files = sorted(dest.iterdir())
            self.assertEqual(len(files), 2)
            self.assertIn('"payload":"abc"', files[0].read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main(verbosity=2)
