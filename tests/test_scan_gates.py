"""Gates for gitleaks allowlisting and Trivy ignore/misconfig policy."""
from __future__ import annotations

import json
import tempfile
import unittest
from datetime import date, timedelta
from pathlib import Path

from scripts.gitleaks_gate import allowed_secret
from scripts.trivy_gate import check_ignore, walk


class GitleaksAllowlistTests(unittest.TestCase):
    def test_other_secret_is_not_allowlisted(self) -> None:
        self.assertFalse(allowed_secret("not-the-withdrawn-installer-key"))
        self.assertFalse(allowed_secret(""))


class TrivyIgnoreTests(unittest.TestCase):
    def test_comments_only_file_is_valid(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "trivyignore"
            path.write_text("# none\n\n", encoding="utf-8")
            self.assertEqual(check_ignore(path, date.today()), [])

    def test_missing_justification_fails(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "trivyignore"
            path.write_text("CVE-2026-1 exp:2099-01-01\n", encoding="utf-8")
            problems = check_ignore(path, date.today())
            self.assertEqual(len(problems), 1)
            self.assertIn("justification", problems[0])

    def test_empty_justification_fails(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "trivyignore"
            path.write_text("CVE-2026-1 exp:2099-01-01 justification:\n", encoding="utf-8")
            problems = check_ignore(path, date.today())
            self.assertEqual(len(problems), 1)
            self.assertIn("empty", problems[0])

    def test_future_justified_exception_is_valid(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "trivyignore"
            day = (date.today() + timedelta(days=30)).isoformat()
            path.write_text(
                f"CVE-2026-1 exp:{day} justification: upstream has no release yet\n",
                encoding="utf-8",
            )
            self.assertEqual(check_ignore(path, date.today()), [])

    def test_expired_exception_fails(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "trivyignore"
            path.write_text(
                "CVE-2026-1 exp:2000-01-01 justification: old waiver\n",
                encoding="utf-8",
            )
            problems = check_ignore(path, date.today())
            self.assertEqual(len(problems), 1)
            self.assertIn("expired", problems[0])


class TrivyReportTests(unittest.TestCase):
    def _write(self, payload: dict) -> Path:
        handle = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False)
        json.dump(payload, handle)
        handle.close()
        return Path(handle.name)

    def test_unfixed_high_does_not_block_and_fixed_high_does(self) -> None:
        path = self._write({
            "Results": [{
                "Target": "image",
                "Vulnerabilities": [
                    {"VulnerabilityID": "CVE-1", "PkgName": "libc", "Severity": "HIGH", "Status": "affected", "FixedVersion": ""},
                    {"VulnerabilityID": "CVE-2", "PkgName": "openssl", "Severity": "HIGH", "Status": "fixed", "FixedVersion": "1.2.3"},
                ],
            }],
        })
        blocked, leftover = walk(path)
        self.assertEqual(leftover, ["image: CVE-1 libc HIGH unfixed"])
        self.assertEqual(blocked, ["image: CVE-2 openssl HIGH"])

    def test_misconfig_high_blocks(self) -> None:
        path = self._write({
            "Results": [{
                "Target": "Dockerfile",
                "Misconfigurations": [
                    {"ID": "DS-0002", "Title": "Image user should not be root", "Severity": "HIGH", "Status": "FAIL"},
                    {"ID": "DS-0001", "Title": "Note", "Severity": "LOW", "Status": "FAIL"},
                ],
            }],
        })
        blocked, leftover = walk(path)
        self.assertEqual(leftover, [])
        self.assertEqual(blocked, ["Dockerfile: DS-0002 Image user should not be root HIGH"])


if __name__ == "__main__":
    unittest.main()
