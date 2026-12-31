"""Signer matches Overwatch HMAC-SHA256 of `{timestamp}.{rawBody}`."""
from __future__ import annotations

import hashlib
import hmac
import unittest

from scripts.upload_coverage import sign_payload, signature_header

# Fixed vector. Overwatch signs the same bytes with createHmac("sha256", secret).
SECRET = "ow-test-secret"
TIMESTAMP = "1700000000000"
RAW_BODY = '{"id":"coverage-fixed","repo":"wizhardhacker1/HIVE-SECURITY","coverage":81.5}'


def overwatch_signature(secret: str, timestamp: str, raw_body: str) -> str:
    return hmac.new(
        secret.encode("utf-8"),
        f"{timestamp}.{raw_body}".encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()


class UploadCoverageSignerTests(unittest.TestCase):
    def test_signer_matches_overwatch_fixed_vector(self) -> None:
        expected = overwatch_signature(SECRET, TIMESTAMP, RAW_BODY)
        self.assertEqual(sign_payload(SECRET, TIMESTAMP, RAW_BODY), expected)
        self.assertEqual(
            signature_header(SECRET, TIMESTAMP, RAW_BODY),
            "sha256=" + expected,
        )
        self.assertEqual(
            expected,
            "b049f7ad4b55c61ad3246a0fed9c780788f06c1197517db512d50aea8b1fdfc3",
        )


if __name__ == "__main__":
    unittest.main()
