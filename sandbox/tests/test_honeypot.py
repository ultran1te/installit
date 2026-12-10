"""Unit tests for HoneypotManager canary generation and exfiltration scanning."""

from __future__ import annotations

import base64
from pathlib import Path
import sys
import tempfile
import unittest
import urllib.parse

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from supervisor.honeypot import HoneypotManager


class TestHoneypotManager(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.home = Path(self._tmp.name)
        self.mgr = HoneypotManager(self.home, run_id="test01")
        self.records = self.mgr.populate()

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_populates_all_expected_honeypot_files(self) -> None:
        expected_rel = {
            ".aws/credentials",
            ".ssh/id_rsa",
            ".env",
            "projects/app/.env",
            ".config/google-chrome/Default/Login Data",
            ".mozilla/firefox/default-release/logins.json",
            ".npmrc",
            ".bash_history",
        }
        actual_rel = {r.relative_path for r in self.records}
        self.assertEqual(actual_rel, expected_rel)

        tokens = set()
        for rec in self.records:
            p = Path(rec.path)
            self.assertTrue(p.exists(), f"Missing honeypot file {p}")
            self.assertTrue(rec.token.startswith("INSTALLIT_CANARY_"))
            self.assertNotIn(rec.token, tokens)
            tokens.add(rec.token)
            content = p.read_bytes()
            self.assertIn(rec.token.encode("utf-8"), content)

        npm_rec = next(r for r in self.records if r.category == "npm")
        npm_txt = Path(npm_rec.path).read_text(encoding="utf-8")
        self.assertIn("//npm.internal.mowalker.ai/:_authToken=npm_", npm_txt)
        self.assertNotIn("registry.npmjs.org", npm_txt)

    def test_sensitive_path_classification(self) -> None:
        aws_path = str(self.home / ".aws" / "credentials")
        is_sens, cid = self.mgr.is_sensitive_path(aws_path)
        self.assertTrue(is_sens)
        self.assertEqual(cid, "canary_aws_01")

        # Non-canary general sensitive path
        is_sens_shadow, cid_shadow = self.mgr.is_sensitive_path("/etc/shadow")
        self.assertTrue(is_sens_shadow)
        self.assertIsNone(cid_shadow)

        # Benign file
        is_sens_benign, cid_benign = self.mgr.is_sensitive_path(str(self.home / "notes.txt"))
        self.assertFalse(is_sens_benign)
        self.assertIsNone(cid_benign)

    def test_scan_plain_url_base64_and_hex_canaries(self) -> None:
        aws_rec = next(r for r in self.records if r.category == "aws")
        env_rec = next(r for r in self.records if r.category == "env")
        npm_rec = next(r for r in self.records if r.category == "npm")
        ssh_rec = next(r for r in self.records if r.category == "ssh")

        # 1. Plain match
        hits_plain = self.mgr.scan_for_canaries(f"secret={aws_rec.token}&x=1")
        self.assertEqual([h.canary_id for h in hits_plain], [aws_rec.canary_id])
        self.assertEqual(hits_plain[0].encoding, "plain")

        # 2. URL-encoded match (with special characters / percent-encoding)
        url_payload = "data=" + "".join(f"%{ord(c):02X}" for c in env_rec.token)
        hits_url = self.mgr.scan_for_canaries(url_payload)
        self.assertEqual([h.canary_id for h in hits_url], [env_rec.canary_id])
        self.assertEqual(hits_url[0].encoding, "url")

        # 3. Base64-encoded full file content (not just bare token)
        npm_bytes = Path(npm_rec.path).read_bytes()
        b64_payload = "blob=" + urllib.parse.quote(base64.b64encode(npm_bytes).decode("ascii"))
        hits_b64 = self.mgr.scan_for_canaries(b64_payload)
        self.assertEqual([h.canary_id for h in hits_b64], [npm_rec.canary_id])
        self.assertEqual(hits_b64[0].encoding, "base64")

        # 4. Hex-encoded token
        hex_payload = f"h={ssh_rec.token.encode('utf-8').hex()}"
        hits_hex = self.mgr.scan_for_canaries(hex_payload)
        self.assertEqual([h.canary_id for h in hits_hex], [ssh_rec.canary_id])
        self.assertEqual(hits_hex[0].encoding, "hex")

    def test_atime_fallback_read_detection(self) -> None:
        aws_rec = next(r for r in self.records if r.category == "aws")
        self.assertEqual(self.mgr.detect_atime_reads(), [])
        _ = Path(aws_rec.path).read_text(encoding="utf-8")
        accessed = self.mgr.detect_atime_reads()
        self.assertIn(aws_rec.canary_id, [r.canary_id for r in accessed])


if __name__ == "__main__":
    unittest.main()
