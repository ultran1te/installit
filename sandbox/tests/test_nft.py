"""Unit tests for scoped nftables anti-bypass egress guard."""

from __future__ import annotations

from pathlib import Path
import sys
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from supervisor import nft


class TestNftablesGuard(unittest.TestCase):
    def test_build_ruleset_scopes_to_uid_loopback_and_dns(self) -> None:
        guard = nft.NftablesGuard(target_uid=1001, run_id="run_1A260E1B195D", nft_bin="/usr/sbin/nft")
        self.assertTrue(guard.table_name.startswith("installit_sb_"))
        rules = guard.build_ruleset()
        self.assertIn(f"table inet {guard.table_name}", rules)
        self.assertIn("meta skuid != 1001 accept", rules)
        self.assertIn('oifname "lo" accept', rules)
        self.assertIn("udp dport 53 accept", rules)
        self.assertIn("tcp dport 53 accept", rules)
        self.assertIn("meta skuid 1001 reject", rules)

    def test_install_and_cleanup_lifecycle(self) -> None:
        calls: list[tuple[list[str], str | None]] = []

        def _fake_run(cmd, **kwargs):
            calls.append((list(cmd), kwargs.get("input")))
            return mock.Mock(returncode=0, stdout="", stderr="")

        guard = nft.NftablesGuard(target_uid=1001, run_id="run_test_abc123", nft_bin="/usr/sbin/nft")
        with (
            mock.patch.object(nft.sys, "platform", "linux"),
            mock.patch.object(nft.os, "geteuid", return_value=0),
            mock.patch.object(nft.subprocess, "run", side_effect=_fake_run),
        ):
            self.assertTrue(guard.install())
            self.assertTrue(guard.active)
            self.assertEqual(calls[0][0], ["/usr/sbin/nft", "-f", "-"])
            self.assertIn("meta skuid 1001 reject", calls[0][1] or "")

            guard.cleanup()
            self.assertFalse(guard.active)
            self.assertEqual(calls[1][0], ["/usr/sbin/nft", "delete", "table", "inet", guard.table_name])

            # Second cleanup is a no-op
            guard.cleanup()
            self.assertEqual(len(calls), 2)

    def test_fails_open_gracefully_on_permission_error_or_missing_binary(self) -> None:
        guard = nft.NftablesGuard(target_uid=1001, run_id="run_failopen", nft_bin="/usr/sbin/nft")
        with (
            mock.patch.object(nft.sys, "platform", "linux"),
            mock.patch.object(nft.os, "geteuid", return_value=0),
            mock.patch.object(
                nft.subprocess,
                "run",
                return_value=mock.Mock(returncode=1, stdout="", stderr="Operation not permitted"),
            ),
        ):
            self.assertFalse(guard.install())
            self.assertFalse(guard.active)
            # Cleanup should not fail
            guard.cleanup()

        guard_no_bin = nft.NftablesGuard(target_uid=1001, run_id="run_nobin", nft_bin="")
        with (
            mock.patch.object(nft.sys, "platform", "linux"),
            mock.patch.object(nft.os, "geteuid", return_value=0),
        ):
            self.assertFalse(guard_no_bin.install())


if __name__ == "__main__":
    unittest.main()
