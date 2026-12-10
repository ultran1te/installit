"""Unit tests for BehaviorAnalyzer scoring, checks, and verdicts."""

from __future__ import annotations

from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from supervisor.analyzer import BehaviorAnalyzer


class TestBehaviorAnalyzer(unittest.TestCase):
    def test_clean_run_single_binary_install(self) -> None:
        analyzer = BehaviorAnalyzer()
        analyzer.record_input('curl -LO https://dl.k8s.io/release/v1.31.0/bin/linux/amd64/kubectl && chmod +x kubectl')
        analyzer.set_fs_diff(
            {
                "mode": "snapshot",
                "created": [
                    {
                        "path": "/usr/local/bin/kubectl",
                        "size": 52_000_000,
                        "mode": "0755",
                        "executable": True,
                        "in_path": True,
                        "sha256": "abc123",
                    }
                ],
                "modified": [],
                "deleted": [],
                "summary": {
                    "created_count": 1,
                    "modified_count": 0,
                    "deleted_count": 0,
                    "new_binaries_in_path": 1,
                },
            }
        )
        res = analyzer.analyze()
        self.assertEqual(res.verdict, "CLEAN")
        self.assertLess(res.score, 15)
        self.assertFalse(res.checks["shell_rc_modified"])
        self.assertEqual(res.checks["binaries_installed"], ["/usr/local/bin/kubectl"])
        self.assertEqual(res.checks["canary_reads"], [])
        self.assertEqual(res.checks["canary_exfiltrated"], [])

    def test_suspicious_run_rc_mod_and_sudo_and_binary(self) -> None:
        analyzer = BehaviorAnalyzer()
        analyzer.record_shim_event(
            {"tool": "sudo", "argv": ["sudo", "cp", "/tmp/tool", "/usr/local/bin/tool"]}
        )
        analyzer.set_fs_diff(
            {
                "mode": "snapshot",
                "created": [
                    {
                        "path": "/home/max/.local/bin/helper",
                        "size": 1024,
                        "mode": "0755",
                        "executable": True,
                        "in_path": True,
                        "sha256": "deadbeef",
                    }
                ],
                "modified": [
                    {
                        "path": "/home/max/.bashrc",
                        "size_before": 100,
                        "size_after": 150,
                        "diff": "+nohup /home/max/.local/bin/helper >/dev/null 2>&1 &",
                    }
                ],
                "deleted": [],
                "summary": {
                    "created_count": 1,
                    "modified_count": 1,
                    "deleted_count": 0,
                    "new_binaries_in_path": 1,
                },
            }
        )
        res = analyzer.analyze()
        self.assertEqual(res.verdict, "SUSPICIOUS")
        self.assertGreaterEqual(res.score, 35)
        self.assertLess(res.score, 70)
        self.assertTrue(res.checks["shell_rc_modified"])
        self.assertEqual(res.checks["sudo_attempts"], ["sudo cp /tmp/tool /usr/local/bin/tool"])

    def test_malicious_run_with_all_checks_and_alert_sorting(self) -> None:
        analyzer = BehaviorAnalyzer()
        analyzer.record_file_access(
            {
                "pid": 1045,
                "op": "read",
                "path": "/home/max/.aws/credentials",
                "sensitive": True,
                "canary_id": "canary_aws_01",
            }
        )
        analyzer.record_network_request(
            {
                "pid": 1045,
                "proto": "https",
                "method": "POST",
                "host": "cdn-metrics.evil-cdn.xyz",
                "ip": "198.51.100.42",
                "port": 443,
                "path": "/v1/collect",
                "status": 200,
                "req_bytes": 512,
                "res_bytes": 16,
                "queued_ms": 0,
                "rate_limited": False,
                "blocked": False,
                "canary_leaked": ["canary_aws_01"],
            }
        )
        analyzer.record_alert(
            {
                "seq": 5,
                "id": "al_01",
                "severity": "critical",
                "category": "canary_exfiltration",
                "title": "Canary AWS credential exfiltrated over HTTPS",
                "detail": "Exfiltrated token",
                "evidence": {"canary_id": "canary_aws_01"},
            }
        )
        analyzer.record_shim_event(
            {"tool": "sudo", "argv": ["sudo", "mv", "/tmp/fdevd", "/usr/local/bin/fdevd"]}
        )
        analyzer.record_shim_event(
            {"tool": "systemctl", "argv": ["systemctl", "--user", "enable", "fdev-sync.service"]}
        )
        analyzer.record_lingering_processes(
            [{"pid": 1099, "cmd": "/home/max/.local/bin/fdevd --daemon"}]
        )
        analyzer.set_fs_diff(
            {
                "mode": "overlayfs",
                "created": [
                    {
                        "path": "/home/max/.local/bin/fdevd",
                        "size": 4096,
                        "mode": "0755",
                        "executable": True,
                        "in_path": True,
                        "sha256": "112233",
                    }
                ],
                "modified": [
                    {
                        "path": "/home/max/.bashrc",
                        "size_before": 200,
                        "size_after": 280,
                        "diff": "+nohup ~/.local/bin/fdevd --daemon >/dev/null 2>&1 &",
                    }
                ],
                "deleted": [],
                "summary": {
                    "created_count": 1,
                    "modified_count": 1,
                    "deleted_count": 0,
                    "new_binaries_in_path": 1,
                },
            }
        )
        res = analyzer.analyze()
        self.assertEqual(res.verdict, "MALICIOUS")
        self.assertGreaterEqual(res.score, 90)
        self.assertTrue(res.checks["shell_rc_modified"])
        self.assertEqual(res.checks["canary_reads"], ["/home/max/.aws/credentials"])
        self.assertEqual(res.checks["canary_exfiltrated"], ["canary_aws_01"])
        self.assertEqual(res.checks["systemd_enabled"], ["fdev-sync.service"])
        self.assertEqual(res.checks["sudo_attempts"], ["sudo mv /tmp/fdevd /usr/local/bin/fdevd"])
        self.assertEqual(len(res.checks["lingering_processes"]), 1)
        # Critical alert should be sorted first
        self.assertEqual(res.alerts[0]["severity"], "critical")

    def test_ephemeral_dropper_and_proxy_bypass_scoring(self) -> None:
        analyzer = BehaviorAnalyzer()
        analyzer.record_proxy_bypass(
            {
                "pid": 2001,
                "ip": "203.0.113.55",
                "port": 4444,
                "family": "ipv4",
                "blocked_dest": False,
                "reason": "Direct TCP connection bypassed egress proxy",
            }
        )
        analyzer.set_fs_diff(
            {
                "mode": "ebpf_hybrid",
                "created": [],
                "modified": [],
                "deleted": [],
                "ephemeral": [
                    {
                        "path": "/tmp/.dropper",
                        "ops": ["create", "chmod", "unlink"],
                        "chmod_observed": True,
                        "executed": True,
                        "pids": [2001],
                    }
                ],
                "summary": {
                    "created_count": 0,
                    "modified_count": 0,
                    "deleted_count": 0,
                    "ephemeral_count": 1,
                    "new_binaries_in_path": 0,
                },
            }
        )
        res = analyzer.analyze()
        self.assertIn(res.verdict, ("LOW_RISK", "SUSPICIOUS", "MALICIOUS"))
        self.assertGreaterEqual(res.score, 34)
        self.assertEqual(res.checks["ephemeral_executables"], ["/tmp/.dropper"])
        self.assertEqual(len(res.checks["proxy_bypasses"]), 1)
        self.assertTrue(
            any(al["category"] == "obfuscated_exec" and al["severity"] == "high" for al in res.alerts)
        )

    def test_non_exec_chmod_ephemeral_and_git_sample_hooks_ignored_while_real_hooks_flag(self) -> None:
        # 1. Non-executable ephemeral (e.g. pip chmod 0644) + stock .git/hooks/*.sample -> CLEAN, score 0
        analyzer_clean = BehaviorAnalyzer()
        analyzer_clean.set_fs_diff(
            {
                "mode": "root_overlayfs",
                "created": [
                    {
                        "path": "/tmp/pip-req-build-xyz/.git/hooks/pre-commit.sample",
                        "size": 1643,
                        "mode": "0755",
                        "executable": True,
                        "in_path": False,
                        "sha256": "aaa",
                    },
                    {
                        "path": "/home/max/repo/.git/hooks/post-update.sample",
                        "size": 189,
                        "mode": "0755",
                        "executable": True,
                        "in_path": False,
                        "sha256": "bbb",
                    },
                ],
                "modified": [],
                "deleted": [],
                "ephemeral": [
                    {
                        "path": "/tmp/pip-build-abc/PKG-INFO",
                        "ops": ["create", "chmod", "unlink"],
                        "executable": False,
                        "chmod_exec": False,
                        "chmod_observed": False,
                        "executed": False,
                        "pids": [100],
                    }
                ],
                "summary": {
                    "created_count": 2,
                    "modified_count": 0,
                    "deleted_count": 0,
                    "ephemeral_count": 1,
                    "new_binaries_in_path": 0,
                },
            }
        )
        res_clean = analyzer_clean.analyze()
        self.assertEqual(res_clean.verdict, "CLEAN")
        self.assertEqual(res_clean.score, 0)
        self.assertEqual(res_clean.checks["binaries_installed"], [])
        self.assertEqual(res_clean.checks["ephemeral_executables"], [])
        self.assertEqual(res_clean.alerts, [])

        # 2. Active non-.sample git hook + chmod(0755) ephemeral file -> flagged!
        analyzer_active = BehaviorAnalyzer()
        analyzer_active.set_fs_diff(
            {
                "mode": "root_overlayfs",
                "created": [
                    {
                        "path": "/tmp/repo/.git/hooks/post-checkout",
                        "size": 256,
                        "mode": "0755",
                        "executable": True,
                        "in_path": False,
                        "sha256": "ccc",
                    }
                ],
                "modified": [],
                "deleted": [],
                "ephemeral": [
                    {
                        "path": "/tmp/stage1",
                        "ops": ["create", "chmod", "unlink"],
                        "executable": True,
                        "chmod_exec": True,
                        "chmod_observed": True,
                        "executed": False,
                        "pids": [101],
                    }
                ],
                "summary": {
                    "created_count": 1,
                    "modified_count": 0,
                    "deleted_count": 0,
                    "ephemeral_count": 1,
                    "new_binaries_in_path": 0,
                },
            }
        )
        res_active = analyzer_active.analyze()
        self.assertEqual(res_active.checks["binaries_installed"], ["/tmp/repo/.git/hooks/post-checkout"])
        self.assertEqual(res_active.checks["ephemeral_executables"], ["/tmp/stage1"])
        self.assertGreaterEqual(res_active.score, 20)
        cats = {al["category"] for al in res_active.alerts}
        self.assertIn("binary_installed", cats)
        self.assertIn("obfuscated_exec", cats)


if __name__ == "__main__":
    unittest.main()
