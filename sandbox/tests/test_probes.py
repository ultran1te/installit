"""Unit tests for /health kernel, eBPF, and root OverlayFS capability probes."""

from __future__ import annotations

import json
import os
from pathlib import Path
import stat
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from supervisor import probes
from supervisor.server import probe_capabilities


class TestKernelCapabilityProbes(unittest.TestCase):
    def test_probe_capabilities_exposes_all_required_health_fields(self) -> None:
        caps = probe_capabilities()
        # Legacy fields preserved
        for key in (
            "overlayfs",
            "strace",
            "pty",
            "nftables",
            "cgroup_v2",
            "user",
            "sandbox_user",
            "python_version",
            "kernel",
        ):
            self.assertIn(key, caps)

        # New top-level fields
        self.assertIn("bpf_syscall", caps)
        self.assertIsInstance(caps["bpf_syscall"], bool)
        self.assertIn("root_overlay", caps)
        self.assertIsInstance(caps["root_overlay"], bool)
        self.assertIn("loop_overlay", caps)
        self.assertIsInstance(caps["loop_overlay"], bool)
        self.assertIn("mem_total_mb", caps)
        self.assertIn("mem_available_mb", caps)
        self.assertIn("disk_free_mb", caps)
        self.assertIn("tmp_free_mb", caps)
        self.assertIn("cpu_count", caps)
        self.assertIsInstance(caps["cpu_count"], int)

        # Detailed ebpf sub-object
        ebpf = caps["ebpf"]
        self.assertIsInstance(ebpf, dict)
        for key in (
            "bpf_syscall",
            "bpf_syscall_detail",
            "bpf_jit",
            "btf",
            "uprobe_events",
            "tracefs",
            "tracefs_path",
            "agent_installed",
            "ready",
        ):
            self.assertIn(key, ebpf)

    def test_ebpf_probe_distinguishes_enosys_vs_eperm_vs_ok(self) -> None:
        # 1. ENOSYS -> bpf_syscall False, ready False
        with (
            mock.patch.object(probes, "read_kernel_config", return_value={}),
            mock.patch.object(probes, "probe_bpf_syscall_ctypes", return_value=(False, "enosys")),
            mock.patch.object(probes, "probe_agent_binary", return_value=(False, None)),
            mock.patch.object(probes, "_probe_bpf_jit", return_value=False),
            mock.patch.object(probes, "_probe_btf", return_value=False),
            mock.patch.object(probes, "_probe_tracefs", return_value=(False, "")),
            mock.patch.object(probes, "_probe_uprobe_events", return_value=False),
        ):
            res = probes.probe_ebpf_capabilities()
            self.assertFalse(res["bpf_syscall"])
            self.assertEqual(res["bpf_syscall_detail"], "enosys")
            self.assertFalse(res["ready"])

        # 2. EPERM -> kernel supports bpf_syscall (True), detail "eperm", but ready False
        with (
            mock.patch.object(probes, "read_kernel_config", return_value={"CONFIG_BPF_SYSCALL": "y"}),
            mock.patch.object(probes, "probe_bpf_syscall_ctypes", return_value=(True, "eperm")),
            mock.patch.object(probes, "probe_agent_binary", return_value=(True, {"ok": False, "bpf_syscall": False})),
            mock.patch.object(probes, "_probe_bpf_jit", return_value=True),
            mock.patch.object(probes, "_probe_btf", return_value=True),
            mock.patch.object(probes, "_probe_tracefs", return_value=(True, "/sys/kernel/tracing")),
            mock.patch.object(probes, "_probe_uprobe_events", return_value=True),
        ):
            res = probes.probe_ebpf_capabilities()
            self.assertTrue(res["bpf_syscall"])
            self.assertEqual(res["bpf_syscall_detail"], "eperm")
            self.assertTrue(res["agent_installed"])
            self.assertFalse(res["ready"])

        # 3. All prerequisites OK -> ready True
        with (
            mock.patch.object(probes, "read_kernel_config", return_value={"CONFIG_BPF_SYSCALL": "y"}),
            mock.patch.object(probes, "probe_bpf_syscall_ctypes", return_value=(True, "ok")),
            mock.patch.object(
                probes,
                "probe_agent_binary",
                return_value=(
                    True,
                    {
                        "ok": True,
                        "bpf_syscall": True,
                        "bpf_jit": True,
                        "btf": True,
                        "uprobe_events": True,
                        "tracefs": True,
                        "tracefs_path": "/sys/kernel/tracing",
                        "errors": [],
                    },
                ),
            ),
            mock.patch.object(probes, "_probe_bpf_jit", return_value=True),
            mock.patch.object(probes, "_probe_btf", return_value=True),
            mock.patch.object(probes, "_probe_tracefs", return_value=(True, "/sys/kernel/tracing")),
            mock.patch.object(probes, "_probe_uprobe_events", return_value=True),
        ):
            res = probes.probe_ebpf_capabilities()
            self.assertTrue(res["bpf_syscall"])
            self.assertEqual(res["bpf_syscall_detail"], "ok")
            self.assertTrue(res["bpf_jit"])
            self.assertTrue(res["btf"])
            self.assertTrue(res["uprobe_events"])
            self.assertTrue(res["tracefs"])
            self.assertEqual(res["tracefs_path"], "/sys/kernel/tracing")
            self.assertTrue(res["agent_installed"])
            self.assertTrue(res["ready"])

        # 4. uprobe_events False but bpf_syscall + btf + tracefs OK -> ready True (tracepoints still work)
        with (
            mock.patch.object(probes, "read_kernel_config", return_value={"CONFIG_BPF_SYSCALL": "y"}),
            mock.patch.object(probes, "probe_bpf_syscall_ctypes", return_value=(True, "ok")),
            mock.patch.object(
                probes,
                "probe_agent_binary",
                return_value=(
                    True,
                    {
                        "ok": True,
                        "bpf_syscall": True,
                        "bpf_jit": False,
                        "btf": True,
                        "uprobe_events": False,
                        "tracefs": True,
                        "tracefs_path": "/sys/kernel/tracing",
                        "errors": ["uprobe_events: unavailable"],
                    },
                ),
            ),
            mock.patch.object(probes, "_probe_bpf_jit", return_value=False),
            mock.patch.object(probes, "_probe_btf", return_value=True),
            mock.patch.object(probes, "_probe_tracefs", return_value=(True, "/sys/kernel/tracing")),
            mock.patch.object(probes, "_probe_uprobe_events", return_value=False),
        ):
            res = probes.probe_ebpf_capabilities()
            self.assertFalse(res["uprobe_events"])
            self.assertTrue(res["ready"])

    def test_probe_runs_agent_binary_probe_flag(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            fake_agent = Path(td) / "installit-ebpf"
            fake_payload = {
                "ok": True,
                "bpf_syscall": True,
                "bpf_jit": True,
                "btf": True,
                "uprobe_events": True,
                "tracefs": True,
                "tracefs_path": "/sys/kernel/tracing",
                "errors": [],
            }
            fake_agent.write_text(
                f"#!/bin/sh\necho '{json.dumps(fake_payload)}'\n",
                encoding="utf-8",
            )
            os.chmod(fake_agent, stat.S_IRWXU)

            installed, parsed = probes.probe_agent_binary(str(fake_agent))
            self.assertTrue(installed)
            self.assertIsNotNone(parsed)
            assert parsed is not None
            self.assertTrue(parsed["ok"])
            self.assertEqual(parsed["tracefs_path"], "/sys/kernel/tracing")

            with mock.patch.dict(os.environ, {"INSTALLIT_EBPF_BIN": str(fake_agent)}):
                self.assertEqual(probes.get_ebpf_bin_path(), str(fake_agent))
                caps = probes.probe_ebpf_capabilities()
                self.assertTrue(caps["agent_installed"])
                self.assertTrue(caps["ready"])
                self.assertEqual(caps["tracefs_path"], "/sys/kernel/tracing")

    def test_probe_root_overlay_available(self) -> None:
        fs_content = "nodev\ttmpfs\nnodev\toverlay\n\text4\n"
        with (
            mock.patch.object(probes.sys, "platform", "linux"),
            mock.patch.object(probes.os, "geteuid", return_value=0),
            mock.patch.object(probes.shutil, "which", return_value="/usr/bin/tool"),
            mock.patch.object(Path, "read_text", return_value=fs_content),
        ):
            self.assertTrue(probes.probe_root_overlay_available())

        # Missing overlay in /proc/filesystems -> False
        with (
            mock.patch.object(probes.sys, "platform", "linux"),
            mock.patch.object(probes.os, "geteuid", return_value=0),
            mock.patch.object(probes.shutil, "which", return_value="/usr/bin/tool"),
            mock.patch.object(Path, "read_text", return_value="nodev\ttmpfs\n"),
        ):
            self.assertFalse(probes.probe_root_overlay_available())

    def test_probe_system_resources_parses_meminfo_and_handles_missing(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            fake_meminfo = Path(td) / "meminfo"
            fake_meminfo.write_text(
                "MemTotal:        2097152 kB\n"
                "MemFree:          524288 kB\n"
                "MemAvailable:    1572864 kB\n",
                encoding="utf-8",
            )
            res = probes.probe_system_resources(fake_meminfo, root_path=td, tmp_path=td)
            self.assertEqual(res["mem_total_mb"], 2048)
            self.assertEqual(res["mem_available_mb"], 1536)
            self.assertIsInstance(res["disk_free_mb"], int)
            self.assertGreaterEqual(res["disk_free_mb"], 0)
            self.assertIsInstance(res["tmp_free_mb"], int)
            self.assertEqual(res["cpu_count"], os.cpu_count())

            missing = probes.probe_system_resources(Path(td) / "nonexistent")
            self.assertIsNone(missing["mem_total_mb"])
            self.assertIsNone(missing["mem_available_mb"])
            self.assertEqual(missing["cpu_count"], os.cpu_count())

    def test_probe_loop_overlay_available(self) -> None:
        with (
            mock.patch.object(probes.sys, "platform", "linux"),
            mock.patch.object(probes.os, "geteuid", return_value=0),
            mock.patch.object(probes.shutil, "which", return_value="/sbin/mkfs.ext4"),
            mock.patch.object(probes.os.path, "exists", side_effect=lambda p: p == "/dev/loop-control"),
        ):
            self.assertTrue(probes.probe_loop_overlay_available())

        with (
            mock.patch.object(probes.sys, "platform", "linux"),
            mock.patch.object(probes.os, "geteuid", return_value=0),
            mock.patch.object(probes.shutil, "which", return_value=None),
        ):
            self.assertFalse(probes.probe_loop_overlay_available())


if __name__ == "__main__":
    unittest.main()
