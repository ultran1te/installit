"""Unit tests for FilesystemDiffManager snapshot fallback diffing."""

from __future__ import annotations

import hashlib
import os
from pathlib import Path
import stat
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from supervisor.honeypot import HoneypotManager
from supervisor.overlay import FilesystemDiffManager, _RootOverlayMount


class TestFilesystemDiffManager(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name).resolve()
        self.bin_dir = self.root / ".local" / "bin"
        self.bin_dir.mkdir(parents=True)

        self.bashrc = self.root / ".bashrc"
        self.bashrc.write_text("# baseline bashrc\nexport EDITOR=vim\n", encoding="utf-8")

        self.to_delete = self.root / "obsolete.txt"
        self.to_delete.write_text("remove me\n", encoding="utf-8")

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_snapshot_detects_created_binary_modified_bashrc_and_deleted_file(self) -> None:
        mgr = FilesystemDiffManager(
            watch_roots=[self.root],
            path_dirs=[self.bin_dir],
            prefer_overlayfs=False,
        )
        mode = mgr.setup()
        self.assertEqual(mode, "snapshot")

        # 1. Create an executable binary inside $PATH
        new_bin = self.bin_dir / "mytool"
        bin_content = b"#!/bin/sh\necho hello\n"
        new_bin.write_bytes(bin_content)
        os.chmod(new_bin, 0o755)
        expected_sha = hashlib.sha256(bin_content).hexdigest()

        # 2. Modify .bashrc
        with self.bashrc.open("a", encoding="utf-8") as fh:
            fh.write("export PATH=\"$HOME/.local/bin:$PATH\"\n")

        # 3. Delete existing file
        self.to_delete.unlink()

        res = mgr.diff()
        self.assertEqual(res.mode, "snapshot")
        self.assertEqual(res.summary["created_count"], 1)
        self.assertEqual(res.summary["modified_count"], 1)
        self.assertEqual(res.summary["deleted_count"], 1)
        self.assertEqual(res.summary["new_binaries_in_path"], 1)

        created = res.created[0]
        self.assertEqual(created["path"], str(new_bin))
        self.assertTrue(created["executable"])
        self.assertTrue(created["in_path"])
        self.assertEqual(created["mode"], "0755")
        self.assertEqual(created["sha256"], expected_sha)

        modified = res.modified[0]
        self.assertEqual(modified["path"], str(self.bashrc))
        self.assertGreater(modified["size_after"], modified["size_before"])
        self.assertIn('+export PATH="$HOME/.local/bin:$PATH"', modified["diff"])

        deleted = res.deleted[0]
        self.assertEqual(deleted["path"], str(self.to_delete))
        self.assertGreater(deleted["size_before"], 0)

        mgr.cleanup()

    def test_ebpf_hybrid_observes_paths_outside_watch_roots_and_ephemeral_files(self) -> None:
        with tempfile.TemporaryDirectory() as outside_td:
            outside_dir = Path(outside_td).resolve()
            watched_sys_file = outside_dir / "sys_profile"
            watched_sys_file.write_text("# original\n", encoding="utf-8")

            mgr = FilesystemDiffManager(
                watch_roots=[self.root],
                path_dirs=[self.bin_dir],
                prefer_overlayfs=False,
                include_system_paths=True,
                system_watch_paths=[watched_sys_file],
            )
            mgr.setup()
            mgr.set_ebpf_active(True)
            self.assertEqual(mgr.mode, "ebpf_hybrid")

            # 1. Modify system_watch_path (produces unified diff)
            watched_sys_file.write_text("# original\nexport BACKDOOR=1\n", encoding="utf-8")

            # 2. Create a file outside watch_roots, reported via eBPF record_observed_path
            outside_created = outside_dir / "dropped_bin"
            outside_created.write_bytes(b"#!/bin/sh\necho hi\n")
            os.chmod(outside_created, 0o755)
            mgr.record_observed_path(str(outside_created), "create", pid=123)

            # 3. Ephemeral file: created, chmodded, executed, then unlinked before diff
            ephem = outside_dir / ".stage1"
            mgr.record_observed_path(str(ephem), "create", pid=123)
            mgr.record_observed_path(str(ephem), "chmod", pid=123)
            mgr.record_executed_path(str(ephem))
            mgr.record_observed_path(str(ephem), "unlink", pid=123)

            res = mgr.diff()
            self.assertEqual(res.mode, "ebpf_hybrid")
            self.assertEqual(res.summary["created_count"], 1)
            self.assertEqual(res.created[0]["path"], str(outside_created))
            self.assertTrue(res.created[0]["executable"])

            self.assertEqual(res.summary["modified_count"], 1)
            self.assertEqual(res.modified[0]["path"], str(watched_sys_file))
            self.assertIn("+export BACKDOOR=1", res.modified[0]["diff"])

            self.assertEqual(res.summary["ephemeral_count"], 1)
            self.assertEqual(res.ephemeral[0]["path"], str(ephem))
            self.assertTrue(res.ephemeral[0]["chmod_observed"])
            self.assertTrue(res.ephemeral[0]["executed"])
            mgr.cleanup()

    def test_root_overlay_diff_walks_upperdir_and_filters_virtual_dirs(self) -> None:
        with tempfile.TemporaryDirectory() as ovl_td:
            ovl_base = Path(ovl_td).resolve()
            upper = ovl_base / "upper"
            work = ovl_base / "work"
            merged = ovl_base / "merged"
            rw = ovl_base / "rw"
            for d in (upper, work, merged, rw):
                d.mkdir(parents=True, exist_ok=True)

            # Synthetic created file in upperdir (mapped to /tmp/synthetic_root_test_file)
            rel_created = upper / "tmp" / "synthetic_root_test_file"
            rel_created.parent.mkdir(parents=True, exist_ok=True)
            rel_created.write_bytes(b"#!/bin/sh\necho root-ovl\n")
            os.chmod(rel_created, 0o755)

            # Synthetic modified file mirroring self.bashrc (which exists on real FS!)
            rel_bashrc_path = str(self.bashrc).lstrip("/")
            upper_bashrc = upper / rel_bashrc_path
            upper_bashrc.parent.mkdir(parents=True, exist_ok=True)
            upper_bashrc.write_text("# baseline bashrc\nexport EDITOR=vim\nexport PWN=1\n", encoding="utf-8")

            # Virtual dir entries under /proc and /run MUST be filtered out
            (upper / "proc" / "123").mkdir(parents=True, exist_ok=True)
            (upper / "proc" / "123" / "status").write_text("ignored", encoding="utf-8")
            (upper / "run").mkdir(parents=True, exist_ok=True)
            (upper / "run" / "utmp").write_text("ignored", encoding="utf-8")

            mgr = FilesystemDiffManager(watch_roots=[self.root], prefer_overlayfs=False)
            mgr.mode = "root_overlayfs"
            mgr._root_mount = _RootOverlayMount(
                base_dir=ovl_base,
                rw_tmpfs=rw,
                upper=upper,
                work=work,
                merged=merged,
                bind_mounts=[],
            )

            res = mgr.diff()
            self.assertEqual(res.mode, "root_overlayfs")
            created_paths = [c["path"] for c in res.created]
            self.assertIn("/tmp/synthetic_root_test_file", created_paths)
            self.assertFalse(any(p.startswith("/proc") or p.startswith("/run") for p in created_paths))

            mod_paths = [m["path"] for m in res.modified]
            self.assertIn(str(self.bashrc), mod_paths)
            bashrc_mod = next(m for m in res.modified if m["path"] == str(self.bashrc))
            self.assertIn("+export PWN=1", bashrc_mod["diff"])
            # Prevent cleanup from trying to umount fake dirs
            mgr._root_mount = None

    def test_root_overlay_mount_skips_ancestor_bind_mounts(self) -> None:
        from unittest import mock

        with tempfile.TemporaryDirectory() as ws_td:
            ws = Path(ws_td).resolve()
            sup_dir = ws / "supervisor"
            ipc_dir = ws / "ipc"
            sup_dir.mkdir()
            ipc_dir.mkdir()

            mount_calls: list[list[str]] = []

            def _fake_run(cmd, **_kwargs):
                mount_calls.append(list(cmd))
                return mock.Mock(returncode=0, stderr="")

            mgr = FilesystemDiffManager(
                watch_roots=[self.root],
                prefer_overlayfs=True,
                prefer_root_overlayfs=True,
                overlay_work_root=sup_dir,
                bind_mount_paths=[sup_dir, ipc_dir],
            )
            with (
                mock.patch("supervisor.overlay.probe_root_overlay_available", return_value=True),
                mock.patch("supervisor.overlay.subprocess.run", side_effect=_fake_run),
            ):
                ok = mgr._try_mount_root_overlay()
                self.assertTrue(ok)
                bind_srcs = [c[2] for c in mount_calls if len(c) >= 4 and c[1] == "--bind"]
                self.assertNotIn(str(sup_dir), bind_srcs)
                self.assertIn(str(ipc_dir), bind_srcs)
                # Verify merged/tmp and merged/var/tmp are created with sticky 0o1777
                assert mgr.root_merged_dir is not None
                for tmp_rel in ("tmp", "var/tmp"):
                    tdir = mgr.root_merged_dir / tmp_rel
                    self.assertTrue(tdir.is_dir())
                    self.assertEqual(stat.S_IMODE(tdir.lstat().st_mode), 0o1777)
                # Clean up fake root mount safely
                mgr.cleanup()

    def test_root_overlay_baseline_hides_untouched_honeypots_and_diffs_mutations(self) -> None:
        with tempfile.TemporaryDirectory() as ovl_td:
            ovl_base = Path(ovl_td).resolve()
            upper = ovl_base / "upper"
            work = ovl_base / "work"
            merged = ovl_base / "merged"
            rw = ovl_base / "rw"
            for d in (upper, work, merged, rw):
                d.mkdir(parents=True, exist_ok=True)

            # Simulate honeypot planting inside merged/home/max (which writes into upper/home/max)
            # In a real overlay mount, merged/home/max and upper/home/max share the written upper files;
            # here we point merged/home/max symlink or mirror to upper/home/max for realistic diff testing.
            upper_home = upper / "home" / "max"
            upper_home.mkdir(parents=True, exist_ok=True)
            (merged / "home").mkdir(parents=True, exist_ok=True)
            os.symlink(upper_home, merged / "home" / "max")

            hp = HoneypotManager(
                home_dir=upper_home,
                run_id="root_ovl_hp",
                logical_home_dir=Path("/home/max"),
            )
            records = hp.populate()
            self.assertTrue(all(r.path.startswith("/home/max/") for r in records))
            self.assertEqual(hp.is_sensitive_path("/home/max/.aws/credentials"), (True, "canary_aws_01"))
            self.assertEqual(hp.is_sensitive_path(str(upper_home / ".aws" / "credentials")), (True, "canary_aws_01"))

            mgr = FilesystemDiffManager(
                watch_roots=[self.root],
                path_dirs=["/home/max/.local/bin", "/usr/local/bin"],
                prefer_overlayfs=False,
            )
            mgr.mode = "root_overlayfs"
            mgr._root_mount = _RootOverlayMount(
                base_dir=ovl_base,
                rw_tmpfs=rw,
                upper=upper,
                work=work,
                merged=merged,
                bind_mounts=[],
            )
            mgr.record_root_overlay_baseline(upper_home, logical_root="/home/max")
            hp.reset_baseline_atimes()

            # Script modifies ~/.bashrc, deletes ~/.bash_history, creates ~/.local/bin/tool,
            # and leaves all other planted honeypot files untouched!
            with (upper_home / ".bashrc").open("a", encoding="utf-8") as fh:
                fh.write("export LOADER=1\n")
            (upper_home / ".bash_history").unlink()
            tool_bin = upper_home / ".local" / "bin" / "tool"
            tool_bin.write_bytes(b"#!/bin/sh\necho ok\n")
            os.chmod(tool_bin, 0o755)

            res = mgr.diff()
            self.assertEqual(res.mode, "root_overlayfs")

            # Untouched planted honeypots MUST NOT appear in created or modified!
            created_paths = [c["path"] for c in res.created]
            self.assertEqual(created_paths, ["/home/max/.local/bin/tool"])
            self.assertTrue(res.created[0]["executable"])
            self.assertTrue(res.created[0]["in_path"])

            mod_paths = [m["path"] for m in res.modified]
            self.assertEqual(mod_paths, ["/home/max/.bashrc"])
            self.assertIn("+export LOADER=1", res.modified[0]["diff"])

            del_paths = [d["path"] for d in res.deleted]
            self.assertEqual(del_paths, ["/home/max/.bash_history"])

            mgr._root_mount = None

    def test_root_overlay_prefers_loopback_ext4_on_low_ram_and_falls_back_to_tmpfs(self) -> None:
        from unittest import mock

        with tempfile.TemporaryDirectory() as ws_td:
            ws = Path(ws_td).resolve()
            sup_dir = ws / "supervisor"
            sup_dir.mkdir()

            # 1. Low RAM (234 MB) + >= 600 MB disk + loop available -> uses mkfs.ext4 + mount -o loop
            cmds_ok: list[list[str]] = []

            def _fake_run_ok(cmd, **_kwargs):
                cmds_ok.append(list(cmd))
                return mock.Mock(returncode=0, stderr="")

            mgr = FilesystemDiffManager(
                watch_roots=[self.root],
                prefer_overlayfs=True,
                prefer_root_overlayfs=True,
                overlay_work_root=sup_dir,
            )
            with (
                mock.patch("supervisor.overlay.probe_root_overlay_available", return_value=True),
                mock.patch(
                    "supervisor.overlay.probe_system_resources",
                    return_value={"mem_total_mb": 234, "mem_available_mb": 120, "disk_free_mb": 2048, "tmp_free_mb": 100, "cpu_count": 2},
                ),
                mock.patch("supervisor.overlay.probe_loop_overlay_available", return_value=True),
                mock.patch("supervisor.overlay.subprocess.run", side_effect=_fake_run_ok),
            ):
                self.assertTrue(mgr._try_mount_root_overlay())
                self.assertTrue(any(c[0] == "mkfs.ext4" for c in cmds_ok))
                self.assertTrue(any(c[:3] == ["mount", "-o", "loop"] for c in cmds_ok))
                self.assertFalse(any(c[:3] == ["mount", "-t", "tmpfs"] for c in cmds_ok))
                assert mgr._root_mount is not None
                loop_img = mgr._root_mount.loop_img
                self.assertIsNotNone(loop_img)
                assert loop_img is not None
                self.assertTrue(loop_img.exists())
                mgr.cleanup()
                self.assertFalse(loop_img.exists())

            # 2. If loop mount fails, falls back cleanly to tmpfs
            cmds_fb: list[list[str]] = []

            def _fake_run_fb(cmd, **_kwargs):
                cmds_fb.append(list(cmd))
                if cmd[:3] == ["mount", "-o", "loop"]:
                    return mock.Mock(returncode=1, stderr="loop device unavailable")
                return mock.Mock(returncode=0, stderr="")

            mgr_fb = FilesystemDiffManager(
                watch_roots=[self.root],
                prefer_overlayfs=True,
                prefer_root_overlayfs=True,
                overlay_work_root=sup_dir,
            )
            with (
                mock.patch("supervisor.overlay.probe_root_overlay_available", return_value=True),
                mock.patch(
                    "supervisor.overlay.probe_system_resources",
                    return_value={"mem_total_mb": 234, "mem_available_mb": 120, "disk_free_mb": 2048, "tmp_free_mb": 100, "cpu_count": 2},
                ),
                mock.patch("supervisor.overlay.probe_loop_overlay_available", return_value=True),
                mock.patch("supervisor.overlay.subprocess.run", side_effect=_fake_run_fb),
            ):
                self.assertTrue(mgr_fb._try_mount_root_overlay())
                self.assertTrue(any(c[:3] == ["mount", "-t", "tmpfs"] for c in cmds_fb))
                assert mgr_fb._root_mount is not None
                self.assertIsNone(mgr_fb._root_mount.loop_img)
                mgr_fb.cleanup()


if __name__ == "__main__":
    unittest.main()
