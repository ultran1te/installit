"""Unit tests for FilesystemDiffManager snapshot fallback diffing."""

from __future__ import annotations

import hashlib
import os
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from supervisor.overlay import FilesystemDiffManager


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


if __name__ == "__main__":
    unittest.main()
