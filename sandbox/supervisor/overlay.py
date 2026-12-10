"""Filesystem diffing via Linux OverlayFS with automatic snapshot fallback."""

from __future__ import annotations

from dataclasses import dataclass, field
import difflib
import hashlib
import os
from pathlib import Path
import shutil
import stat
import subprocess
import tempfile
from typing import Any

# Dotfiles and shell/config filenames whose content we always snapshot for unified diffs
_ALWAYS_TEXT_BASENAMES: frozenset[str] = frozenset(
    {
        ".bashrc",
        ".zshrc",
        ".profile",
        ".bash_profile",
        ".zprofile",
        ".bash_logout",
        ".gitconfig",
        ".npmrc",
        ".yarnrc",
        ".pnpmrc",
        ".env",
        "crontab",
    }
)

_MAX_TEXT_SNAPSHOT_BYTES = 262_144  # 256 KiB
_MAX_HASH_BYTES = 64 * 1024 * 1024  # 64 MiB
_MAX_DIFF_CHARS = 16_384


def _sha256_file(path: Path) -> str:
    try:
        if path.stat().st_size > _MAX_HASH_BYTES:
            return ""
    except OSError:
        return ""
    h = hashlib.sha256()
    try:
        with path.open("rb") as fh:
            while True:
                chunk = fh.read(65536)
                if not chunk:
                    break
                h.update(chunk)
        return h.hexdigest()
    except OSError:
        return ""


def _read_text_if_small(path: Path, force_name: bool = False) -> str | None:
    try:
        size = path.stat().st_size
    except OSError:
        return None
    if size > _MAX_TEXT_SNAPSHOT_BYTES:
        return None
    try:
        raw = path.read_bytes()
    except OSError:
        return None
    if not force_name and b"\x00" in raw[:4096]:
        return None
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        if force_name:
            return raw.decode("utf-8", errors="replace")
        return None


def _is_executable(path: Path, st_mode: int) -> bool:
    if not stat.S_ISREG(st_mode):
        return False
    if st_mode & 0o111:
        return True
    try:
        with path.open("rb") as fh:
            magic = fh.read(4)
        return magic.startswith(b"\x7fELF") or magic.startswith(b"#!")
    except OSError:
        return False


def _is_whiteout(st: os.stat_result) -> bool:
    """Detect OverlayFS whiteout character device (0:0)."""
    return stat.S_ISCHR(st.st_mode) and os.major(st.st_rdev) == 0 and os.minor(st.st_rdev) == 0


def _compute_unified_diff(path_label: str, before: str | None, after: str | None) -> str:
    if before is None or after is None:
        return ""
    diff_lines = list(
        difflib.unified_diff(
            before.splitlines(),
            after.splitlines(),
            fromfile=f"a/{path_label}",
            tofile=f"b/{path_label}",
            lineterm="",
            n=2,
        )
    )
    if not diff_lines:
        return ""
    text = "\n".join(diff_lines)
    if len(text) > _MAX_DIFF_CHARS:
        text = text[:_MAX_DIFF_CHARS] + "\n... [diff truncated]"
    return text


@dataclass(slots=True)
class _FileSnap:
    path: str
    size: int
    mtime_ns: int
    mode: int
    sha256: str
    text: str | None = None


@dataclass(slots=True)
class _OverlayMount:
    lower: Path
    upper: Path
    work: Path
    merged: Path
    base_dir: Path


@dataclass(slots=True)
class FsDiffResult:
    mode: str
    created: list[dict[str, Any]] = field(default_factory=list)
    modified: list[dict[str, Any]] = field(default_factory=list)
    deleted: list[dict[str, Any]] = field(default_factory=list)
    summary: dict[str, int] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "mode": self.mode,
            "created": self.created,
            "modified": self.modified,
            "deleted": self.deleted,
            "summary": self.summary,
        }


class FilesystemDiffManager:
    """Tracks filesystem mutations via Linux OverlayFS or fast pre/post snapshots."""

    def __init__(
        self,
        watch_roots: list[str | Path],
        path_dirs: list[str | Path] | None = None,
        prefer_overlayfs: bool = True,
        overlay_work_root: str | Path | None = None,
        ignore_prefixes: list[str | Path] | None = None,
    ) -> None:
        self.watch_roots = [Path(r).resolve() for r in watch_roots]
        self.path_dirs: set[str] = {
            str(Path(p).resolve())
            for p in (path_dirs or [])
            if p
        }
        self.prefer_overlayfs = prefer_overlayfs
        self.overlay_work_root = Path(overlay_work_root) if overlay_work_root else None
        self.ignore_prefixes = [str(Path(p).resolve()) for p in (ignore_prefixes or [])]

        self.mode: str = "snapshot"
        self._baseline: dict[str, _FileSnap] = {}
        self._mounts: list[_OverlayMount] = []
        self.effective_roots: dict[str, str] = {str(r): str(r) for r in self.watch_roots}

    def _is_ignored(self, path_str: str) -> bool:
        for pref in self.ignore_prefixes:
            if path_str == pref or path_str.startswith(pref + os.sep):
                return True
        return False

    def _in_path(self, file_path: Path) -> bool:
        parent = str(file_path.parent.resolve())
        if parent in self.path_dirs:
            return True
        # Also recognize canonical bin directories
        return parent in {"/usr/local/bin", "/usr/local/sbin", "/usr/bin", "/bin"} or parent.endswith(
            "/.local/bin"
        )

    def _snapshot_tree(self, root: Path, store: dict[str, _FileSnap]) -> None:
        if not root.exists():
            return
        for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
            if self._is_ignored(dirpath):
                dirnames[:] = []
                continue
            # Filter ignored subdirectories in-place
            dirnames[:] = [
                d for d in dirnames if not self._is_ignored(os.path.join(dirpath, d))
            ]
            for name in filenames:
                full_str = os.path.join(dirpath, name)
                if self._is_ignored(full_str):
                    continue
                full = Path(full_str)
                try:
                    st = full.lstat()
                except OSError:
                    continue
                if not stat.S_ISREG(st.st_mode):
                    continue
                force_text = name in _ALWAYS_TEXT_BASENAMES
                snap = _FileSnap(
                    path=full_str,
                    size=st.st_size,
                    mtime_ns=st.st_mtime_ns,
                    mode=stat.S_IMODE(st.st_mode),
                    sha256=_sha256_file(full),
                    text=_read_text_if_small(full, force_name=force_text),
                )
                store[full_str] = snap

    def _try_mount_overlay(self) -> bool:
        if os.name != "posix" or os.geteuid() != 0:
            return False
        if not shutil.which("mount") or not shutil.which("umount"):
            return False

        created_mounts: list[_OverlayMount] = []
        try:
            for root in self.watch_roots:
                if not root.is_dir():
                    continue
                base = Path(
                    tempfile.mkdtemp(
                        prefix="installit_ovl_",
                        dir=str(self.overlay_work_root) if self.overlay_work_root else None,
                    )
                )
                # mkdtemp creates 0700; allow unprivileged sandbox user to traverse into merged/
                # while keeping upper/ and work/ root-only.
                os.chmod(base, 0o755)
                upper = base / "upper"
                work = base / "work"
                merged = base / "merged"
                upper.mkdir(mode=0o700)
                work.mkdir(mode=0o700)
                merged.mkdir(mode=0o755)

                opts = f"lowerdir={root},upperdir={upper},workdir={work}"
                proc = subprocess.run(
                    ["mount", "-t", "overlay", "overlay", "-o", opts, str(merged)],
                    capture_output=True,
                    text=True,
                    timeout=5,
                )
                if proc.returncode != 0:
                    shutil.rmtree(base, ignore_errors=True)
                    raise OSError(proc.stderr.strip() or "overlayfs mount failed")

                mount_obj = _OverlayMount(
                    lower=root,
                    upper=upper,
                    work=work,
                    merged=merged,
                    base_dir=base,
                )
                created_mounts.append(mount_obj)
        except Exception:
            for m in reversed(created_mounts):
                subprocess.run(["umount", str(m.merged)], capture_output=True, timeout=5)
                shutil.rmtree(m.base_dir, ignore_errors=True)
            return False

        self._mounts = created_mounts
        for m in created_mounts:
            self.effective_roots[str(m.lower)] = str(m.merged)
        return bool(created_mounts)

    def setup(self) -> str:
        """Prepare overlay mounts (if available) and take initial baseline snapshot."""
        self._baseline.clear()
        for root in self.watch_roots:
            self._snapshot_tree(root, self._baseline)

        if self.prefer_overlayfs and self._try_mount_overlay():
            self.mode = "overlayfs"
        else:
            self.mode = "snapshot"
        return self.mode

    def _diff_overlay(self) -> FsDiffResult:
        created: list[dict[str, Any]] = []
        modified: list[dict[str, Any]] = []
        deleted: list[dict[str, Any]] = []
        new_bins_in_path = 0

        for m in self._mounts:
            for dirpath, _dirnames, filenames in os.walk(m.upper, followlinks=False):
                rel_dir = os.path.relpath(dirpath, m.upper)
                for name in filenames:
                    upper_file = Path(dirpath) / name
                    rel_file = name if rel_dir == "." else os.path.join(rel_dir, name)
                    logical_path = m.lower / rel_file
                    logical_str = str(logical_path)
                    if self._is_ignored(logical_str):
                        continue

                    try:
                        st = upper_file.lstat()
                    except OSError:
                        continue

                    if _is_whiteout(st):
                        before_snap = self._baseline.get(logical_str)
                        deleted.append(
                            {
                                "path": logical_str,
                                "size_before": before_snap.size if before_snap else 0,
                            }
                        )
                        continue

                    if not stat.S_ISREG(st.st_mode):
                        continue

                    before_snap = self._baseline.get(logical_str)
                    mode_str = f"0{stat.S_IMODE(st.st_mode):03o}"
                    sha = _sha256_file(upper_file)
                    is_exec = _is_executable(upper_file, st.st_mode)
                    in_p = self._in_path(logical_path)

                    if before_snap is None:
                        if is_exec and in_p:
                            new_bins_in_path += 1
                        created.append(
                            {
                                "path": logical_str,
                                "size": st.st_size,
                                "mode": mode_str,
                                "executable": is_exec,
                                "in_path": in_p,
                                "sha256": sha,
                            }
                        )
                    else:
                        if sha == before_snap.sha256 and st.st_size == before_snap.size and stat.S_IMODE(st.st_mode) == before_snap.mode:
                            continue
                        after_text = _read_text_if_small(
                            upper_file, force_name=(name in _ALWAYS_TEXT_BASENAMES)
                        )
                        diff_text = _compute_unified_diff(logical_str, before_snap.text, after_text)
                        modified.append(
                            {
                                "path": logical_str,
                                "size_before": before_snap.size,
                                "size_after": st.st_size,
                                "mode": mode_str,
                                "executable": is_exec,
                                "sha256": sha,
                                "diff": diff_text,
                            }
                        )

        created.sort(key=lambda x: x["path"])
        modified.sort(key=lambda x: x["path"])
        deleted.sort(key=lambda x: x["path"])
        return FsDiffResult(
            mode="overlayfs",
            created=created,
            modified=modified,
            deleted=deleted,
            summary={
                "created_count": len(created),
                "modified_count": len(modified),
                "deleted_count": len(deleted),
                "new_binaries_in_path": new_bins_in_path,
            },
        )

    def _diff_snapshot(self) -> FsDiffResult:
        after: dict[str, _FileSnap] = {}
        for root in self.watch_roots:
            self._snapshot_tree(root, after)

        created: list[dict[str, Any]] = []
        modified: list[dict[str, Any]] = []
        deleted: list[dict[str, Any]] = []
        new_bins_in_path = 0

        for path_str, snap_after in after.items():
            snap_before = self._baseline.get(path_str)
            p = Path(path_str)
            mode_str = f"0{snap_after.mode:03o}"
            try:
                st_mode = p.lstat().st_mode
            except OSError:
                st_mode = stat.S_IFREG | snap_after.mode
            is_exec = _is_executable(p, st_mode)
            in_p = self._in_path(p)

            if snap_before is None:
                if is_exec and in_p:
                    new_bins_in_path += 1
                created.append(
                    {
                        "path": path_str,
                        "size": snap_after.size,
                        "mode": mode_str,
                        "executable": is_exec,
                        "in_path": in_p,
                        "sha256": snap_after.sha256,
                    }
                )
            else:
                changed = (
                    snap_after.sha256 != snap_before.sha256
                    or snap_after.size != snap_before.size
                    or snap_after.mode != snap_before.mode
                )
                if changed:
                    diff_text = _compute_unified_diff(path_str, snap_before.text, snap_after.text)
                    modified.append(
                        {
                            "path": path_str,
                            "size_before": snap_before.size,
                            "size_after": snap_after.size,
                            "mode": mode_str,
                            "executable": is_exec,
                            "sha256": snap_after.sha256,
                            "diff": diff_text,
                        }
                    )

        for path_str, snap_before in self._baseline.items():
            if path_str not in after:
                deleted.append(
                    {
                        "path": path_str,
                        "size_before": snap_before.size,
                    }
                )

        created.sort(key=lambda x: x["path"])
        modified.sort(key=lambda x: x["path"])
        deleted.sort(key=lambda x: x["path"])
        return FsDiffResult(
            mode="snapshot",
            created=created,
            modified=modified,
            deleted=deleted,
            summary={
                "created_count": len(created),
                "modified_count": len(modified),
                "deleted_count": len(deleted),
                "new_binaries_in_path": new_bins_in_path,
            },
        )

    def diff(self) -> FsDiffResult:
        """Compute final filesystem diff."""
        if self.mode == "overlayfs" and self._mounts:
            return self._diff_overlay()
        return self._diff_snapshot()

    def cleanup(self) -> None:
        """Unmount any overlayfs mounts and delete temporary overlay directories."""
        for m in reversed(self._mounts):
            try:
                proc = subprocess.run(["umount", str(m.merged)], capture_output=True, timeout=5)
                if proc.returncode != 0:
                    subprocess.run(["umount", "-l", str(m.merged)], capture_output=True, timeout=5)
            except Exception:
                pass
            shutil.rmtree(m.base_dir, ignore_errors=True)
        self._mounts.clear()
