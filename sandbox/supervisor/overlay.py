"""Hybrid whole-environment filesystem diffing: root OverlayFS, per-root OverlayFS, and eBPF-assisted snapshots."""

from __future__ import annotations

from dataclasses import dataclass, field
import difflib
import hashlib
import os
from pathlib import Path
import secrets
import shutil
import stat
import subprocess
import sys
import tempfile
from typing import Any

from supervisor.probes import (
    probe_loop_overlay_available,
    probe_root_overlay_available,
    probe_system_resources,
)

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
        "profile",
        "hosts",
    }
)

# Virtual and runtime system directories excluded from whole-root overlay diffing
_ROOT_OVERLAY_EXCLUDE_PREFIXES: tuple[str, ...] = (
    "/proc",
    "/sys",
    "/dev",
    "/run",
)

# Key system config/bin paths pre-snapshotted in expanded/hybrid fallback mode when readable
DEFAULT_SYSTEM_WATCH_PATHS: tuple[str, ...] = (
    "/etc/profile",
    "/etc/profile.d",
    "/etc/cron.d",
    "/etc/hosts",
    "/usr/local/bin",
)

_MUTATION_OPS: frozenset[str] = frozenset(
    {"write", "readwrite", "create", "chmod", "unlink", "rename"}
)
_CREATE_OR_WRITE_OPS: frozenset[str] = frozenset({"create", "write", "readwrite"})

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


def _unmount_path(target: Path) -> None:
    try:
        proc = subprocess.run(["umount", str(target)], capture_output=True, timeout=5)
        if proc.returncode != 0:
            subprocess.run(["umount", "-l", str(target)], capture_output=True, timeout=5)
    except Exception:
        pass


@dataclass
class _FileSnap:
    path: str
    size: int
    mtime_ns: int
    mode: int
    sha256: str
    text: str | None = None


@dataclass
class _OverlayMount:
    lower: Path
    upper: Path
    work: Path
    merged: Path
    base_dir: Path


@dataclass
class _RootOverlayMount:
    base_dir: Path
    rw_tmpfs: Path
    upper: Path
    work: Path
    merged: Path
    bind_mounts: list[Path] = field(default_factory=list)
    loop_img: Path | None = None


@dataclass
class _ObservedTrack:
    path: str
    ops: list[str] = field(default_factory=list)
    pids: set[int] = field(default_factory=set)
    chmod_observed: bool = False
    chmod_exec: bool = False
    unlinked: bool = False
    created_or_written: bool = False
    executed: bool = False


@dataclass
class FsDiffResult:
    mode: str
    created: list[dict[str, Any]] = field(default_factory=list)
    modified: list[dict[str, Any]] = field(default_factory=list)
    deleted: list[dict[str, Any]] = field(default_factory=list)
    ephemeral: list[dict[str, Any]] = field(default_factory=list)
    summary: dict[str, int] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "mode": self.mode,
            "created": self.created,
            "modified": self.modified,
            "deleted": self.deleted,
            "ephemeral": self.ephemeral,
            "summary": self.summary,
        }


class FilesystemDiffManager:
    """Tracks filesystem mutations via whole-root OverlayFS, per-root OverlayFS, or eBPF-hybrid snapshots."""

    def __init__(
        self,
        watch_roots: list[str | Path],
        path_dirs: list[str | Path] | None = None,
        prefer_overlayfs: bool = True,
        prefer_root_overlayfs: bool = False,
        overlay_work_root: str | Path | None = None,
        ignore_prefixes: list[str | Path] | None = None,
        bind_mount_paths: list[str | Path] | None = None,
        include_system_paths: bool = False,
        system_watch_paths: list[str | Path] | None = None,
    ) -> None:
        self.watch_roots = [Path(r).resolve() for r in watch_roots]
        self.path_dirs: set[str] = {
            str(Path(p).resolve())
            for p in (path_dirs or [])
            if p
        }
        self.prefer_overlayfs = prefer_overlayfs
        self.prefer_root_overlayfs = prefer_root_overlayfs
        self.overlay_work_root = Path(overlay_work_root) if overlay_work_root else None
        self.ignore_prefixes = [str(Path(p).resolve()) for p in (ignore_prefixes or [])]
        self.bind_mount_paths = [Path(p).resolve() for p in (bind_mount_paths or [])]
        self.include_system_paths = include_system_paths
        self.system_watch_paths = (
            [Path(p) for p in system_watch_paths]
            if system_watch_paths is not None
            else [Path(p) for p in DEFAULT_SYSTEM_WATCH_PATHS]
        )

        self.mode: str = "snapshot"
        self._baseline: dict[str, _FileSnap] = {}
        self._mounts: list[_OverlayMount] = []
        self._root_mount: _RootOverlayMount | None = None
        self.effective_roots: dict[str, str] = {str(r): str(r) for r in self.watch_roots}

        # eBPF / strace runtime path tracking (for ebpf_hybrid diffing + ephemeral files)
        self._ebpf_active: bool = False
        self._observed: dict[str, _ObservedTrack] = {}
        self._executed_paths: set[str] = set()

    @property
    def root_merged_dir(self) -> Path | None:
        return self._root_mount.merged if self._root_mount is not None else None

    def set_ebpf_active(self, active: bool = True) -> None:
        """Mark whether eBPF live filesystem path observation is active for this run."""
        self._ebpf_active = active
        if active and self.mode == "snapshot":
            self.mode = "ebpf_hybrid"

    def _is_ignored(self, path_str: str) -> bool:
        for pref in self.ignore_prefixes:
            if path_str == pref or path_str.startswith(pref + os.sep):
                return True
        if self._root_mount is not None:
            base_str = str(self._root_mount.base_dir)
            if path_str == base_str or path_str.startswith(base_str + os.sep):
                return True
        return False

    def _is_virtual_system_path(self, path_str: str) -> bool:
        for pref in _ROOT_OVERLAY_EXCLUDE_PREFIXES:
            if path_str == pref or path_str.startswith(pref + "/"):
                return True
        return False

    def _in_path(self, file_path: Path) -> bool:
        parent = str(file_path.parent.resolve())
        if parent in self.path_dirs:
            return True
        return parent in {"/usr/local/bin", "/usr/local/sbin", "/usr/bin", "/bin"} or parent.endswith(
            "/.local/bin"
        )

    def _snapshot_file(self, full: Path, store: dict[str, _FileSnap]) -> None:
        full_str = str(full)
        if self._is_ignored(full_str):
            return
        try:
            st = full.lstat()
        except OSError:
            return
        if not stat.S_ISREG(st.st_mode):
            return
        force_text = full.name in _ALWAYS_TEXT_BASENAMES
        store[full_str] = _FileSnap(
            path=full_str,
            size=st.st_size,
            mtime_ns=st.st_mtime_ns,
            mode=stat.S_IMODE(st.st_mode),
            sha256=_sha256_file(full),
            text=_read_text_if_small(full, force_name=force_text),
        )

    def _snapshot_tree(self, root: Path, store: dict[str, _FileSnap]) -> None:
        if not root.exists():
            return
        if root.is_file() and not root.is_symlink():
            self._snapshot_file(root, store)
            return
        for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
            if self._is_ignored(dirpath):
                dirnames[:] = []
                continue
            dirnames[:] = [
                d for d in dirnames if not self._is_ignored(os.path.join(dirpath, d))
            ]
            for name in filenames:
                full_str = os.path.join(dirpath, name)
                if self._is_ignored(full_str):
                    continue
                self._snapshot_file(Path(full_str), store)

    def _try_mount_loop_rw(self, base: Path, rw_dir: Path, size_mb: int = 512) -> Path | None:
        """Attempt to back overlay upper/work on a sparse ext4 loopback image on root disk."""
        loop_img: Path | None = None
        try:
            root_dev = os.stat("/").st_dev
            base_dev = os.stat(base).st_dev
            if base_dev == root_dev:
                loop_img = base / "rw.ext4"
            elif Path("/var/tmp").is_dir() and os.stat("/var/tmp").st_dev == root_dev:
                loop_img = Path("/var/tmp") / f"installit_ovl_{secrets.token_hex(6)}.ext4"
            else:
                loop_img = base / "rw.ext4"

            with loop_img.open("wb") as fh:
                fh.truncate(size_mb * 1024 * 1024)
            os.chmod(loop_img, 0o600)

            mkfs = subprocess.run(
                ["mkfs.ext4", "-q", "-F", "-m", "0", str(loop_img)],
                capture_output=True,
                text=True,
                timeout=15,
            )
            if mkfs.returncode != 0:
                raise OSError(mkfs.stderr.strip() or "mkfs.ext4 failed")

            mnt = subprocess.run(
                ["mount", "-o", "loop", str(loop_img), str(rw_dir)],
                capture_output=True,
                text=True,
                timeout=10,
            )
            if mnt.returncode != 0:
                raise OSError(mnt.stderr.strip() or "loop mount failed")

            self.add_ignore_prefix(loop_img)
            return loop_img
        except Exception:
            if loop_img is not None:
                try:
                    loop_img.unlink()
                except OSError:
                    pass
            return None

    def _try_mount_root_overlay(self) -> bool:
        """Mount whole-root OverlayFS (lowerdir=/) backed by loopback ext4 (low RAM) or tmpfs."""
        if not probe_root_overlay_available():
            return False

        base = Path(
            tempfile.mkdtemp(
                prefix="installit_root_ovl_",
                dir=str(self.overlay_work_root) if self.overlay_work_root else None,
            )
        )
        rw_tmpfs = base / "rw"
        merged = base / "merged"
        rw_mounted = False
        ovl_mounted = False
        loop_img: Path | None = None
        bind_mounts: list[Path] = []

        try:
            os.chmod(base, 0o755)
            rw_tmpfs.mkdir(mode=0o700)
            merged.mkdir(mode=0o755)

            # When microVM RAM is tight (< 512 MB) and root disk has >= 600 MB free,
            # prefer a sparse 512 MB loopback ext4 backing store so heavy pip/npm runs don't OOM tmpfs.
            res_info = probe_system_resources()
            mem_total_mb = res_info.get("mem_total_mb")
            disk_free_mb = res_info.get("disk_free_mb")
            if (
                mem_total_mb is not None
                and mem_total_mb < 512
                and disk_free_mb is not None
                and disk_free_mb >= 600
                and probe_loop_overlay_available()
            ):
                loop_img = self._try_mount_loop_rw(base, rw_tmpfs, size_mb=512)
                if loop_img is not None:
                    rw_mounted = True

            if not rw_mounted:
                # Fallback / standard: mount tmpfs to back upperdir & workdir
                proc_tmpfs = subprocess.run(
                    ["mount", "-t", "tmpfs", "-o", "size=512m,mode=0755", "tmpfs", str(rw_tmpfs)],
                    capture_output=True,
                    text=True,
                    timeout=5,
                )
                if proc_tmpfs.returncode != 0:
                    raise OSError(proc_tmpfs.stderr.strip() or "tmpfs mount failed")
                rw_mounted = True

            upper = rw_tmpfs / "upper"
            work = rw_tmpfs / "work"
            upper.mkdir(mode=0o755)
            work.mkdir(mode=0o700)

            opts = f"lowerdir=/,upperdir={upper},workdir={work}"
            proc_ovl = subprocess.run(
                ["mount", "-t", "overlay", "overlay", "-o", opts, str(merged)],
                capture_output=True,
                text=True,
                timeout=5,
            )
            if proc_ovl.returncode != 0:
                raise OSError(proc_ovl.stderr.strip() or "root overlayfs mount failed")
            ovl_mounted = True

            # Ensure /tmp and /var/tmp inside merged are world-writable (0o1777) because
            # Firecracker microVMs mount a separate tmpfs on host /tmp, leaving the underlying
            # mountpoint directory on lowerdir=/ without sticky 0o1777 permissions.
            for tmp_rel in ("tmp", "var/tmp"):
                tmp_target = merged / tmp_rel
                tmp_target.mkdir(parents=True, exist_ok=True)
                os.chmod(tmp_target, 0o1777)

            # Bind-mount essential virtual filesystems + supervisor IPC directories into merged root
            base_resolved = str(base.resolve())
            virtual_binds = [Path("/proc"), Path("/sys"), Path("/dev"), Path("/dev/pts")]
            all_binds = virtual_binds + list(self.bind_mount_paths)
            for src in all_binds:
                if not src.exists():
                    continue
                # Guard against recursive bind mounts: never bind-mount an ancestor of base
                try:
                    src_resolved = str(src.resolve())
                    if os.path.commonpath([base_resolved, src_resolved]) == src_resolved:
                        continue
                except ValueError:
                    pass
                rel = str(src).lstrip("/")
                if not rel:
                    continue
                dst = merged / rel
                if src.is_dir():
                    dst.mkdir(parents=True, exist_ok=True)
                else:
                    dst.parent.mkdir(parents=True, exist_ok=True)
                    if not dst.exists():
                        dst.touch()
                # Ensure intermediate parent directories under merged are traversable by unprivileged users
                cur = dst.parent
                while cur != merged and str(cur).startswith(str(merged) + os.sep):
                    if cur not in (merged / "tmp", merged / "var" / "tmp"):
                        try:
                            os.chmod(cur, 0o755)
                        except OSError:
                            pass
                    cur = cur.parent
                res = subprocess.run(
                    ["mount", "--bind", str(src), str(dst)],
                    capture_output=True,
                    text=True,
                    timeout=5,
                )
                if res.returncode != 0:
                    raise OSError(f"bind mount {src} -> {dst} failed: {res.stderr.strip()}")
                bind_mounts.append(dst)

            # In OCI containers where /dev/null etc. are individual submounts under /dev,
            # non-recursive `mount --bind /dev` leaves stub files; bind-mount them if not char devices.
            for dev_path_str in ("/dev/null", "/dev/zero", "/dev/random", "/dev/urandom"):
                src_dev = Path(dev_path_str)
                dst_dev = merged / dev_path_str.lstrip("/")
                if not src_dev.exists():
                    continue
                try:
                    if dst_dev.exists() and stat.S_ISCHR(dst_dev.lstat().st_mode):
                        continue
                except OSError:
                    pass
                try:
                    if not dst_dev.exists():
                        dst_dev.touch()
                    res = subprocess.run(
                        ["mount", "--bind", str(src_dev), str(dst_dev)],
                        capture_output=True,
                        text=True,
                        timeout=5,
                    )
                    if res.returncode == 0:
                        bind_mounts.append(dst_dev)
                except (OSError, subprocess.SubprocessError):
                    pass

            self._root_mount = _RootOverlayMount(
                base_dir=base,
                rw_tmpfs=rw_tmpfs,
                upper=upper,
                work=work,
                merged=merged,
                bind_mounts=bind_mounts,
                loop_img=loop_img,
            )
            return True
        except Exception:
            for bm in reversed(bind_mounts):
                _unmount_path(bm)
            if ovl_mounted:
                _unmount_path(merged)
            if rw_mounted:
                _unmount_path(rw_tmpfs)
            if loop_img is not None:
                try:
                    loop_img.unlink()
                except OSError:
                    pass
            shutil.rmtree(base, ignore_errors=True)
            return False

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
                _unmount_path(m.merged)
                shutil.rmtree(m.base_dir, ignore_errors=True)
            return False

        self._mounts = created_mounts
        for m in created_mounts:
            self.effective_roots[str(m.lower)] = str(m.merged)
        return bool(created_mounts)

    def setup(self) -> str:
        """Prepare root OverlayFS, per-root OverlayFS, or expanded baseline snapshot."""
        self._baseline.clear()
        self._observed.clear()
        self._executed_paths.clear()

        # Mode 1: Whole-root OverlayFS (watches all of / via tmpfs upperdir)
        if self.prefer_overlayfs and self.prefer_root_overlayfs and self._try_mount_root_overlay():
            self.mode = "root_overlayfs"
            return self.mode

        # Take baseline snapshot of watch_roots (and optional system paths)
        for root in self.watch_roots:
            self._snapshot_tree(root, self._baseline)

        if self.include_system_paths:
            for sys_path in self.system_watch_paths:
                try:
                    resolved = sys_path.resolve()
                except OSError:
                    continue
                self._snapshot_tree(resolved, self._baseline)

        if self.prefer_overlayfs and self._try_mount_overlay():
            self.mode = "overlayfs"
        else:
            self.mode = "ebpf_hybrid" if self._ebpf_active else "snapshot"
        return self.mode

    def record_observed_path(
        self,
        path: str,
        op: str,
        *,
        pid: int = 0,
        new_path: str = "",
        mode: int | None = None,
    ) -> None:
        """Record an eBPF/strace-observed filesystem mutation anywhere on /."""
        if not path:
            return
        op_norm = op.strip().lower()
        if op_norm not in _MUTATION_OPS:
            return

        self._track_single_path(path, op_norm, pid=pid, mode=mode)
        if op_norm == "rename" and new_path:
            # Rename source may become absent; destination is created/written
            self._track_single_path(path, "unlink", pid=pid)
            self._track_single_path(new_path, "create", pid=pid)

    def _track_single_path(
        self,
        raw_path: str,
        op_norm: str,
        *,
        pid: int = 0,
        mode: int | None = None,
    ) -> None:
        norm = os.path.normpath(raw_path)
        if not os.path.isabs(norm):
            return
        if self._is_ignored(norm) or self._is_virtual_system_path(norm):
            return

        track = self._observed.get(norm)
        if track is None:
            track = _ObservedTrack(path=norm)
            self._observed[norm] = track

        if not track.ops or track.ops[-1] != op_norm:
            track.ops.append(op_norm)
        if pid > 0:
            track.pids.add(pid)
        if op_norm in _CREATE_OR_WRITE_OPS:
            track.created_or_written = True
        if op_norm == "chmod":
            # Only treat chmod as executable when mode sets an execute bit (0o111)
            # or when mode is unknown (conservative fallback).
            if mode is None or (int(mode) & 0o111) != 0:
                track.chmod_exec = True
                track.chmod_observed = True
        if op_norm == "unlink":
            track.unlinked = True
        if norm in self._executed_paths:
            track.executed = True

    def record_executed_path(self, path: str) -> None:
        """Record a binary/script path executed during the run for ephemeral dropper correlation."""
        if not path:
            return
        norm = os.path.normpath(path)
        if not os.path.isabs(norm):
            return
        self._executed_paths.add(norm)
        if norm in self._observed:
            self._observed[norm].executed = True

    def _collect_ephemeral(self, existing_paths: set[str], baseline_paths: set[str]) -> list[dict[str, Any]]:
        """Identify files created/written during the run and removed before exit."""
        ephemeral: list[dict[str, Any]] = []
        for path_str, track in sorted(self._observed.items()):
            if not track.created_or_written:
                continue
            if path_str in baseline_paths:
                continue
            if path_str in existing_paths:
                continue
            # Also verify it does not exist on disk (for non-root_overlayfs modes)
            if self._root_mount is None and os.path.lexists(path_str):
                continue
            executed = track.executed or (path_str in self._executed_paths)
            ephemeral.append(
                {
                    "path": path_str,
                    "ops": list(track.ops),
                    "executable": bool(executed or track.chmod_exec),
                    "chmod_exec": track.chmod_exec,
                    "chmod_observed": track.chmod_observed,
                    "executed": executed,
                    "pids": sorted(track.pids),
                }
            )
        return ephemeral

    def add_ignore_prefix(self, path: str | Path) -> None:
        """Register an additional path prefix to exclude from FS diffs (e.g. chroot script path)."""
        norm = os.path.normpath(str(path))
        if norm not in self.ignore_prefixes:
            self.ignore_prefixes.append(norm)

    def record_root_overlay_baseline(
        self, phys_root: str | Path, logical_root: str | Path
    ) -> None:
        """Snapshot files planted inside merged/ (e.g. honeypots in merged/home/max) before child runs.

        Records each file in self._baseline keyed by its logical chroot path (e.g. /home/max/.bashrc)
        so untouched planted files do not appear in fs.diff.created, while mutations produce exact
        unified diffs in fs.diff.modified and deletions appear in fs.diff.deleted.
        """
        phys = Path(phys_root)
        logical = Path(logical_root)
        if not phys.exists():
            return
        for dirpath, _dirnames, filenames in os.walk(phys, followlinks=False):
            rel_dir = os.path.relpath(dirpath, phys)
            for name in filenames:
                full = Path(dirpath) / name
                rel_file = name if rel_dir == "." else os.path.join(rel_dir, name)
                logical_str = os.path.normpath(str(logical / rel_file))
                if self._is_ignored(logical_str):
                    continue
                try:
                    st = full.lstat()
                except OSError:
                    continue
                if not stat.S_ISREG(st.st_mode):
                    continue
                force_text = name in _ALWAYS_TEXT_BASENAMES
                self._baseline[logical_str] = _FileSnap(
                    path=logical_str,
                    size=st.st_size,
                    mtime_ns=st.st_mtime_ns,
                    mode=stat.S_IMODE(st.st_mode),
                    sha256=_sha256_file(full),
                    text=_read_text_if_small(full, force_name=force_text),
                )

    def _diff_root_overlay(self) -> FsDiffResult:
        assert self._root_mount is not None
        upper_root = self._root_mount.upper
        merged_root = self._root_mount.merged
        created: list[dict[str, Any]] = []
        modified: list[dict[str, Any]] = []
        deleted: list[dict[str, Any]] = []
        deleted_paths: set[str] = set()
        new_bins_in_path = 0
        existing_in_upper: set[str] = set()
        existed_in_lower: set[str] = set()

        for dirpath, dirnames, filenames in os.walk(upper_root, followlinks=False):
            rel_dir = os.path.relpath(dirpath, upper_root)
            logical_dir = "/" if rel_dir == "." else "/" + rel_dir
            if logical_dir != "/" and (
                self._is_virtual_system_path(logical_dir) or self._is_ignored(logical_dir)
            ):
                dirnames[:] = []
                continue

            # Prune excluded subdirectories early
            kept_dirs: list[str] = []
            for d in dirnames:
                sub_logical = f"/{d}" if logical_dir == "/" else f"{logical_dir}/{d}"
                if not self._is_virtual_system_path(sub_logical) and not self._is_ignored(sub_logical):
                    kept_dirs.append(d)
            dirnames[:] = kept_dirs

            for name in filenames:
                upper_file = Path(dirpath) / name
                rel_file = name if rel_dir == "." else os.path.join(rel_dir, name)
                logical_str = "/" + rel_file.lstrip("/")
                if self._is_virtual_system_path(logical_str) or self._is_ignored(logical_str):
                    continue

                try:
                    st = upper_file.lstat()
                except OSError:
                    continue

                baseline_snap = self._baseline.get(logical_str)
                lower_file = Path(logical_str)
                lower_exists = False
                lower_st: os.stat_result | None = None
                if baseline_snap is None:
                    try:
                        lower_st = lower_file.lstat()
                        lower_exists = stat.S_ISREG(lower_st.st_mode)
                    except OSError:
                        lower_exists = False

                if lower_exists:
                    existed_in_lower.add(logical_str)

                if _is_whiteout(st):
                    if baseline_snap is not None:
                        deleted.append(
                            {
                                "path": logical_str,
                                "size_before": baseline_snap.size,
                            }
                        )
                        deleted_paths.add(logical_str)
                    elif lower_exists and lower_st is not None:
                        deleted.append(
                            {
                                "path": logical_str,
                                "size_before": lower_st.st_size,
                            }
                        )
                        deleted_paths.add(logical_str)
                    continue

                if not stat.S_ISREG(st.st_mode):
                    continue

                existing_in_upper.add(logical_str)
                mode_str = f"0{stat.S_IMODE(st.st_mode):03o}"
                sha = _sha256_file(upper_file)
                is_exec = _is_executable(upper_file, st.st_mode)
                in_p = self._in_path(lower_file)

                if baseline_snap is not None:
                    if (
                        sha == baseline_snap.sha256
                        and st.st_size == baseline_snap.size
                        and stat.S_IMODE(st.st_mode) == baseline_snap.mode
                    ):
                        continue
                    force_text = name in _ALWAYS_TEXT_BASENAMES
                    after_text = _read_text_if_small(upper_file, force_name=force_text)
                    diff_text = _compute_unified_diff(logical_str, baseline_snap.text, after_text)
                    modified.append(
                        {
                            "path": logical_str,
                            "size_before": baseline_snap.size,
                            "size_after": st.st_size,
                            "mode": mode_str,
                            "executable": is_exec,
                            "sha256": sha,
                            "diff": diff_text,
                        }
                    )
                elif not lower_exists or lower_st is None:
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
                    lower_sha = _sha256_file(lower_file)
                    if (
                        sha == lower_sha
                        and st.st_size == lower_st.st_size
                        and stat.S_IMODE(st.st_mode) == stat.S_IMODE(lower_st.st_mode)
                    ):
                        continue
                    force_text = name in _ALWAYS_TEXT_BASENAMES
                    before_text = _read_text_if_small(lower_file, force_name=force_text)
                    after_text = _read_text_if_small(upper_file, force_name=force_text)
                    diff_text = _compute_unified_diff(logical_str, before_text, after_text)
                    modified.append(
                        {
                            "path": logical_str,
                            "size_before": lower_st.st_size,
                            "size_after": st.st_size,
                            "mode": mode_str,
                            "executable": is_exec,
                            "sha256": sha,
                            "diff": diff_text,
                        }
                    )

        # Detect deletion of planted baseline files that only existed in upperdir (no whiteout char dev)
        for path_str, snap_before in self._baseline.items():
            if path_str in existing_in_upper or path_str in deleted_paths:
                continue
            merged_candidate = merged_root / path_str.lstrip("/")
            if not merged_candidate.exists():
                deleted.append({"path": path_str, "size_before": snap_before.size})
                deleted_paths.add(path_str)

        ephemeral = self._collect_ephemeral(
            existing_in_upper, existed_in_lower | set(self._baseline.keys())
        )

        created.sort(key=lambda x: x["path"])
        modified.sort(key=lambda x: x["path"])
        deleted.sort(key=lambda x: x["path"])
        return FsDiffResult(
            mode="root_overlayfs",
            created=created,
            modified=modified,
            deleted=deleted,
            ephemeral=ephemeral,
            summary={
                "created_count": len(created),
                "modified_count": len(modified),
                "deleted_count": len(deleted),
                "ephemeral_count": len(ephemeral),
                "new_binaries_in_path": new_bins_in_path,
            },
        )

    def _diff_overlay(self) -> FsDiffResult:
        created: list[dict[str, Any]] = []
        modified: list[dict[str, Any]] = []
        deleted: list[dict[str, Any]] = []
        new_bins_in_path = 0
        seen_paths: set[str] = set()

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

                    seen_paths.add(logical_str)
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
                        if (
                            sha == before_snap.sha256
                            and st.st_size == before_snap.size
                            and stat.S_IMODE(st.st_mode) == before_snap.mode
                        ):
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

        # Also inspect eBPF/strace-observed mutations outside mounted watch_roots
        new_bins_in_path += self._merge_observed_mutations(
            seen_paths=seen_paths,
            created=created,
            modified=modified,
            deleted=deleted,
        )
        ephemeral = self._collect_ephemeral(seen_paths, set(self._baseline.keys()))

        created.sort(key=lambda x: x["path"])
        modified.sort(key=lambda x: x["path"])
        deleted.sort(key=lambda x: x["path"])
        return FsDiffResult(
            mode="overlayfs",
            created=created,
            modified=modified,
            deleted=deleted,
            ephemeral=ephemeral,
            summary={
                "created_count": len(created),
                "modified_count": len(modified),
                "deleted_count": len(deleted),
                "ephemeral_count": len(ephemeral),
                "new_binaries_in_path": new_bins_in_path,
            },
        )

    def _merge_observed_mutations(
        self,
        *,
        seen_paths: set[str],
        created: list[dict[str, Any]],
        modified: list[dict[str, Any]],
        deleted: list[dict[str, Any]],
    ) -> int:
        """Inspect eBPF/strace-observed paths outside watch_roots without walking '/'."""
        extra_new_bins = 0
        deleted_paths = {d["path"] for d in deleted}

        for path_str, track in self._observed.items():
            if path_str in seen_paths:
                continue
            if self._is_ignored(path_str) or self._is_virtual_system_path(path_str):
                continue

            p = Path(path_str)
            snap_before = self._baseline.get(path_str)
            try:
                st = p.lstat()
            except OSError:
                # File does not exist at diff time
                if snap_before is not None and path_str not in deleted_paths:
                    deleted.append({"path": path_str, "size_before": snap_before.size})
                    deleted_paths.add(path_str)
                continue

            if not stat.S_ISREG(st.st_mode):
                continue

            seen_paths.add(path_str)
            mode_str = f"0{stat.S_IMODE(st.st_mode):03o}"
            sha = _sha256_file(p)
            is_exec = _is_executable(p, st.st_mode)
            in_p = self._in_path(p)

            if snap_before is None:
                # Newly observed path outside baseline: classify created vs modified
                if "create" in track.ops or track.created_or_written:
                    if is_exec and in_p:
                        extra_new_bins += 1
                    created.append(
                        {
                            "path": path_str,
                            "size": st.st_size,
                            "mode": mode_str,
                            "executable": is_exec,
                            "in_path": in_p,
                            "sha256": sha,
                        }
                    )
                else:
                    modified.append(
                        {
                            "path": path_str,
                            "size_before": st.st_size,
                            "size_after": st.st_size,
                            "mode": mode_str,
                            "executable": is_exec,
                            "sha256": sha,
                            "diff": "",
                        }
                    )
            else:
                changed = (
                    sha != snap_before.sha256
                    or st.st_size != snap_before.size
                    or stat.S_IMODE(st.st_mode) != snap_before.mode
                )
                if changed:
                    after_text = _read_text_if_small(
                        p, force_name=(p.name in _ALWAYS_TEXT_BASENAMES)
                    )
                    diff_text = _compute_unified_diff(path_str, snap_before.text, after_text)
                    modified.append(
                        {
                            "path": path_str,
                            "size_before": snap_before.size,
                            "size_after": st.st_size,
                            "mode": mode_str,
                            "executable": is_exec,
                            "sha256": sha,
                            "diff": diff_text,
                        }
                    )

        return extra_new_bins

    def _diff_snapshot(self) -> FsDiffResult:
        after: dict[str, _FileSnap] = {}
        for root in self.watch_roots:
            self._snapshot_tree(root, after)

        if self.include_system_paths:
            for sys_path in self.system_watch_paths:
                try:
                    resolved = sys_path.resolve()
                except OSError:
                    continue
                self._snapshot_tree(resolved, after)

        created: list[dict[str, Any]] = []
        modified: list[dict[str, Any]] = []
        deleted: list[dict[str, Any]] = []
        new_bins_in_path = 0
        seen_paths: set[str] = set()

        for path_str, snap_after in after.items():
            seen_paths.add(path_str)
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

        # Merge any eBPF/strace-observed mutated paths outside snapshotted trees
        new_bins_in_path += self._merge_observed_mutations(
            seen_paths=seen_paths,
            created=created,
            modified=modified,
            deleted=deleted,
        )

        ephemeral = self._collect_ephemeral(seen_paths, set(self._baseline.keys()))

        created.sort(key=lambda x: x["path"])
        modified.sort(key=lambda x: x["path"])
        deleted.sort(key=lambda x: x["path"])
        result_mode = "ebpf_hybrid" if self._ebpf_active else "snapshot"
        return FsDiffResult(
            mode=result_mode,
            created=created,
            modified=modified,
            deleted=deleted,
            ephemeral=ephemeral,
            summary={
                "created_count": len(created),
                "modified_count": len(modified),
                "deleted_count": len(deleted),
                "ephemeral_count": len(ephemeral),
                "new_binaries_in_path": new_bins_in_path,
            },
        )

    def diff(self) -> FsDiffResult:
        """Compute final filesystem diff."""
        if self.mode == "root_overlayfs" and self._root_mount is not None:
            return self._diff_root_overlay()
        if self.mode == "overlayfs" and self._mounts:
            return self._diff_overlay()
        return self._diff_snapshot()

    def cleanup(self) -> None:
        """Unmount any overlayfs / root overlay mounts and delete temporary overlay directories."""
        if self._root_mount is not None:
            rm = self._root_mount
            for bm in reversed(rm.bind_mounts):
                _unmount_path(bm)
            _unmount_path(rm.merged)
            _unmount_path(rm.rw_tmpfs)
            if rm.loop_img is not None:
                try:
                    rm.loop_img.unlink()
                except OSError:
                    pass
            shutil.rmtree(rm.base_dir, ignore_errors=True)
            self._root_mount = None

        for m in reversed(self._mounts):
            _unmount_path(m.merged)
            shutil.rmtree(m.base_dir, ignore_errors=True)
        self._mounts.clear()
