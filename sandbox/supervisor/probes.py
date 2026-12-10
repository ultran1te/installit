"""Kernel, eBPF, and whole-root OverlayFS capability probes for /health and tracer selection."""

from __future__ import annotations

import ctypes
import errno
import gzip
import json
import os
from pathlib import Path
import platform
import shutil
import struct
import subprocess
import sys
from typing import Any

DEFAULT_EBPF_BIN = "/opt/installit-supervisor/bin/installit-ebpf"

# Linux syscall numbers for bpf(2) by architecture
_BPF_SYSCALL_NR: dict[str, int] = {
    "x86_64": 321,
    "amd64": 321,
    "aarch64": 280,
    "arm64": 280,
    "riscv64": 280,
}

_BPF_MAP_CREATE = 0
_BPF_MAP_TYPE_ARRAY = 2


def get_ebpf_bin_path() -> str:
    """Return configured path to the installit-ebpf agent binary."""
    override = os.environ.get("INSTALLIT_EBPF_BIN", "").strip()
    return override or DEFAULT_EBPF_BIN


def read_kernel_config(release: str | None = None) -> dict[str, str]:
    """Read kernel Kconfig flags from /proc/config.gz or /boot/config-<release> if present."""
    rel = release or platform.release()
    candidates = [Path("/proc/config.gz"), Path(f"/boot/config-{rel}")]
    cfg: dict[str, str] = {}
    for cand in candidates:
        if not cand.is_file():
            continue
        try:
            if cand.suffix == ".gz":
                with gzip.open(cand, "rt", encoding="utf-8", errors="ignore") as fh:
                    text = fh.read()
            else:
                text = cand.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        for line in text.splitlines():
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            k, v = line.split("=", 1)
            cfg[k.strip()] = v.strip()
        if cfg:
            break
    return cfg


def probe_bpf_syscall_ctypes() -> tuple[bool, str]:
    """Attempt a minimal bpf(BPF_MAP_CREATE) via ctypes to test kernel support vs permissions.

    Returns (supported_by_kernel, detail) where detail is one of:
    - "ok": syscall succeeded (BPF map created and closed)
    - "eperm": kernel supports bpf(2) but caller lacks CAP_BPF/CAP_SYS_ADMIN
    - "enosys": kernel does not implement bpf(2) (CONFIG_BPF_SYSCALL disabled)
    - "unsupported_platform": non-Linux OS
    - "unknown_arch": Linux architecture without known bpf syscall number
    - "libc_error" / "errno_<n>": other error
    """
    if not sys.platform.startswith("linux"):
        return False, "unsupported_platform"

    arch = platform.machine().lower()
    nr = _BPF_SYSCALL_NR.get(arch)
    if nr is None:
        return False, "unknown_arch"

    try:
        libc = ctypes.CDLL(None, use_errno=True)
    except OSError:
        return False, "libc_error"

    # Minimal union bpf_attr for BPF_MAP_CREATE:
    # u32 map_type, u32 key_size, u32 value_size, u32 max_entries (padded to 64 bytes)
    attr = (ctypes.c_ubyte * 64)()
    struct.pack_into("<IIII", attr, 0, _BPF_MAP_TYPE_ARRAY, 4, 4, 1)

    ctypes.set_errno(0)
    ret = libc.syscall(
        ctypes.c_long(nr),
        ctypes.c_int(_BPF_MAP_CREATE),
        ctypes.byref(attr),
        ctypes.c_uint(ctypes.sizeof(attr)),
    )
    if ret >= 0:
        try:
            os.close(int(ret))
        except OSError:
            pass
        return True, "ok"

    err = ctypes.get_errno()
    if err == errno.ENOSYS:
        return False, "enosys"
    if err in (errno.EPERM, errno.EACCES):
        return True, "eperm"
    return True, f"errno_{err}"


def probe_agent_binary(ebpf_bin: str | None = None) -> tuple[bool, dict[str, Any] | None]:
    """Check if installit-ebpf is executable and run `installit-ebpf --probe` if present."""
    bin_path = ebpf_bin or get_ebpf_bin_path()
    if not bin_path or not os.path.isfile(bin_path) or not os.access(bin_path, os.X_OK):
        return False, None

    try:
        proc = subprocess.run(
            [bin_path, "--probe"],
            capture_output=True,
            text=True,
            timeout=3,
        )
    except (OSError, subprocess.SubprocessError):
        return True, None

    stdout = (proc.stdout or "").strip()
    if not stdout:
        return True, None

    # Parse last JSON object line in case anything preceded it
    for line in reversed(stdout.splitlines()):
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            parsed = json.loads(line)
            if isinstance(parsed, dict):
                return True, parsed
        except json.JSONDecodeError:
            continue
    return True, None


def _probe_tracefs() -> tuple[bool, str]:
    """Check whether tracefs is mounted (or mountable as root) and return (available, path)."""
    fs_has_tracefs = False
    try:
        fs_txt = Path("/proc/filesystems").read_text(encoding="utf-8", errors="ignore")
        fs_has_tracefs = "tracefs" in fs_txt
    except OSError:
        fs_has_tracefs = False

    candidates = [Path("/sys/kernel/tracing"), Path("/sys/kernel/debug/tracing")]
    for cand in candidates:
        if (cand / "events").is_dir() or (cand / "trace").exists():
            return True, str(cand)

    # Check /proc/mounts explicitly
    try:
        mounts_txt = Path("/proc/mounts").read_text(encoding="utf-8", errors="ignore")
        for line in mounts_txt.splitlines():
            parts = line.split()
            if len(parts) >= 3 and parts[2] == "tracefs":
                return True, parts[1]
    except OSError:
        pass

    # If root on Linux and tracefs is supported by kernel, try mounting /sys/kernel/tracing
    if (
        sys.platform.startswith("linux")
        and fs_has_tracefs
        and os.geteuid() == 0
        and shutil.which("mount")
    ):
        target = Path("/sys/kernel/tracing")
        try:
            target.mkdir(parents=True, exist_ok=True)
            res = subprocess.run(
                ["mount", "-t", "tracefs", "tracefs", str(target)],
                capture_output=True,
                text=True,
                timeout=3,
            )
            if res.returncode == 0:
                return True, str(target)
        except (OSError, subprocess.SubprocessError):
            pass

    return False, ""


def _probe_bpf_jit(kconfig: dict[str, str]) -> bool:
    sysctl = Path("/proc/sys/net/core/bpf_jit_enable")
    try:
        val = sysctl.read_text(encoding="utf-8", errors="ignore").strip()
        if val:
            return int(val) != 0
    except (OSError, ValueError):
        pass
    return kconfig.get("CONFIG_BPF_JIT") == "y"


def _probe_btf(kconfig: dict[str, str]) -> bool:
    vmlinux = Path("/sys/kernel/btf/vmlinux")
    try:
        if vmlinux.is_file() and os.access(vmlinux, os.R_OK) and vmlinux.stat().st_size > 0:
            return True
    except OSError:
        pass
    # Note: CONFIG_DEBUG_INFO_BTF without /sys/kernel/btf/vmlinux is not runtime-readable,
    # so only return True if the vmlinux BTF blob is actually readable (checked above).
    _ = kconfig
    return False


def _probe_uprobe_events(tracefs_path: str, kconfig: dict[str, str]) -> bool:
    checks = [Path("/sys/bus/event_source/devices/uprobe/type")]
    if tracefs_path:
        checks.append(Path(tracefs_path) / "uprobe_events")
    checks.append(Path("/sys/kernel/tracing/uprobe_events"))
    checks.append(Path("/sys/kernel/debug/tracing/uprobe_events"))
    for p in checks:
        try:
            if p.exists():
                return True
        except OSError:
            continue
    return kconfig.get("CONFIG_UPROBE_EVENTS") == "y"


def probe_system_resources(
    meminfo_path: str | Path = "/proc/meminfo",
    root_path: str | Path = "/",
    tmp_path: str | Path = "/tmp",
) -> dict[str, int | None]:
    """Read microVM memory, disk/tmp free space (MB), and CPU count for /health reporting."""
    mem_total_mb: int | None = None
    mem_available_mb: int | None = None
    try:
        text = Path(meminfo_path).read_text(encoding="utf-8", errors="ignore")
        for line in text.splitlines():
            if line.startswith("MemTotal:"):
                parts = line.split()
                if len(parts) >= 2 and parts[1].isdigit():
                    mem_total_mb = int(parts[1]) // 1024
            elif line.startswith("MemAvailable:"):
                parts = line.split()
                if len(parts) >= 2 and parts[1].isdigit():
                    mem_available_mb = int(parts[1]) // 1024
    except OSError:
        pass

    disk_free_mb: int | None = None
    try:
        disk_free_mb = shutil.disk_usage(root_path).free // (1024 * 1024)
    except OSError:
        pass

    tmp_free_mb: int | None = None
    try:
        if os.path.exists(tmp_path):
            tmp_free_mb = shutil.disk_usage(tmp_path).free // (1024 * 1024)
    except OSError:
        pass

    return {
        "mem_total_mb": mem_total_mb,
        "mem_available_mb": mem_available_mb,
        "disk_free_mb": disk_free_mb,
        "tmp_free_mb": tmp_free_mb,
        "cpu_count": os.cpu_count(),
    }


def probe_loop_overlay_available() -> bool:
    """Return True if loopback ext4-backed overlay upperdir is supported (loop device + mkfs.ext4)."""
    if not sys.platform.startswith("linux") or os.geteuid() != 0:
        return False
    if not shutil.which("mkfs.ext4"):
        return False
    return os.path.exists("/dev/loop-control") or os.path.exists("/dev/loop0")


def probe_root_overlay_available() -> bool:
    """Return True if whole-root OverlayFS (overlay + tmpfs + unshare + chroot + mount) is available."""
    if not sys.platform.startswith("linux") or os.geteuid() != 0:
        return False
    for tool in ("mount", "umount", "unshare", "chroot"):
        if not shutil.which(tool):
            return False
    try:
        fs_txt = Path("/proc/filesystems").read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return False
    return ("overlay" in fs_txt) and ("tmpfs" in fs_txt)


def probe_ebpf_capabilities(ebpf_bin: str | None = None) -> dict[str, Any]:
    """Run comprehensive, fast, safe eBPF kernel + agent probes."""
    kconfig = read_kernel_config()
    ctypes_supported, ctypes_detail = probe_bpf_syscall_ctypes()
    agent_installed, agent_probe = probe_agent_binary(ebpf_bin)

    cfg_bpf_syscall = kconfig.get("CONFIG_BPF_SYSCALL") == "y"
    bpf_syscall = ctypes_supported or cfg_bpf_syscall
    bpf_syscall_detail = ctypes_detail
    if not ctypes_supported and cfg_bpf_syscall:
        bpf_syscall_detail = "config_only"

    bpf_jit = _probe_bpf_jit(kconfig)
    btf = _probe_btf(kconfig)
    tracefs, tracefs_path = _probe_tracefs()
    uprobe_events = _probe_uprobe_events(tracefs_path, kconfig)

    # Merge agent --probe telemetry when available
    if isinstance(agent_probe, dict):
        if agent_probe.get("bpf_syscall") is True:
            bpf_syscall = True
            if bpf_syscall_detail not in ("ok", "eperm"):
                bpf_syscall_detail = "ok"
        elif agent_probe.get("bpf_syscall") is False and bpf_syscall_detail == "ok":
            # Agent explicitly reported bpf_syscall failure
            bpf_syscall = False
            bpf_syscall_detail = "agent_failed"
        if agent_probe.get("bpf_jit") is True:
            bpf_jit = True
        if agent_probe.get("btf") is True:
            btf = True
        if agent_probe.get("tracefs") is True:
            tracefs = True
            if not tracefs_path and isinstance(agent_probe.get("tracefs_path"), str):
                tracefs_path = agent_probe["tracefs_path"]
        if agent_probe.get("uprobe_events") is True:
            uprobe_events = True

    bpf_usable = (bpf_syscall and bpf_syscall_detail == "ok") or (
        isinstance(agent_probe, dict) and agent_probe.get("ok") is True
    )
    # Match installit-ebpf --probe: core tracepoints work whenever bpf_syscall + btf + tracefs
    # are available, even if CONFIG_UPROBE_EVENTS is off (TLS uprobes skip gracefully).
    ready = bool(agent_installed and bpf_usable and btf and tracefs)

    result: dict[str, Any] = {
        "bpf_syscall": bool(bpf_syscall),
        "bpf_syscall_detail": bpf_syscall_detail,
        "bpf_jit": bool(bpf_jit),
        "btf": bool(btf),
        "uprobe_events": bool(uprobe_events),
        "tracefs": bool(tracefs),
        "tracefs_path": tracefs_path,
        "agent_installed": bool(agent_installed),
        "ready": ready,
    }
    if isinstance(agent_probe, dict):
        result["agent_probe"] = agent_probe
    return result
