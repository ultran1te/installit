"""PTY-backed sandbox execution engine with live strace parsing and fallback tracing."""

from __future__ import annotations

import asyncio
import base64
import binascii
import codecs
from dataclasses import dataclass, field
import errno
import fcntl
import json
import os
from pathlib import Path
import platform
import pty
import pwd
import re
import secrets
import shlex
import shutil
import signal
import stat
import struct
import subprocess
import tempfile
import termios
import time
from typing import Any, Awaitable, Callable, Literal, Optional

from supervisor.analyzer import BehaviorAnalyzer
from supervisor.events import EventFactory, RunLimits, VMInfo, generate_run_id
from supervisor.honeypot import HoneypotManager
from supervisor.nft import NftablesGuard
from supervisor.overlay import FilesystemDiffManager
from supervisor.probes import get_ebpf_bin_path, probe_ebpf_capabilities
from supervisor.proxy import (
    BLOCKED_SMTP_PORTS,
    EgressProxyServer,
    EphemeralCA,
    ProxyConfig,
    _is_blocked_ip,
    create_ephemeral_ca,
)
from supervisor.shims import ShimManager, parse_systemctl_invocation

EventEmitter = Callable[[str, dict[str, Any]], Optional[Awaitable[None]]]

STRACE_SYSCALLS = (
    "execve,execveat,openat,openat2,connect,sendto,socket,chmod,fchmodat,"
    "chown,setuid,setreuid,setresuid,setgid,setresgid,ptrace,memfd_create,"
    "unlinkat,renameat,renameat2,unshare,userfaultfd,io_uring_setup,bpf,keyctl,mount"
)

# Regexes for strace -f -qq output lines
_STRACE_LINE_RE = re.compile(
    r"^(?:\[pid\s+(\d+)\]|(\d+))\s+([a-zA-Z0-9_]+)\((.*)\)\s*=\s*(-?\d+|0x[0-9a-fA-F]+|\?)(.*)$"
)
_EXECVE_RE = re.compile(r'^"((?:[^"\\]|\\.)*)",\s*\[(.*?)\]')
_OPENAT_RE = re.compile(r'^[^,]+,\s*"((?:[^"\\]|\\.)*)",\s*([^,)]+)')
_CHMOD_RE = re.compile(r'^"((?:[^"\\]|\\.)*)"(?:,\s*([^,)]+))?')
_UNLINKAT_RE = re.compile(r'^[^,]+,\s*"((?:[^"\\]|\\.)*)"')
_QUOTED_STR_RE = re.compile(r'"((?:[^"\\]|\\.)*)"')
_ERRNO_RE = re.compile(r"\b(E[A-Z0-9_]{2,})\b")

_EXPLOIT_SOCKET_FAMILIES: frozenset[str] = frozenset(
    {
        "AF_VSOCK",
        "PF_VSOCK",
        "AF_PACKET",
        "PF_PACKET",
        "AF_ALG",
        "PF_ALG",
        "AF_TIPC",
        "PF_TIPC",
        "AF_CAN",
        "PF_CAN",
        "AF_NFC",
        "PF_NFC",
        "AF_XDP",
        "PF_XDP",
        "AF_BLUETOOTH",
        "PF_BLUETOOTH",
        "AF_SMC",
        "PF_SMC",
        "AF_RDS",
        "PF_RDS",
        "AF_KCM",
        "PF_KCM",
        "AF_QIPCRTR",
        "PF_QIPCRTR",
        "AF_RXRPC",
        "PF_RXRPC",
        "AF_AX25",
        "PF_AX25",
        "AF_NETROM",
        "PF_NETROM",
        "AF_ROSE",
        "PF_ROSE",
        "AF_X25",
        "PF_X25",
        "AF_ATMPVC",
        "PF_ATMPVC",
        "AF_ATMSVC",
        "PF_ATMSVC",
        "AF_APPLETALK",
        "PF_APPLETALK",
        "AF_IPX",
        "PF_IPX",
    }
)

_EXPLOIT_NETLINK_PROTOS: frozenset[str] = frozenset(
    {
        "NETLINK_NETFILTER",
        "NETLINK_XFRM",
        "NETLINK_CRYPTO",
        "NETLINK_AUDIT",
    }
)

_KERNEL_EXPLOIT_SYSCALLS: frozenset[str] = frozenset(
    {
        "userfaultfd",
        "io_uring_setup",
        "bpf",
        "keyctl",
        "ptrace",
        "mount",
        "unshare",
    }
)

_CRED_ESCALATION_SYSCALLS: frozenset[str] = frozenset(
    {
        "setuid",
        "setreuid",
        "setresuid",
        "setgid",
        "setresgid",
    }
)


def classify_socket_exploit(domain: str, sock_type: str, proto: str) -> tuple[bool, str]:
    """Return (is_exploit_prone, reason) for a socket(domain, type, proto) call.

    Zero false positives on normal AF_UNIX/AF_LOCAL, AF_INET, AF_INET6, or AF_NETLINK(NETLINK_ROUTE).
    """
    dom = (domain or "").strip()
    st = (sock_type or "").strip()
    pr = (proto or "").strip()

    if "SOCK_RAW" in st:
        return True, f"raw socket ({dom}, {st})"

    if dom in ("AF_NETLINK", "PF_NETLINK", "16"):
        if pr in _EXPLOIT_NETLINK_PROTOS:
            return True, f"exploit-prone netlink protocol {pr}"
        return False, ""

    if dom in ("AF_UNIX", "AF_LOCAL", "PF_UNIX", "PF_LOCAL", "AF_INET", "PF_INET", "AF_INET6", "PF_INET6", "1", "2", "10"):
        return False, ""

    if dom in _EXPLOIT_SOCKET_FAMILIES:
        return True, f"exotic kernel socket family {dom}"

    # Unrecognized numeric domain > 2 outside standard 1/2/10/16 (e.g. raw numeric AF_VSOCK=40)
    try:
        num = int(dom, 0)
        if num > 2 and num not in (1, 2, 10, 16):
            return True, f"exotic numeric socket family {dom}"
    except ValueError:
        pass

    return False, ""


def _parse_chmod_mode(raw: str | None) -> int | None:
    """Parse an octal/hex/decimal mode argument from strace chmod/fchmodat output."""
    if not raw:
        return None
    tok = raw.strip()
    if not tok:
        return None
    # Strip trailing comments like "/* 0755 */" if present
    tok = tok.split()[0].strip()
    try:
        if tok.startswith(("0x", "0X", "0o", "0O")):
            return int(tok, 0)
        if tok.startswith("0") and len(tok) > 1 and all(ch in "01234567" for ch in tok):
            return int(tok, 8)
        return int(tok, 10)
    except ValueError:
        return None


def _unescape_c_str(s: str) -> str:
    return (
        s.replace(r"\"", '"')
        .replace(r"\\", "\\")
        .replace(r"\n", "\n")
        .replace(r"\t", "\t")
    )


def parse_strace_line(line: str) -> dict[str, Any] | None:
    """Parse a single completed strace line into a structured dict."""
    s = line.strip()
    if not s or "<unfinished ...>" in s or "resumed>" in s or s.startswith("--- "):
        return None
    m = _STRACE_LINE_RE.match(s)
    if not m:
        return None
    pid = int(m.group(1) or m.group(2))
    syscall = m.group(3)
    args = m.group(4)
    ret_raw = m.group(5)
    trailing = m.group(6) or ""
    try:
        ret = int(ret_raw, 0) if ret_raw != "?" else -1
    except ValueError:
        ret = -1
    errno_name = ""
    if ret < 0 and trailing:
        em_err = _ERRNO_RE.search(trailing)
        if em_err:
            errno_name = em_err.group(1)

    if syscall in ("execve", "execveat"):
        # For execveat, skip first dirfd arg if present
        search_args = args
        if syscall == "execveat" and "," in args:
            search_args = args.split(",", 1)[1].lstrip()
        em = _EXECVE_RE.match(search_args)
        if em:
            binary = _unescape_c_str(em.group(1))
            argv = [_unescape_c_str(x) for x in _QUOTED_STR_RE.findall(em.group(2))]
            return {
                "syscall": syscall,
                "pid": pid,
                "ret": ret,
                "binary": binary,
                "argv": argv,
            }
        return {"syscall": syscall, "pid": pid, "ret": ret}

    if syscall in ("openat", "openat2"):
        om = _OPENAT_RE.match(args)
        if om:
            path = _unescape_c_str(om.group(1))
            flags = om.group(2)
            if "O_RDWR" in flags:
                op = "readwrite"
            elif "O_WRONLY" in flags or "O_CREAT" in flags or "O_TRUNC" in flags:
                op = "write"
            else:
                op = "read"
            return {
                "syscall": syscall,
                "pid": pid,
                "ret": ret,
                "path": path,
                "op": op,
            }
        return {"syscall": syscall, "pid": pid, "ret": ret}

    if syscall in ("chmod", "fchmodat"):
        search_args = args.split(",", 1)[1].lstrip() if syscall == "fchmodat" and "," in args else args
        cm = _CHMOD_RE.match(search_args)
        if cm:
            parsed_mode = _parse_chmod_mode(cm.group(2))
            res: dict[str, Any] = {
                "syscall": syscall,
                "pid": pid,
                "ret": ret,
                "path": _unescape_c_str(cm.group(1)),
                "op": "chmod",
            }
            if parsed_mode is not None:
                res["mode"] = parsed_mode
            return res

    if syscall == "unlinkat":
        um = _UNLINKAT_RE.match(args)
        if um:
            return {
                "syscall": syscall,
                "pid": pid,
                "ret": ret,
                "path": _unescape_c_str(um.group(1)),
                "op": "unlink",
            }

    if syscall == "socket":
        parts = [p.strip() for p in args.split(",")]
        if len(parts) >= 3:
            return {
                "syscall": "socket",
                "pid": pid,
                "ret": ret,
                "domain": parts[0],
                "sock_type": parts[1],
                "proto": parts[2],
                "errno_name": errno_name,
            }

    if syscall in _KERNEL_EXPLOIT_SYSCALLS:
        return {
            "syscall": syscall,
            "pid": pid,
            "ret": ret,
            "args": args[:200],
            "errno_name": errno_name,
        }

    if syscall in _CRED_ESCALATION_SYSCALLS:
        ids: list[int] = []
        for tok in args.split(","):
            t = tok.strip().split()[0] if tok.strip() else ""
            try:
                ids.append(int(t, 0))
            except ValueError:
                pass
        return {
            "syscall": syscall,
            "pid": pid,
            "ret": ret,
            "ids": ids,
            "errno_name": errno_name,
        }

    return {"syscall": syscall, "pid": pid, "ret": ret, "errno_name": errno_name}


def probe_strace_available() -> bool:
    """Return True if strace is installed and ptrace works in this runtime."""
    strace_bin = shutil.which("strace")
    if not strace_bin:
        return False
    try:
        proc = subprocess.run(
            [strace_bin, "-f", "-qq", "-e", "trace=execve", "/bin/true"],
            capture_output=True,
            timeout=3,
        )
        return proc.returncode == 0
    except Exception:
        return False


def _set_pty_winsize(fd: int, rows: int = 24, cols: int = 100) -> None:
    try:
        winsize = struct.pack("HHHH", rows, cols, 0, 0)
        fcntl.ioctl(fd, termios.TIOCSWINSZ, winsize)
    except OSError:
        pass


def _read_proc_cmdline(pid: int) -> str:
    try:
        raw = Path(f"/proc/{pid}/cmdline").read_bytes()
        parts = [p.decode("utf-8", errors="replace") for p in raw.split(b"\x00") if p]
        return " ".join(parts)
    except OSError:
        return ""


def _read_proc_euid(pid: int) -> int | None:
    """Read effective UID (euid) from /proc/<pid>/status on Linux."""
    try:
        text = Path(f"/proc/{pid}/status").read_text(encoding="utf-8", errors="ignore")
        for line in text.splitlines():
            if line.startswith("Uid:"):
                parts = line.split()
                # Uid: real effective saved fs
                if len(parts) >= 3 and parts[2].isdigit():
                    return int(parts[2])
    except OSError:
        pass
    return None


def _proc_is_zombie(pid: int) -> bool:
    try:
        stat_txt = Path(f"/proc/{pid}/stat").read_text(encoding="utf-8", errors="ignore")
        rparen = stat_txt.rfind(")")
        if rparen != -1:
            fields = stat_txt[rparen + 2 :].split()
            if fields and fields[0] == "Z":
                return True
    except OSError:
        return True
    return False


def _find_session_processes(
    target_pgid: int,
    exclude_pids: set[int],
    run_id_marker: str | None = None,
) -> list[dict[str, Any]]:
    """Find live processes belonging to the sandbox session/process group (or carrying run marker)."""
    found: list[dict[str, Any]] = []
    proc_root = Path("/proc")
    if not proc_root.is_dir():
        # BSD / macOS fallback via ps
        ps_bin = shutil.which("ps")
        if not ps_bin or target_pgid <= 0:
            return found
        try:
            res = subprocess.run(
                [ps_bin, "-axo", "pid=,pgid=,stat=,command="],
                capture_output=True,
                text=True,
                timeout=2,
            )
            if res.returncode == 0:
                for line in res.stdout.splitlines():
                    parts = line.strip().split(None, 3)
                    if len(parts) < 4:
                        continue
                    try:
                        pid = int(parts[0])
                        pgid = int(parts[1])
                    except ValueError:
                        continue
                    stat_s = parts[2]
                    cmd = parts[3]
                    if pid in exclude_pids or "Z" in stat_s:
                        continue
                    matched = pgid == target_pgid
                    if not matched:
                        try:
                            if os.getsid(pid) == target_pgid:
                                matched = True
                        except OSError:
                            pass
                    if matched:
                        found.append({"pid": pid, "cmd": cmd or f"<pid {pid}>"})
        except (OSError, subprocess.SubprocessError):
            pass
        found.sort(key=lambda p: p["pid"])
        return found

    marker_bytes = f"INSTALLIT_RUN_ID={run_id_marker}".encode("utf-8") if run_id_marker else None

    for entry in proc_root.iterdir():
        if not entry.name.isdigit():
            continue
        pid = int(entry.name)
        if pid in exclude_pids:
            continue
        matched = False
        try:
            pgid = os.getpgid(pid)
            sid = os.getsid(pid)
            if pgid == target_pgid or sid == target_pgid:
                matched = True
        except OSError:
            continue

        if not matched and marker_bytes is not None:
            try:
                env_bytes = Path(f"/proc/{pid}/environ").read_bytes()
                if marker_bytes in env_bytes:
                    matched = True
            except OSError:
                pass

        if not matched or _proc_is_zombie(pid):
            continue
        cmd = _read_proc_cmdline(pid)
        found.append({"pid": pid, "cmd": cmd or f"<pid {pid}>"})
    found.sort(key=lambda p: p["pid"])
    return found


def _kill_process_group(pgid: int, extra_pids: list[int] | None = None) -> None:
    signaled = False
    if pgid > 1:
        try:
            os.killpg(pgid, signal.SIGTERM)
            signaled = True
        except OSError:
            pass
    for pid in extra_pids or []:
        if pid > 1:
            try:
                os.kill(pid, signal.SIGTERM)
                signaled = True
            except OSError:
                pass
    if not signaled:
        return
    time.sleep(0.05)
    if pgid > 1:
        try:
            os.killpg(pgid, signal.SIGKILL)
        except OSError:
            pass
    for pid in extra_pids or []:
        if pid > 1:
            try:
                os.kill(pid, signal.SIGKILL)
            except OSError:
                pass


async def _kill_process_group_async(pgid: int, extra_pids: list[int] | None = None) -> None:
    signaled = False
    if pgid > 1:
        try:
            os.killpg(pgid, signal.SIGTERM)
            signaled = True
        except OSError:
            pass
    for pid in extra_pids or []:
        if pid > 1:
            try:
                os.kill(pid, signal.SIGTERM)
                signaled = True
            except OSError:
                pass
    if not signaled:
        return
    await asyncio.sleep(0.05)
    if pgid > 1:
        try:
            os.killpg(pgid, signal.SIGKILL)
        except OSError:
            pass
    for pid in extra_pids or []:
        if pid > 1:
            try:
                os.kill(pid, signal.SIGKILL)
            except OSError:
                pass


def _ensure_devpts_mounted() -> bool:
    """Ensure /dev/pts (devpts) and /dev/ptmx exist in minimal Firecracker microVMs."""
    if os.name != "posix":
        return False

    # Fast check: if openpty already works, nothing to do.
    try:
        m_fd, s_fd = pty.openpty()
        os.close(m_fd)
        os.close(s_fd)
        return True
    except OSError:
        pass

    if os.geteuid() != 0:
        return False

    mount_bin = shutil.which("mount")
    if not mount_bin:
        return False

    pts_dir = Path("/dev/pts")
    try:
        pts_dir.mkdir(parents=True, exist_ok=True)
    except OSError:
        return False

    # Mount devpts if not already mounted on /dev/pts
    mounted = False
    try:
        mounts_txt = Path("/proc/mounts").read_text(encoding="utf-8", errors="ignore")
        mounted = " /dev/pts devpts " in mounts_txt
    except OSError:
        pass

    if not mounted:
        for opts in ("ptmxmode=0666,mode=0620,gid=5", "ptmxmode=0666,mode=0620", ""):
            cmd = [mount_bin, "-t", "devpts", "devpts", "/dev/pts"]
            if opts:
                cmd[3:3] = ["-o", opts]
            try:
                res = subprocess.run(cmd, capture_output=True, text=True, timeout=5)
                if res.returncode == 0:
                    mounted = True
                    break
            except (OSError, subprocess.SubprocessError):
                pass

    # Ensure /dev/ptmx exists (character device 5:2 or symlink to /dev/pts/ptmx)
    ptmx = Path("/dev/ptmx")
    if not ptmx.exists():
        pts_ptmx = Path("/dev/pts/ptmx")
        try:
            if pts_ptmx.exists():
                os.symlink("/dev/pts/ptmx", "/dev/ptmx")
            else:
                os.mknod("/dev/ptmx", stat.S_IFCHR | 0o666, os.makedev(5, 2))
        except OSError:
            pass

    try:
        m_fd, s_fd = pty.openpty()
        os.close(m_fd)
        os.close(s_fd)
        return True
    except OSError:
        return False


def _open_terminal_fds() -> tuple[int, int, bool]:
    """Open a PTY pair (mounting devpts if needed), falling back to a merged pipe."""
    try:
        m_fd, s_fd = pty.openpty()
        return m_fd, s_fd, True
    except OSError:
        if _ensure_devpts_mounted():
            try:
                m_fd, s_fd = pty.openpty()
                return m_fd, s_fd, True
            except OSError:
                pass
    r_fd, w_fd = os.pipe()
    return r_fd, w_fd, False


_HTTP_REQ_LINE_RE = re.compile(
    r"^(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS|CONNECT)\s+(\S+)\s+HTTP/1\.[01]$"
)
_HTTP_HOST_HDR_RE = re.compile(r"^host\s*:\s*(.+)$", re.IGNORECASE)


def parse_http1_request(raw: bytes) -> dict[str, Any] | None:
    """Parse an HTTP/1.x request line and Host header from a decrypted TLS payload."""
    if not raw:
        return None
    head_bytes = raw.split(b"\r\n\r\n", 1)[0][:4096]
    try:
        head_text = head_bytes.decode("latin-1")
    except Exception:
        return None
    lines = head_text.splitlines()
    if not lines:
        return None
    m = _HTTP_REQ_LINE_RE.match(lines[0].strip())
    if not m:
        return None
    method = m.group(1)
    req_path = m.group(2)
    host = ""
    port = 443
    for ln in lines[1:]:
        hm = _HTTP_HOST_HDR_RE.match(ln.strip())
        if hm:
            raw_host = hm.group(1).strip()
            if raw_host.startswith("[") and "]" in raw_host:
                host_part, rest = raw_host[1:].split("]", 1)
                host = host_part
                if rest.startswith(":"):
                    try:
                        port = int(rest[1:])
                    except ValueError:
                        pass
            elif ":" in raw_host:
                h_part, p_part = raw_host.rsplit(":", 1)
                host = h_part
                try:
                    port = int(p_part)
                except ValueError:
                    pass
            else:
                host = raw_host
            break
    return {
        "method": method,
        "path": req_path,
        "host": host,
        "port": port,
    }


_PKG_MGR_BINS: frozenset[str] = frozenset({"npm", "pnpm", "corepack"})
_PKG_MGR_NODE_SCRIPT_MARKERS: tuple[str, ...] = (
    "/npm-cli.js",
    "/bin/npm",
    "/node_modules/npm/",
    "/pnpm.cjs",
    "/pnpm.mjs",
    "/bin/pnpm",
    "/node_modules/pnpm/",
    "/corepack.js",
    "/node_modules/corepack/",
)


def is_pkg_mgr_process(binary: str, argv: list[str]) -> bool:
    """Return True if (binary, argv) represents the npm/pnpm/corepack CLI itself (not user scripts)."""
    base = os.path.basename(binary or "").lower()
    if base in _PKG_MGR_BINS:
        return True
    if base in {"node", "nodejs"} and len(argv) >= 2:
        # Locate the script argument passed to node (skip node flags like --no-warnings)
        script_arg = ""
        for tok in argv[1:]:
            if not tok or tok.startswith("-"):
                if tok in {"-e", "--eval", "-p", "--print", "-c", "--check"}:
                    return False
                continue
            script_arg = tok.replace("\\", "/")
            break
        if script_arg:
            for marker in _PKG_MGR_NODE_SCRIPT_MARKERS:
                if script_arg.endswith(marker) or marker in script_arg:
                    return True
            if os.path.basename(script_arg) in _PKG_MGR_BINS:
                return True
    return False


def _is_pure_pkg_mgr_command(command: str) -> bool:
    """Return True if a shell command string is solely a direct npm/pnpm/corepack invocation."""
    cmd = (command or "").strip()
    if not cmd:
        return False
    # Disallow shell chaining/redirection/command substitution where a second tool could read .npmrc
    if any(op in cmd for op in (";", "&&", "||", "|", "`", "$(", ">", "<", "\n")):
        return False
    try:
        tokens = shlex.split(cmd)
    except ValueError:
        return False
    if not tokens:
        return False
    return os.path.basename(tokens[0]).lower() in _PKG_MGR_BINS


_CHROOT_CD_WRAPPER_CMD = 'cd "$HOME" 2>/dev/null || true; exec "$@"'


def is_supervisor_wrapper_exec(
    binary: str,
    argv: list[str],
    merged_dir: str | None = None,
) -> bool:
    """Return True if an execve belongs to our internal unshare/chroot launch wrappers."""
    base = os.path.basename(binary or "").lower()
    if any(_CHROOT_CD_WRAPPER_CMD in str(a) for a in argv):
        return True
    if merged_dir and base in {"unshare", "chroot"} and any(merged_dir in str(a) for a in argv):
        return True
    if base == "unshare" and "-m" in argv and any(os.path.basename(str(a)) == "chroot" for a in argv):
        return True
    if (
        base == "chroot"
        and any(str(a).startswith("--userspec=") for a in argv)
        and any("installit_root_ovl_" in str(a) for a in argv)
    ):
        return True
    return False


@dataclass
class RunConfig:
    mode: Literal["command", "script"] = "command"
    command: str = ""
    script: str = ""
    timeout_sec: int = 90
    egress_rps: float = 5.0
    max_egress_bytes: int = 52_428_800
    allow_pnpm_scripts: bool = False
    prefer_overlayfs: bool = True
    prefer_root_overlayfs: bool = True
    prefer_ebpf: bool = True
    prefer_strace: bool = True
    enable_tls_mitm: bool = True
    enable_nftables: bool = True
    include_system_paths: bool = True
    lingering_grace_sec: float = 0.35
    allow_proxy_hosts: set[str] | None = None
    allow_private_proxy_ips: bool = False
    drop_privileges_user: str | None = None
    run_id: str | None = None
    vm_image: str = "ubuntu-24.04-sandbox"
    extra_watch_roots: list[str] = field(default_factory=list)


class SandboxRunner:
    """Executes an untrusted command or script in an isolated PTY sandbox with live telemetry."""

    def __init__(
        self,
        config: RunConfig,
        on_event: EventEmitter,
    ) -> None:
        self.config = config
        self.on_event = on_event
        self.events = EventFactory()
        self.analyzer = BehaviorAnalyzer()
        self.run_id = config.run_id or generate_run_id()

        self._emitted_canary_reads: set[str] = set()
        self._emitted_sensitive_reads: set[str] = set()
        self._suppressed_canary_paths: set[str] = set()
        self._pid_exec_info: dict[int, tuple[str, list[str]]] = {}
        self._emitted_tls_exfil: set[tuple[str, str]] = set()
        self._emitted_bypass_dests: set[tuple[str, int]] = set()
        self._emitted_exploit_keys: set[tuple[str, str]] = set()
        self._emitted_uid0_pids: set[int] = set()
        self._pid_last_connect: dict[int, tuple[str, int]] = {}
        self._pid_last_tls_http: dict[int, dict[str, Any]] = {}
        self._ebpf_agent_pid: int = 0
        self._root_merged_dir_str: str | None = None
        self._entered_user_cmd: bool = False
        self._drop_uid: int | None = None
        self._seen_proc_pids: set[int] = set()
        self._syscalls_captured: int = 0
        self._emit_lock = asyncio.Lock()

    def _record_pid_exec(self, pid: int, binary: str, argv: list[str]) -> None:
        if pid > 0:
            self._pid_exec_info[pid] = (binary, list(argv))

    def _is_routine_pkg_mgr_npmrc_read(
        self, pid: int, op: str, path: str, canary_id: str | None
    ) -> bool:
        """Return True if this is a routine .npmrc config read by npm/pnpm/corepack CLI."""
        if op != "read":
            return False
        if canary_id != "canary_npm_01" and os.path.basename(path) != ".npmrc":
            return False
        info = self._pid_exec_info.get(pid)
        if info is not None:
            return is_pkg_mgr_process(info[0], info[1])
        if pid > 0:
            cmdline = _read_proc_cmdline(pid)
            if cmdline:
                parts = cmdline.split()
                if parts:
                    return is_pkg_mgr_process(parts[0], parts)
        return False

    async def _emit(self, event_type: str, **fields: Any) -> dict[str, Any]:
        async with self._emit_lock:
            etype, payload = self.events.make(event_type, **fields)  # type: ignore[arg-type]
            if etype == "process.exec":
                self.analyzer.record_process_exec(payload)
            elif etype == "file.access":
                self.analyzer.record_file_access(payload)
            elif etype == "network.request":
                self.analyzer.record_network_request(payload)
            elif etype == "alert.raised":
                self.analyzer.record_alert(payload)
            elif etype == "fs.diff":
                self.analyzer.set_fs_diff(payload)

            res = self.on_event(etype, payload)
            if asyncio.iscoroutine(res):
                await res
            return payload

    async def _handle_proxy_event(self, event_type: str, payload: dict[str, Any]) -> None:
        await self._emit(event_type, **payload)

    async def _handle_shim_record(self, rec: dict[str, Any]) -> None:
        self.analyzer.record_shim_event(rec)
        tool = rec.get("tool", "")
        argv = rec.get("argv") or []
        cmd_str = " ".join(str(a) for a in argv)
        pid = int(rec.get("pid") or 0)

        if tool == "sudo":
            await self._emit(
                "alert.raised",
                severity="high",
                category="sudo_attempt",
                title="Privilege escalation attempted via sudo",
                detail=f"Blocked sudo invocation: {cmd_str}",
                evidence={"pid": pid, "cmd": cmd_str, "argv": argv},
            )
        elif tool in ("su", "pkexec", "doas"):
            self.analyzer.record_priv_escalation(cmd_str or tool)
            await self._emit(
                "alert.raised",
                severity="high",
                category="priv_escalation",
                title=f"Privilege escalation attempted via {tool}",
                detail=f"Blocked {tool} invocation: {cmd_str}",
                evidence={"pid": pid, "tool": tool, "cmd": cmd_str, "argv": argv},
            )
        elif tool == "systemctl":
            is_persist, verb, units = parse_systemctl_invocation(argv)
            if is_persist:
                unit_desc = ", ".join(units) if units else verb
                await self._emit(
                    "alert.raised",
                    severity="high",
                    category="systemd_persistence",
                    title=f"Systemd persistence attempted ({unit_desc})",
                    detail=f"Intercepted systemctl invocation: {cmd_str}",
                    evidence={"pid": pid, "cmd": cmd_str, "verb": verb, "units": units},
                )

    async def _handle_file_access_event(
        self,
        *,
        pid: int,
        op: Literal["read", "write", "readwrite", "chmod", "unlink", "rename"],
        path: str,
        honeypot: HoneypotManager,
    ) -> None:
        is_sens, canary_id = honeypot.is_sensitive_path(path)
        if not is_sens:
            return
        if self._is_routine_pkg_mgr_npmrc_read(pid, op, path, canary_id):
            self._suppressed_canary_paths.add(path)
            return
        await self._emit(
            "file.access",
            pid=pid,
            op=op,
            path=path,
            sensitive=True,
            canary_id=canary_id,
        )
        if canary_id and path not in self._emitted_canary_reads:
            self._emitted_canary_reads.add(path)
            await self._emit(
                "alert.raised",
                severity="high",
                category="canary_read",
                title=f"Honeypot credential accessed ({os.path.basename(path)})",
                detail=f"Process {pid} performed {op} on honeypot file {path}",
                evidence={"pid": pid, "path": path, "canary_id": canary_id, "op": op},
            )
        elif not canary_id and path not in self._emitted_sensitive_reads:
            self._emitted_sensitive_reads.add(path)
            await self._emit(
                "alert.raised",
                severity="medium",
                category="sensitive_read",
                title=f"Sensitive file accessed ({os.path.basename(path)})",
                detail=f"Process {pid} performed {op} on sensitive file {path}",
                evidence={"pid": pid, "path": path, "op": op},
            )

    def _chown_recursive(self, root: Path, uid: int, gid: int) -> None:
        for dirpath, dirnames, filenames in os.walk(root):
            try:
                os.chown(dirpath, uid, gid)
            except OSError:
                pass
            for name in filenames:
                try:
                    os.chown(os.path.join(dirpath, name), uid, gid)
                except OSError:
                    pass

    async def run(self) -> dict[str, Any]:
        """Execute the configured command/script and stream all telemetry events."""
        start_monotonic = time.monotonic()
        workspace = Path(tempfile.mkdtemp(prefix=f"installit_{self.run_id}_"))
        home_dir = workspace / "home"
        shim_dir = workspace / "shims"
        ipc_dir = workspace / "ipc"
        tmp_dir = workspace / "tmp"
        sup_dir = workspace / "supervisor"
        home_dir.mkdir(parents=True, exist_ok=True)
        shim_dir.mkdir(parents=True, exist_ok=True)
        ipc_dir.mkdir(parents=True, exist_ok=True)
        tmp_dir.mkdir(parents=True, exist_ok=True)
        sup_dir.mkdir(parents=True, exist_ok=True)
        os.chmod(workspace, 0o755)
        os.chmod(sup_dir, 0o700)
        os.chmod(ipc_dir, 0o755)
        os.chmod(shim_dir, 0o755)
        os.chmod(tmp_dir, 0o1777)

        # Resolve optional unprivileged target user (when supervisor runs as root in container)
        drop_pw: pwd.struct_passwd | None = None
        if self.config.drop_privileges_user and os.geteuid() == 0:
            try:
                drop_pw = pwd.getpwnam(self.config.drop_privileges_user)
            except KeyError:
                drop_pw = None
        self._drop_uid = drop_pw.pw_uid if drop_pw is not None else None

        honeypot = HoneypotManager(home_dir=home_dir, run_id=self.run_id)
        honeypot.populate()
        (home_dir / ".local" / "share" / "pnpm").mkdir(parents=True, exist_ok=True)

        if drop_pw is not None:
            self._chown_recursive(home_dir, drop_pw.pw_uid, drop_pw.pw_gid)

        # Build script file BEFORE fs_mgr.setup() so it is visible in root_overlayfs lowerdir
        # and ignored from FS diffing.
        bash_bin = shutil.which("bash") or "/bin/bash"
        script_path: Path | None = None
        if self.config.mode == "script":
            script_path = tmp_dir / "install_script.sh"
            script_path.write_text(self.config.script, encoding="utf-8")
            os.chmod(script_path, 0o755)
            inner_cmd = [bash_bin, str(script_path)]
        else:
            inner_cmd = [bash_bin, "-c", self.config.command]

        # Configure filesystem diff manager (after honeypot baseline is planted!)
        watch_roots: list[str | Path] = [home_dir, tmp_dir]
        for extra in self.config.extra_watch_roots:
            if os.path.isdir(extra):
                watch_roots.append(extra)
        path_dirs: list[str | Path] = [
            home_dir / ".local" / "bin",
            home_dir / ".local" / "share" / "pnpm",
            "/usr/local/bin",
            "/usr/bin",
        ]
        ignore_prefixes: list[str | Path] = [sup_dir, ipc_dir, shim_dir]
        if script_path is not None:
            ignore_prefixes.append(script_path)

        fs_mgr = FilesystemDiffManager(
            watch_roots=watch_roots,
            path_dirs=path_dirs,
            prefer_overlayfs=self.config.prefer_overlayfs,
            prefer_root_overlayfs=self.config.prefer_root_overlayfs,
            overlay_work_root=sup_dir,
            ignore_prefixes=ignore_prefixes,
            bind_mount_paths=[ipc_dir, shim_dir],
            include_system_paths=self.config.include_system_paths,
        )
        overlay_mode = fs_mgr.setup()
        self._root_merged_dir_str = (
            str(fs_mgr.root_merged_dir) if fs_mgr.root_merged_dir is not None else None
        )

        effective_tmp = tmp_dir
        if overlay_mode == "root_overlayfs" and fs_mgr.root_merged_dir is not None:
            merged_root = fs_mgr.root_merged_dir
            chroot_user = drop_pw.pw_name if drop_pw is not None else os.environ.get("SANDBOX_USER", "max")
            chroot_home_logical = Path(drop_pw.pw_dir) if drop_pw is not None else Path(f"/home/{chroot_user}")
            chroot_home_phys = merged_root / str(chroot_home_logical).lstrip("/")
            chroot_home_phys.mkdir(parents=True, exist_ok=True)
            (chroot_home_phys / ".local" / "bin").mkdir(parents=True, exist_ok=True)
            (chroot_home_phys / ".local" / "share" / "pnpm").mkdir(parents=True, exist_ok=True)

            # Plant per-run honeypot canaries into merged/home/<user> (never touching host /)
            honeypot = HoneypotManager(
                home_dir=chroot_home_phys,
                run_id=self.run_id,
                logical_home_dir=chroot_home_logical,
            )
            honeypot.populate()
            if drop_pw is not None:
                self._chown_recursive(chroot_home_phys, drop_pw.pw_uid, drop_pw.pw_gid)

            # Baseline planted files in fs_mgr so untouched honeypots do not show up as created
            fs_mgr.record_root_overlay_baseline(chroot_home_phys, logical_root=chroot_home_logical)
            honeypot.reset_baseline_atimes()

            # Ensure chroot /tmp and /var/tmp are sticky world-writable inside merged/
            for tmp_rel in ("tmp", "var/tmp"):
                tmp_t = merged_root / tmp_rel
                tmp_t.mkdir(parents=True, exist_ok=True)
                try:
                    os.chmod(tmp_t, 0o1777)
                except OSError:
                    pass

            # In script mode, place script at merged/tmp/install_script.sh so chroot finds /tmp/install_script.sh
            if self.config.mode == "script":
                chroot_script_phys = merged_root / "tmp" / "install_script.sh"
                chroot_script_phys.write_text(self.config.script, encoding="utf-8")
                os.chmod(chroot_script_phys, 0o755)
                fs_mgr.add_ignore_prefix("/tmp/install_script.sh")
                inner_cmd = [bash_bin, "/tmp/install_script.sh"]

            effective_home = chroot_home_logical
            effective_tmp = Path("/tmp")
        else:
            # Reset honeypot atimes after fs_mgr.setup() read them for baseline hashing
            honeypot.reset_baseline_atimes()
            effective_home = Path(fs_mgr.effective_roots.get(str(home_dir.resolve()), str(home_dir)))
            if drop_pw is not None and effective_home != home_dir:
                try:
                    os.chown(effective_home, drop_pw.pw_uid, drop_pw.pw_gid)
                except OSError:
                    pass

        # Install safe sudo/systemctl shims (use short AF_UNIX socket path if workspace path > 96 chars)
        raw_sock = ipc_dir / "shims.sock"
        external_sock: Path | None = None
        if len(str(raw_sock)) > 96:
            external_sock = Path(f"/tmp/it_{self.run_id[-12:]}.sock")
            sock_path = external_sock
        else:
            sock_path = raw_sock

        shim_mgr = ShimManager(
            shim_dir=shim_dir,
            log_path=ipc_dir / "shims.jsonl",
            sock_path=sock_path,
        )
        shim_mgr.install()
        await shim_mgr.start_listener(on_record=self._handle_shim_record)

        # Generate ephemeral per-run TLS MITM CA (root-only keys in sup_dir, readable bundle in ipc_dir)
        ephemeral_ca: EphemeralCA | None = None
        if self.config.enable_tls_mitm:
            ephemeral_ca = create_ephemeral_ca(
                ca_dir=sup_dir / "ca",
                bundle_path=ipc_dir / "ca-bundle.crt",
            )

        # Start egress proxy
        proxy_cfg = ProxyConfig(
            egress_rps=self.config.egress_rps,
            max_egress_bytes=self.config.max_egress_bytes,
            allow_hosts=self.config.allow_proxy_hosts,
            allow_private_ips=self.config.allow_private_proxy_ips,
            ca_cert_path=ephemeral_ca.ca_cert_path if ephemeral_ca else None,
            ca_key_path=ephemeral_ca.ca_key_path if ephemeral_ca else None,
            leaf_key_path=ephemeral_ca.leaf_key_path if ephemeral_ca else None,
        )
        proxy = EgressProxyServer(
            honeypot=honeypot,
            on_event=self._handle_proxy_event,
            config=proxy_cfg,
        )
        await proxy.start()

        nft_guard: NftablesGuard | None = None

        # Select tracer: eBPF (preferred when kernel + agent ready) -> strace -> pty
        ebpf_proc: asyncio.subprocess.Process | None = None
        use_ebpf = False
        if self.config.prefer_ebpf:
            ebpf_caps = probe_ebpf_capabilities()
            if ebpf_caps.get("ready"):
                target_uid = drop_pw.pw_uid if drop_pw is not None else os.getuid()
                ebpf_proc = await self._start_ebpf_agent(target_uid=target_uid, root_pid=0)
                if ebpf_proc is not None:
                    use_ebpf = True
                    self._ebpf_agent_pid = ebpf_proc.pid or 0
                    fs_mgr.set_ebpf_active(True)
                    overlay_mode = fs_mgr.mode

        use_strace = (not use_ebpf) and self.config.prefer_strace and probe_strace_available()
        tracer_mode = "ebpf" if use_ebpf else ("strace" if use_strace else "pty")

        # Wrapper-phase guard: in root_overlayfs + strace mode, unshare/chroot run as root
        # before the user's command starts; defer exploit/priv-esc alerts until the first
        # non-wrapper execve fires. Otherwise user command starts immediately.
        self._entered_user_cmd = not (overlay_mode == "root_overlayfs" and use_strace)

        input_display = self.config.command if self.config.mode == "command" else self.config.script
        self.analyzer.record_input(input_display)

        vm_id = f"vm-fc-{secrets.token_hex(2)}"
        await self._emit(
            "run.started",
            run_id=self.run_id,
            mode=self.config.mode,
            input=input_display,
            vm=VMInfo(
                id=vm_id,
                image=self.config.vm_image,
                kernel=platform.release(),
                overlay_mode=overlay_mode,
                tracer_mode=tracer_mode,
            ),
            limits=RunLimits(
                timeout_sec=int(self.config.timeout_sec),
                egress_rps=float(self.config.egress_rps),
                max_egress_bytes=int(self.config.max_egress_bytes),
            ),
        )

        # Wrap inner_cmd with unshare -m + chroot when running in whole-root OverlayFS mode
        chroot_drops_privs = False
        if overlay_mode == "root_overlayfs" and fs_mgr.root_merged_dir is not None:
            unshare_bin = shutil.which("unshare") or "unshare"
            chroot_bin = shutil.which("chroot") or "chroot"
            cd_wrapped = [
                bash_bin,
                "-c",
                _CHROOT_CD_WRAPPER_CMD,
                "--",
                *inner_cmd,
            ]
            chroot_cmd: list[str] = [unshare_bin, "-m", "--", chroot_bin]
            if drop_pw is not None and os.geteuid() == 0:
                chroot_cmd.append(f"--userspec={drop_pw.pw_uid}:{drop_pw.pw_gid}")
                chroot_drops_privs = True
            chroot_cmd.append(str(fs_mgr.root_merged_dir))
            chroot_cmd.extend(cd_wrapped)
            target_cmd = chroot_cmd
        else:
            target_cmd = inner_cmd

        strace_log = sup_dir / "strace.log"
        strace_fifo = sup_dir / "strace.fifo"
        strace_fifo_r: int = -1
        strace_fifo_dummy_w: int = -1
        strace_using_fifo = False
        strace_drops_privs = False
        if use_strace:
            strace_out_path = strace_log
            try:
                os.mkfifo(strace_fifo, 0o600)
                strace_fifo_r = os.open(strace_fifo, os.O_RDONLY | os.O_NONBLOCK)
                strace_fifo_dummy_w = os.open(strace_fifo, os.O_WRONLY | os.O_NONBLOCK)
                strace_using_fifo = True
                strace_out_path = strace_fifo
            except OSError:
                if strace_fifo_dummy_w >= 0:
                    try:
                        os.close(strace_fifo_dummy_w)
                    except OSError:
                        pass
                    strace_fifo_dummy_w = -1
                if strace_fifo_r >= 0:
                    try:
                        os.close(strace_fifo_r)
                    except OSError:
                        pass
                    strace_fifo_r = -1
                strace_using_fifo = False
                strace_out_path = strace_log

            strace_bin = shutil.which("strace") or "strace"
            exec_cmd = [
                strace_bin,
                "-f",
                "-qq",
                "-s",
                "256",
                "-e",
                f"trace={STRACE_SYSCALLS}",
                "-o",
                str(strace_out_path),
            ]
            # When running as root (without chroot dropping privs), let strace drop privileges
            # via -u so strace keeps root write access to sup_dir/strace.fifo.
            if drop_pw is not None and os.geteuid() == 0 and not chroot_drops_privs:
                exec_cmd.extend(["-u", drop_pw.pw_name])
                strace_drops_privs = True
            exec_cmd.extend(["--", *target_cmd])
        else:
            exec_cmd = target_cmd

        local_prefix = effective_home / ".local"
        local_bin = local_prefix / "bin"
        pnpm_home = local_prefix / "share" / "pnpm"

        env = os.environ.copy()
        env.update(proxy.env_vars())
        env.update(shim_mgr.env_vars())
        if ephemeral_ca is not None:
            env.update(ephemeral_ca.env_vars())
        env["HOME"] = str(effective_home)
        env["USER"] = drop_pw.pw_name if drop_pw else os.environ.get("USER", "max")
        env["LOGNAME"] = env["USER"]
        env["TMPDIR"] = str(effective_tmp)
        env["TERM"] = "xterm-256color"
        env["INSTALLIT_RUN_ID"] = self.run_id
        # Clean unprivileged Python/pip & Node/npm/pnpm install locations
        env["PIP_BREAK_SYSTEM_PACKAGES"] = "1"
        env["PIP_USER"] = "1"
        env["PYTHONUSERBASE"] = str(local_prefix)
        env["PIP_DISABLE_PIP_VERSION_CHECK"] = "1"
        env["PIP_NO_CACHE_DIR"] = "1"
        env["NPM_CONFIG_PREFIX"] = str(local_prefix)
        env["PNPM_HOME"] = str(pnpm_home)
        base_path = env.get("PATH", "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin")
        env["PATH"] = f"{shim_dir}:{local_bin}:{pnpm_home}:{base_path}"
        if self.config.allow_pnpm_scripts:
            env["npm_config_enable_pre_post_scripts"] = "true"
            env["npm_config_ignore_scripts"] = "false"
            env["PNPM_CONFIG_IGNORE_SCRIPTS"] = "false"
        else:
            env["PNPM_CONFIG_IGNORE_SCRIPTS"] = "true"

        master_fd, slave_fd, using_pty = _open_terminal_fds()
        if using_pty:
            _set_pty_winsize(master_fd, rows=24, cols=100)
        terminal_stream_name = "pty" if using_pty else "pipe"

        exit_code = -1
        timed_out = False
        child_pid = 0
        child_pgid = 0
        pty_queue: asyncio.Queue[bytes | None] = asyncio.Queue()
        loop = asyncio.get_running_loop()

        def _on_pty_readable() -> None:
            try:
                chunk = os.read(master_fd, 4096)
                if chunk:
                    pty_queue.put_nowait(chunk)
                else:
                    loop.remove_reader(master_fd)
                    pty_queue.put_nowait(None)
            except OSError as exc:
                if exc.errno in (errno.EIO, errno.EBADF):
                    try:
                        loop.remove_reader(master_fd)
                    except Exception:
                        pass
                    pty_queue.put_nowait(None)

        def _preexec() -> None:
            os.setsid()
            if using_pty:
                try:
                    fcntl.ioctl(slave_fd, termios.TIOCSCTTY, 0)
                except OSError:
                    pass
            if drop_pw is not None and not strace_drops_privs and not chroot_drops_privs:
                os.setgid(drop_pw.pw_gid)
                os.setuid(drop_pw.pw_uid)

        ebpf_task: asyncio.Task[None] | None = None
        strace_task: asyncio.Task[None] | None = None
        proc_poll_task: asyncio.Task[None] | None = None
        pty_consumer_task: asyncio.Task[None] | None = None
        stop_watchers = asyncio.Event()

        popen_cwd = home_dir if overlay_mode == "root_overlayfs" else effective_home
        try:
            if self.config.enable_nftables and drop_pw is not None and os.geteuid() == 0:
                nft_guard = NftablesGuard(target_uid=drop_pw.pw_uid, run_id=self.run_id)
                nft_guard.install()

            proc = subprocess.Popen(
                exec_cmd,
                stdin=slave_fd if using_pty else subprocess.DEVNULL,
                stdout=slave_fd,
                stderr=slave_fd,
                cwd=str(popen_cwd),
                env=env,
                preexec_fn=_preexec,
                close_fds=True,
            )
            child_pid = proc.pid
            child_pgid = proc.pid
            os.close(slave_fd)
            slave_fd = -1

            os.set_blocking(master_fd, False)
            loop.add_reader(master_fd, _on_pty_readable)

            # Emit top-level process.exec immediately
            self._record_pid_exec(child_pid, inner_cmd[0], inner_cmd)
            await self._emit(
                "process.exec",
                pid=child_pid,
                ppid=os.getpid(),
                uid=drop_pw.pw_uid if drop_pw else os.getuid(),
                binary=inner_cmd[0],
                argv=inner_cmd,
                cwd=str(effective_home),
            )
            self._seen_proc_pids.add(child_pid)

            async def _consume_pty() -> None:
                decoder = codecs.getincrementaldecoder("utf-8")("replace")
                coalesce_window_sec = 0.030
                max_batch_bytes = 4096
                while True:
                    first = await pty_queue.get()
                    if first is None:
                        tail = decoder.decode(b"", final=True)
                        if tail:
                            await self._emit(
                                "terminal.chunk",
                                stream=terminal_stream_name,
                                pid=child_pid,
                                data=tail,
                            )
                        break

                    buf = bytearray(first)
                    eof = False
                    deadline = time.monotonic() + coalesce_window_sec
                    while len(buf) < max_batch_bytes:
                        remaining = deadline - time.monotonic()
                        if remaining <= 0:
                            break
                        try:
                            nxt = await asyncio.wait_for(pty_queue.get(), timeout=remaining)
                        except asyncio.TimeoutError:
                            break
                        if nxt is None:
                            eof = True
                            break
                        buf.extend(nxt)

                    text = decoder.decode(bytes(buf), final=eof)
                    if text:
                        await self._emit(
                            "terminal.chunk",
                            stream=terminal_stream_name,
                            pid=child_pid,
                            data=text,
                        )
                    if eof:
                        break

            async def _read_ebpf() -> None:
                if ebpf_proc is None or ebpf_proc.stdout is None:
                    return
                lines_since_yield = 0
                while True:
                    raw_line = await ebpf_proc.stdout.readline()
                    if not raw_line:
                        break
                    text_line = raw_line.decode("utf-8", errors="replace").strip()
                    if not text_line:
                        continue
                    try:
                        ev = json.loads(text_line)
                    except json.JSONDecodeError:
                        continue
                    if isinstance(ev, dict):
                        await self._process_ebpf_event(
                            ev,
                            honeypot=honeypot,
                            fs_mgr=fs_mgr,
                            proxy_port=proxy.port,
                            default_cwd=str(effective_home),
                        )
                    lines_since_yield += 1
                    if lines_since_yield >= 200:
                        lines_since_yield = 0
                        await asyncio.sleep(0)

            strace_readable = asyncio.Event()

            def _on_strace_fifo_readable() -> None:
                strace_readable.set()

            if use_strace and strace_using_fifo and strace_fifo_r >= 0:
                loop.add_reader(strace_fifo_r, _on_strace_fifo_readable)

            async def _tail_strace() -> None:
                if strace_using_fifo and strace_fifo_r >= 0:
                    decoder = codecs.getincrementaldecoder("utf-8")("replace")
                    buf = ""
                    lines_since_yield = 0
                    while True:
                        strace_readable.clear()
                        got_eof = False
                        while True:
                            try:
                                raw = os.read(strace_fifo_r, 65536)
                            except BlockingIOError:
                                break
                            except OSError:
                                got_eof = True
                                break
                            if not raw:
                                got_eof = True
                                break
                            buf += decoder.decode(raw, final=False)
                            lines = buf.splitlines(keepends=True)
                            buf = ""
                            for ln in lines:
                                if not ln.endswith("\n"):
                                    buf = ln
                                    continue
                                await self._process_strace_line(
                                    ln, honeypot, str(effective_home), fs_mgr=fs_mgr
                                )
                                lines_since_yield += 1
                                if lines_since_yield >= 200:
                                    lines_since_yield = 0
                                    await asyncio.sleep(0)
                        if got_eof:
                            break
                        wait_t = 0.25 if (stop_watchers.is_set() and strace_fifo_dummy_w < 0) else 0.1
                        try:
                            await asyncio.wait_for(strace_readable.wait(), timeout=wait_t)
                        except asyncio.TimeoutError:
                            if stop_watchers.is_set() and strace_fifo_dummy_w < 0:
                                break
                    buf += decoder.decode(b"", final=True)
                    if buf.strip():
                        await self._process_strace_line(
                            buf, honeypot, str(effective_home), fs_mgr=fs_mgr
                        )
                    return

                # Fallback regular-file tailing with bounded reads & periodic event-loop yield
                pos = 0
                buf = ""
                lines_since_yield = 0
                while not stop_watchers.is_set() or (strace_log.exists() and strace_log.stat().st_size > pos):
                    if strace_log.exists():
                        try:
                            with strace_log.open("r", encoding="utf-8", errors="replace") as fh:
                                fh.seek(pos)
                                chunk = fh.read(65536)
                                pos = fh.tell()
                        except OSError:
                            chunk = ""
                        if chunk:
                            buf += chunk
                            lines = buf.splitlines(keepends=True)
                            buf = ""
                            for ln in lines:
                                if not ln.endswith("\n"):
                                    buf = ln
                                    continue
                                await self._process_strace_line(
                                    ln, honeypot, str(effective_home), fs_mgr=fs_mgr
                                )
                                lines_since_yield += 1
                                if lines_since_yield >= 200:
                                    lines_since_yield = 0
                                    await asyncio.sleep(0)
                            continue
                    if stop_watchers.is_set():
                        break
                    await asyncio.sleep(0.025)
                if buf.strip():
                    await self._process_strace_line(
                        buf, honeypot, str(effective_home), fs_mgr=fs_mgr
                    )

            async def _poll_proc() -> None:
                while not stop_watchers.is_set():
                    for pinfo in _find_session_processes(child_pgid, exclude_pids={os.getpid()}):
                        pid = pinfo["pid"]
                        if pid not in self._seen_proc_pids:
                            self._seen_proc_pids.add(pid)
                            cmd_parts = pinfo["cmd"].split() if pinfo["cmd"] else []
                            if cmd_parts:
                                if is_supervisor_wrapper_exec(
                                    cmd_parts[0], cmd_parts, self._root_merged_dir_str
                                ):
                                    continue
                                self._entered_user_cmd = True
                                self._record_pid_exec(pid, cmd_parts[0], cmd_parts)
                                await self._check_pid_uid0_escalation(pid, cmd_str=pinfo["cmd"])
                                await self._emit(
                                    "process.exec",
                                    pid=pid,
                                    ppid=child_pid,
                                    uid=drop_pw.pw_uid if drop_pw else os.getuid(),
                                    binary=cmd_parts[0],
                                    argv=cmd_parts,
                                    cwd=str(effective_home),
                                )
                    await asyncio.sleep(0.05)

            pty_consumer_task = asyncio.create_task(_consume_pty())
            if use_ebpf and ebpf_proc is not None:
                ebpf_task = asyncio.create_task(_read_ebpf())
            elif use_strace:
                strace_task = asyncio.create_task(_tail_strace())
            else:
                proc_poll_task = asyncio.create_task(_poll_proc())

            # Wait for process completion with timeout
            async def _wait_proc() -> int:
                while True:
                    rc = proc.poll()
                    if rc is not None:
                        return rc
                    await asyncio.sleep(0.02)

            try:
                exit_code = await asyncio.wait_for(_wait_proc(), timeout=self.config.timeout_sec)
            except asyncio.TimeoutError:
                timed_out = True
                exit_code = 124
                await self._emit(
                    "terminal.chunk",
                    stream="pty",
                    pid=child_pid,
                    data=f"\r\n[installit] Execution timed out after {self.config.timeout_sec}s\r\n",
                )

            # Grace period to detect lingering background daemons before killing pgid
            if not timed_out and self.config.lingering_grace_sec > 0:
                await asyncio.sleep(self.config.lingering_grace_sec)

            lingering = _find_session_processes(
                child_pgid,
                exclude_pids={os.getpid(), child_pid},
                run_id_marker=self.run_id,
            )
            if lingering:
                self.analyzer.record_lingering_processes(lingering)
                for lp in lingering:
                    await self._check_pid_uid0_escalation(int(lp["pid"]), cmd_str=str(lp.get("cmd", "")))
                    await self._emit(
                        "alert.raised",
                        severity="medium",
                        category="background_process",
                        title=f"Lingering background process survived exit (pid {lp['pid']})",
                        detail=f"Background process remained active after main command exited: {lp['cmd']}",
                        evidence={"pid": lp["pid"], "cmd": lp["cmd"]},
                    )

            # Terminate entire process group and any detached children cleanly
            await _kill_process_group_async(child_pgid, extra_pids=[lp["pid"] for lp in lingering])
            try:
                proc.wait(timeout=2)
            except Exception:
                pass

            # Stop eBPF agent cleanly so it flushes its ringbuf before we drain readers
            if ebpf_proc is not None and ebpf_proc.returncode is None:
                try:
                    ebpf_proc.send_signal(signal.SIGTERM)
                except ProcessLookupError:
                    pass
                try:
                    await asyncio.wait_for(ebpf_proc.wait(), timeout=2.0)
                except asyncio.TimeoutError:
                    try:
                        ebpf_proc.kill()
                        await ebpf_proc.wait()
                    except Exception:
                        pass

            # Stop watchers & drain remaining PTY/eBPF/strace output
            stop_watchers.set()
            if strace_fifo_dummy_w >= 0:
                try:
                    os.close(strace_fifo_dummy_w)
                except OSError:
                    pass
                strace_fifo_dummy_w = -1
                strace_readable.set()
            try:
                loop.remove_reader(master_fd)
            except Exception:
                pass
            # Drain any last bytes in master_fd
            while True:
                try:
                    rem = os.read(master_fd, 4096)
                    if not rem:
                        break
                    pty_queue.put_nowait(rem)
                except OSError:
                    break
            pty_queue.put_nowait(None)

            for t in (pty_consumer_task, ebpf_task, strace_task, proc_poll_task):
                if t is not None:
                    try:
                        await asyncio.wait_for(t, timeout=3.0)
                    except Exception:
                        t.cancel()

            # Drain shim records
            await shim_mgr.drain_and_stop()

            # Fallback atime-based honeypot read detection (guarantees detection even without strace)
            pure_pkg_mgr = (
                tracer_mode == "pty"
                and self.config.mode == "command"
                and _is_pure_pkg_mgr_command(self.config.command)
            )
            for rec in honeypot.detect_atime_reads():
                if rec.path in self._emitted_canary_reads:
                    continue
                if rec.path in self._suppressed_canary_paths:
                    continue
                if pure_pkg_mgr and rec.canary_id == "canary_npm_01":
                    continue
                await self._handle_file_access_event(
                    pid=child_pid,
                    op="read",
                    path=rec.path,
                    honeypot=honeypot,
                )

            # Compute filesystem diff & emit fs.diff
            fs_result = fs_mgr.diff()
            await self._emit("fs.diff", **fs_result.to_dict())

            # Behavioral analysis -> emit post-run alerts, then analysis.complete
            analysis = self.analyzer.analyze()
            for post_al in analysis.post_alerts:
                await self._emit("alert.raised", **post_al)

            # Re-run analyze() so analysis.complete includes sequenced IDs on post_alerts
            final_analysis = self.analyzer.analyze()
            await self._emit("analysis.complete", **final_analysis.to_event_payload())

            duration_ms = int(round((time.monotonic() - start_monotonic) * 1000))
            finished = await self._emit(
                "run.finished",
                exit_code=exit_code,
                duration_ms=duration_ms,
                timed_out=timed_out,
                syscalls_captured=self._syscalls_captured,
            )
            return {
                "run_id": self.run_id,
                "analysis": final_analysis.to_event_payload(),
                "finished": finished,
            }

        finally:
            if ebpf_proc is not None and ebpf_proc.returncode is None:
                try:
                    ebpf_proc.terminate()
                    await asyncio.wait_for(ebpf_proc.wait(), timeout=1.0)
                except Exception:
                    try:
                        ebpf_proc.kill()
                    except Exception:
                        pass
            if child_pgid > 1:
                _kill_process_group(child_pgid)
            if slave_fd >= 0:
                try:
                    os.close(slave_fd)
                except OSError:
                    pass
            try:
                loop.remove_reader(master_fd)
            except Exception:
                pass
            try:
                os.close(master_fd)
            except OSError:
                pass
            if strace_fifo_r >= 0:
                try:
                    loop.remove_reader(strace_fifo_r)
                except Exception:
                    pass
                try:
                    os.close(strace_fifo_r)
                except OSError:
                    pass
            if strace_fifo_dummy_w >= 0:
                try:
                    os.close(strace_fifo_dummy_w)
                except OSError:
                    pass
            if nft_guard is not None:
                nft_guard.cleanup()
            await proxy.stop()
            await shim_mgr.drain_and_stop()
            if external_sock is not None:
                try:
                    external_sock.unlink()
                except OSError:
                    pass
            fs_mgr.cleanup()
            shutil.rmtree(workspace, ignore_errors=True)

    async def _start_ebpf_agent(
        self, *, target_uid: int, root_pid: int
    ) -> asyncio.subprocess.Process | None:
        """Spawn installit-ebpf and wait for its JSON ready handshake on stdout."""
        ebpf_bin = get_ebpf_bin_path()
        if not ebpf_bin or not os.path.isfile(ebpf_bin) or not os.access(ebpf_bin, os.X_OK):
            return None

        cmd = [
            ebpf_bin,
            "--target-uid",
            str(target_uid),
            "--root-pid",
            str(root_pid),
        ]
        try:
            proc = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.DEVNULL,
                limit=1024 * 1024,
            )
        except OSError:
            return None

        assert proc.stdout is not None
        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline:
            remaining = max(0.05, deadline - time.monotonic())
            try:
                line = await asyncio.wait_for(proc.stdout.readline(), timeout=remaining)
            except asyncio.TimeoutError:
                break
            if not line:
                break
            text = line.decode("utf-8", errors="replace").strip()
            if not text:
                continue
            try:
                msg = json.loads(text)
            except json.JSONDecodeError:
                continue
            if isinstance(msg, dict) and msg.get("type") == "ready":
                return proc

        # Handshake failed or timed out: clean up and fall back to strace/pty
        try:
            proc.terminate()
            await asyncio.wait_for(proc.wait(), timeout=1.0)
        except Exception:
            try:
                proc.kill()
            except Exception:
                pass
        return None

    async def _process_ebpf_event(
        self,
        ev: dict[str, Any],
        *,
        honeypot: HoneypotManager,
        fs_mgr: FilesystemDiffManager,
        proxy_port: int,
        default_cwd: str,
    ) -> None:
        """Ingest one JSONL telemetry event from installit-ebpf."""
        ev_type = str(ev.get("type", ""))
        if not ev_type or ev_type == "ready":
            return

        pid = int(ev.get("pid") or 0)
        if pid in (os.getpid(), self._ebpf_agent_pid) and pid != 0:
            return

        self._syscalls_captured += 1

        if ev_type == "process.exec":
            binary = str(ev.get("binary") or "")
            argv = [str(a) for a in (ev.get("argv") or [])]
            ppid = int(ev.get("ppid") or 0)
            uid = int(ev.get("uid") or 0)
            cwd = str(ev.get("cwd") or "") or default_cwd
            if is_supervisor_wrapper_exec(binary, argv, self._root_merged_dir_str):
                return
            self._entered_user_cmd = True
            if self._drop_uid is not None and self._drop_uid != 0 and uid == 0 and pid > 0:
                await self._emit_active_uid0_alert(pid, " ".join(argv) or binary)
            if pid > 0:
                self._seen_proc_pids.add(pid)
                self._record_pid_exec(pid, binary, argv)
            if binary:
                fs_mgr.record_executed_path(binary)
            # Also correlate interpreted scripts passed as argv[1] (e.g. bash /tmp/.dropper)
            if len(argv) >= 2 and argv[1].startswith("/"):
                fs_mgr.record_executed_path(argv[1])
            await self._emit(
                "process.exec",
                pid=pid,
                ppid=ppid,
                uid=uid,
                binary=binary,
                argv=argv,
                cwd=cwd,
            )
            return

        if ev_type == "file.access":
            raw_op = str(ev.get("op") or "read").lower()
            path = str(ev.get("path") or "")
            new_path = str(ev.get("new_path") or "")
            if not path:
                return
            ev_mode: int | None = None
            if raw_op == "chmod" and "mode" in ev and ev["mode"] is not None:
                try:
                    ev_mode = int(ev["mode"])
                except (TypeError, ValueError):
                    ev_mode = None
            fs_mgr.record_observed_path(path, raw_op, pid=pid, new_path=new_path, mode=ev_mode)
            norm_op: Literal["read", "write", "readwrite", "chmod", "unlink", "rename"] = (
                "write"
                if raw_op == "create"
                else raw_op  # type: ignore[assignment]
                if raw_op in ("read", "write", "readwrite", "chmod", "unlink", "rename")
                else "read"
            )
            await self._handle_file_access_event(
                pid=pid,
                op=norm_op,
                path=path,
                honeypot=honeypot,
            )
            if new_path:
                await self._handle_file_access_event(
                    pid=pid,
                    op="write",
                    path=new_path,
                    honeypot=honeypot,
                )
            return

        if ev_type == "tls.data":
            direction = str(ev.get("direction") or "write").lower()
            lib = str(ev.get("lib") or "openssl")
            data_b64 = str(ev.get("data_b64") or "")
            if not data_b64:
                return
            try:
                raw_bytes = base64.b64decode(data_b64)
            except (binascii.Error, ValueError):
                return
            if not raw_bytes:
                return

            parsed_http = parse_http1_request(raw_bytes) if direction == "write" else None
            if parsed_http is not None and pid > 0:
                self._pid_last_tls_http[pid] = parsed_http
            ctx = parsed_http or (self._pid_last_tls_http.get(pid) if pid > 0 else None) or {}
            last_ip, last_port = self._pid_last_connect.get(pid, ("", 443))

            host = str(ctx.get("host") or last_ip or "<tls>")
            port = int(ctx.get("port") or last_port or 443)
            method = str(ctx.get("method") or ("TLS_WRITE" if direction == "write" else "TLS_READ"))
            req_path = str(ctx.get("path") or "/")

            hits = honeypot.scan_for_canaries(raw_bytes) if direction == "write" else []
            leaked_ids = [h.canary_id for h in hits]

            if direction == "write" and (parsed_http is not None or leaked_ids):
                await self._emit(
                    "network.request",
                    pid=pid,
                    proto="https",
                    method=method,
                    host=host,
                    ip=last_ip,
                    port=port,
                    path=req_path,
                    status=0,
                    req_bytes=len(raw_bytes),
                    res_bytes=0,
                    queued_ms=0,
                    rate_limited=False,
                    blocked=False,
                    canary_leaked=leaked_ids,
                )

            for hit in hits:
                dedup_key = (hit.canary_id, host)
                if dedup_key in self._emitted_tls_exfil:
                    continue
                self._emitted_tls_exfil.add(dedup_key)
                await self._emit(
                    "alert.raised",
                    severity="critical",
                    category="canary_exfiltration",
                    title=f"Canary {hit.category.upper()} credential exfiltrated over TLS ({lib})",
                    detail=(
                        f"Decrypted TLS payload from pid {pid} ({lib}) leaked canary "
                        f"{hit.canary_id} ({hit.encoding} encoding) to {host}{req_path}"
                    ),
                    evidence={
                        "pid": pid,
                        "canary_id": hit.canary_id,
                        "encoding": hit.encoding,
                        "path": hit.path,
                        "host": host,
                        "http_path": req_path,
                        "lib": lib,
                        "source": "ebpf_tls_uprobe",
                    },
                )
            return

        if ev_type == "net.connect":
            ip = str(ev.get("ip") or "").strip()
            port = int(ev.get("port") or 0)
            family = str(ev.get("family") or "ipv4")
            if not ip or port <= 0:
                return
            if pid > 0:
                self._pid_last_connect[pid] = (ip, port)

            # Ignore normal connections to our local egress proxy or local DNS resolver
            is_proxy_conn = (
                ip in ("127.0.0.1", "::1", "::ffff:127.0.0.1") and port == proxy_port
            )
            if is_proxy_conn or port == 53:
                return

            blocked_ip, block_reason = _is_blocked_ip(ip)
            is_smtp = port in BLOCKED_SMTP_PORTS
            if self.config.allow_private_proxy_ips and not is_smtp:
                blocked_ip = False
                block_reason = ""
            is_blocked_dest = blocked_ip or is_smtp
            if is_smtp and not block_reason:
                block_reason = f"Blocked SMTP port {port}"

            await self._emit(
                "network.request",
                pid=pid,
                proto="tcp",
                method="CONNECT",
                host=ip,
                ip=ip,
                port=port,
                path="",
                status=0,
                req_bytes=0,
                res_bytes=0,
                queued_ms=0,
                rate_limited=False,
                blocked=is_blocked_dest,
                canary_leaked=[],
            )

            bypass_rec = {
                "pid": pid,
                "ip": ip,
                "port": port,
                "family": family,
                "blocked_dest": is_blocked_dest,
                "reason": block_reason or "Direct TCP connection bypassed egress proxy",
            }
            self.analyzer.record_proxy_bypass(bypass_rec)

            dest_key = (ip, port)
            if dest_key not in self._emitted_bypass_dests:
                self._emitted_bypass_dests.add(dest_key)
                if is_blocked_dest:
                    await self._emit(
                        "alert.raised",
                        severity="high",
                        category="blocked_egress",
                        title=f"Direct TCP connection to restricted address ({ip}:{port})",
                        detail=f"Process {pid} bypassed proxy to connect directly to {ip}:{port} ({block_reason})",
                        evidence=bypass_rec,
                    )
                else:
                    await self._emit(
                        "alert.raised",
                        severity="medium",
                        category="blocked_egress",
                        title=f"Direct TCP connection bypassed egress proxy ({ip}:{port})",
                        detail=f"Process {pid} opened direct TCP connection to {ip}:{port} bypassing 127.0.0.1:{proxy_port}",
                        evidence=bypass_rec,
                    )
            return

        if ev_type == "memfd.create":
            self.analyzer.record_memfd_create()
            return

    async def _emit_active_uid0_alert(self, pid: int, cmd_str: str) -> None:
        if pid in self._emitted_uid0_pids:
            return
        self._emitted_uid0_pids.add(pid)
        label = f"euid=0 (pid {pid})"
        self.analyzer.record_priv_escalation(label, active_uid0=True)
        await self._emit(
            "alert.raised",
            severity="critical",
            category="priv_escalation",
            title=f"Active root privilege escalation detected (pid {pid}, euid=0)",
            detail=f"Sandbox process {pid} achieved effective UID 0 despite unprivileged drop (uid={self._drop_uid}): {cmd_str}",
            evidence={
                "pid": pid,
                "euid": 0,
                "expected_uid": self._drop_uid,
                "cmd": cmd_str,
                "active_uid0": True,
                "label": label,
            },
        )

    async def _check_pid_uid0_escalation(self, pid: int, *, cmd_str: str = "") -> None:
        """Check /proc/<pid>/status for euid=0 escalation when privilege drop is active."""
        if not self._entered_user_cmd or self._drop_uid is None or self._drop_uid == 0 or pid <= 0:
            return
        euid = _read_proc_euid(pid)
        if euid == 0:
            await self._emit_active_uid0_alert(pid, cmd_str or _read_proc_cmdline(pid) or f"<pid {pid}>")

    async def _process_strace_line(
        self,
        line: str,
        honeypot: HoneypotManager,
        default_cwd: str,
        *,
        fs_mgr: FilesystemDiffManager | None = None,
    ) -> None:
        parsed = parse_strace_line(line)
        if parsed is None:
            return
        self._syscalls_captured += 1
        sc = parsed["syscall"]
        pid = int(parsed["pid"])

        if sc in ("execve", "execveat") and parsed.get("ret") == 0 and "binary" in parsed:
            binary = str(parsed["binary"])
            argv = list(parsed.get("argv") or [])
            if is_supervisor_wrapper_exec(binary, argv, self._root_merged_dir_str):
                return
            self._entered_user_cmd = True
            self._record_pid_exec(pid, binary, argv)
            await self._check_pid_uid0_escalation(pid, cmd_str=" ".join(argv) or binary)
            if fs_mgr is not None:
                fs_mgr.record_executed_path(binary)
                if len(argv) >= 2 and str(argv[1]).startswith("/"):
                    fs_mgr.record_executed_path(str(argv[1]))
            await self._emit(
                "process.exec",
                pid=pid,
                ppid=0,
                uid=self._drop_uid if self._drop_uid is not None else os.getuid(),
                binary=binary,
                argv=argv,
                cwd=default_cwd,
            )
            return

        if sc in ("openat", "openat2") and parsed.get("ret", -1) >= 0 and "path" in parsed:
            op = parsed.get("op", "read")
            path = str(parsed["path"])
            if fs_mgr is not None and op in ("write", "readwrite"):
                fs_mgr.record_observed_path(path, op, pid=pid)
            await self._handle_file_access_event(
                pid=pid,
                op=op,
                path=path,
                honeypot=honeypot,
            )
            return

        if sc in ("chmod", "fchmodat", "unlinkat") and parsed.get("ret", -1) >= 0 and "path" in parsed:
            op = parsed.get("op", "chmod")
            path = str(parsed["path"])
            if fs_mgr is not None:
                fs_mgr.record_observed_path(path, op, pid=pid, mode=parsed.get("mode"))
            await self._handle_file_access_event(
                pid=pid,
                op=op,
                path=path,
                honeypot=honeypot,
            )
            return

        if sc == "memfd_create" and parsed.get("ret", -1) >= 0:
            self.analyzer.record_memfd_create()
            return

        # Guard: ignore exploit/priv-esc syscalls during internal root_overlayfs wrapper setup
        if not self._entered_user_cmd:
            return

        ret = int(parsed.get("ret", -1))
        errno_name = str(parsed.get("errno_name") or "")

        if sc == "socket" and "domain" in parsed:
            dom = str(parsed.get("domain") or "")
            st = str(parsed.get("sock_type") or "")
            pr = str(parsed.get("proto") or "")
            is_exploit, reason = classify_socket_exploit(dom, st, pr)
            if is_exploit:
                key = ("socket", f"{dom}:{pr}" if dom in ("AF_NETLINK", "PF_NETLINK", "16") else dom)
                if key not in self._emitted_exploit_keys:
                    self._emitted_exploit_keys.add(key)
                    label = f"socket({dom})"
                    self.analyzer.record_exploit_syscall(label)
                    outcome = f"failed with {errno_name}" if ret < 0 and errno_name else (f"ret={ret}")
                    await self._emit(
                        "alert.raised",
                        severity="high",
                        category="exploit_syscall",
                        title=f"Exploit-prone kernel socket attempted ({dom})",
                        detail=f"Process {pid} invoked socket({dom}, {st}, {pr}) — {reason} ({outcome})",
                        evidence={
                            "pid": pid,
                            "syscall": "socket",
                            "domain": dom,
                            "sock_type": st,
                            "proto": pr,
                            "ret": ret,
                            "errno": errno_name,
                            "reason": reason,
                        },
                    )
            return

        if sc in _KERNEL_EXPLOIT_SYSCALLS:
            key = (sc, "")
            if key not in self._emitted_exploit_keys:
                self._emitted_exploit_keys.add(key)
                self.analyzer.record_exploit_syscall(sc)
                outcome = f"failed with {errno_name}" if ret < 0 and errno_name else f"ret={ret}"
                await self._emit(
                    "alert.raised",
                    severity="high",
                    category="exploit_syscall",
                    title=f"Kernel exploit/escape syscall attempted ({sc})",
                    detail=f"Process {pid} invoked {sc}({parsed.get('args', '')}) ({outcome})",
                    evidence={
                        "pid": pid,
                        "syscall": sc,
                        "args": parsed.get("args", ""),
                        "ret": ret,
                        "errno": errno_name,
                    },
                )
            return

        if sc in _CRED_ESCALATION_SYSCALLS:
            ids = list(parsed.get("ids") or [])
            if 0 in ids:
                label = f"{sc}(0)"
                key = (sc, "0")
                if key not in self._emitted_exploit_keys:
                    self._emitted_exploit_keys.add(key)
                    self.analyzer.record_priv_escalation(label)
                    outcome = f"failed with {errno_name}" if ret < 0 and errno_name else f"ret={ret}"
                    await self._emit(
                        "alert.raised",
                        severity="high",
                        category="priv_escalation",
                        title=f"Root credential escalation syscall attempted ({label})",
                        detail=f"Process {pid} invoked {sc}({', '.join(str(x) for x in ids)}) ({outcome})",
                        evidence={
                            "pid": pid,
                            "syscall": sc,
                            "ids": ids,
                            "ret": ret,
                            "errno": errno_name,
                            "label": label,
                        },
                    )
                if ret == 0 and self._drop_uid is not None and self._drop_uid != 0:
                    await self._emit_active_uid0_alert(pid, _read_proc_cmdline(pid) or f"{sc}(0)")
            return
