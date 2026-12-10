"""PTY-backed sandbox execution engine with live strace parsing and fallback tracing."""

from __future__ import annotations

import asyncio
from dataclasses import dataclass, field
import errno
import fcntl
import os
from pathlib import Path
import platform
import pty
import pwd
import re
import secrets
import shutil
import signal
import stat
import struct
import subprocess
import tempfile
import termios
import time
from typing import Any, Awaitable, Callable, Literal

from supervisor.analyzer import BehaviorAnalyzer
from supervisor.events import EventFactory, RunLimits, VMInfo, generate_run_id
from supervisor.honeypot import HoneypotManager
from supervisor.overlay import FilesystemDiffManager
from supervisor.proxy import EgressProxyServer, ProxyConfig
from supervisor.shims import ShimManager, parse_systemctl_invocation

EventEmitter = Callable[[str, dict[str, Any]], Awaitable[None] | None]

STRACE_SYSCALLS = (
    "execve,execveat,openat,openat2,connect,sendto,chmod,fchmodat,"
    "chown,setuid,ptrace,memfd_create,unlinkat,renameat,renameat2"
)

# Regexes for strace -f -qq output lines
_STRACE_LINE_RE = re.compile(
    r"^(?:\[pid\s+(\d+)\]|(\d+))\s+([a-zA-Z0-9_]+)\((.*)\)\s*=\s*(-?\d+|0x[0-9a-fA-F]+|\?)(.*)$"
)
_EXECVE_RE = re.compile(r'^"((?:[^"\\]|\\.)*)",\s*\[(.*?)\]')
_OPENAT_RE = re.compile(r'^[^,]+,\s*"((?:[^"\\]|\\.)*)",\s*([^,)]+)')
_CHMOD_RE = re.compile(r'^"((?:[^"\\]|\\.)*)"')
_UNLINKAT_RE = re.compile(r'^[^,]+,\s*"((?:[^"\\]|\\.)*)"')
_QUOTED_STR_RE = re.compile(r'"((?:[^"\\]|\\.)*)"')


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
    try:
        ret = int(ret_raw, 0) if ret_raw != "?" else -1
    except ValueError:
        ret = -1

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
            return {
                "syscall": syscall,
                "pid": pid,
                "ret": ret,
                "path": _unescape_c_str(cm.group(1)),
                "op": "chmod",
            }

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

    return {"syscall": syscall, "pid": pid, "ret": ret}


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


@dataclass(slots=True)
class RunConfig:
    mode: Literal["command", "script"] = "command"
    command: str = ""
    script: str = ""
    timeout_sec: int = 90
    egress_rps: float = 5.0
    max_egress_bytes: int = 52_428_800
    allow_pnpm_scripts: bool = False
    prefer_overlayfs: bool = True
    prefer_strace: bool = True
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
        self._seen_proc_pids: set[int] = set()
        self._syscalls_captured: int = 0
        self._emit_lock = asyncio.Lock()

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
        tmp_dir = workspace / "tmp"
        sup_dir = workspace / "supervisor"
        home_dir.mkdir(parents=True, exist_ok=True)
        shim_dir.mkdir(parents=True, exist_ok=True)
        tmp_dir.mkdir(parents=True, exist_ok=True)
        sup_dir.mkdir(parents=True, exist_ok=True)
        os.chmod(workspace, 0o755)
        os.chmod(sup_dir, 0o755)
        os.chmod(shim_dir, 0o755)
        os.chmod(tmp_dir, 0o1777)

        # Resolve optional unprivileged target user (when supervisor runs as root in container)
        drop_pw: pwd.struct_passwd | None = None
        if self.config.drop_privileges_user and os.geteuid() == 0:
            try:
                drop_pw = pwd.getpwnam(self.config.drop_privileges_user)
            except KeyError:
                drop_pw = None

        honeypot = HoneypotManager(home_dir=home_dir, run_id=self.run_id)
        honeypot.populate()

        if drop_pw is not None:
            self._chown_recursive(home_dir, drop_pw.pw_uid, drop_pw.pw_gid)

        # Configure filesystem diff manager (after honeypot baseline is planted!)
        watch_roots: list[str | Path] = [home_dir]
        for extra in self.config.extra_watch_roots:
            if os.path.isdir(extra):
                watch_roots.append(extra)
        path_dirs: list[str | Path] = [home_dir / ".local" / "bin", "/usr/local/bin", "/usr/bin"]
        fs_mgr = FilesystemDiffManager(
            watch_roots=watch_roots,
            path_dirs=path_dirs,
            prefer_overlayfs=self.config.prefer_overlayfs,
            overlay_work_root=sup_dir,
            ignore_prefixes=[sup_dir, shim_dir],
        )
        overlay_mode = fs_mgr.setup()
        # Reset honeypot atimes after fs_mgr.setup() read them for baseline hashing
        honeypot.reset_baseline_atimes()
        effective_home = Path(fs_mgr.effective_roots.get(str(home_dir.resolve()), str(home_dir)))
        if drop_pw is not None and effective_home != home_dir:
            try:
                os.chown(effective_home, drop_pw.pw_uid, drop_pw.pw_gid)
            except OSError:
                pass

        # Install safe sudo/systemctl shims
        shim_mgr = ShimManager(
            shim_dir=shim_dir,
            log_path=sup_dir / "shims.jsonl",
            sock_path=sup_dir / "shims.sock",
        )
        shim_mgr.install()
        await shim_mgr.start_listener(on_record=self._handle_shim_record)

        # Start egress proxy
        proxy_cfg = ProxyConfig(
            egress_rps=self.config.egress_rps,
            max_egress_bytes=self.config.max_egress_bytes,
            allow_hosts=self.config.allow_proxy_hosts,
            allow_private_ips=self.config.allow_private_proxy_ips,
        )
        proxy = EgressProxyServer(
            honeypot=honeypot,
            on_event=self._handle_proxy_event,
            config=proxy_cfg,
        )
        await proxy.start()

        use_strace = self.config.prefer_strace and probe_strace_available()
        tracer_mode = "strace" if use_strace else "pty"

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

        # Build execution argv & environment
        bash_bin = shutil.which("bash") or "/bin/bash"
        if self.config.mode == "script":
            script_path = tmp_dir / "install_script.sh"
            script_path.write_text(self.config.script, encoding="utf-8")
            os.chmod(script_path, 0o755)
            inner_cmd = [bash_bin, str(script_path)]
        else:
            inner_cmd = [bash_bin, "-c", self.config.command]

        strace_log = sup_dir / "strace.log"
        strace_drops_privs = False
        if use_strace:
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
                str(strace_log),
            ]
            # When running as root, let strace drop privileges for the traced command via -u
            # so strace itself keeps root write access to sup_dir/strace.log and cannot be killed by the child.
            if drop_pw is not None and os.geteuid() == 0:
                exec_cmd.extend(["-u", drop_pw.pw_name])
                strace_drops_privs = True
            exec_cmd.extend(["--", *inner_cmd])
        else:
            exec_cmd = inner_cmd

        env = os.environ.copy()
        env.update(proxy.env_vars())
        env.update(shim_mgr.env_vars())
        env["HOME"] = str(effective_home)
        env["USER"] = drop_pw.pw_name if drop_pw else os.environ.get("USER", "max")
        env["LOGNAME"] = env["USER"]
        env["TMPDIR"] = str(tmp_dir)
        env["TERM"] = "xterm-256color"
        env["INSTALLIT_RUN_ID"] = self.run_id
        base_path = env.get("PATH", "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin")
        env["PATH"] = f"{shim_dir}:{effective_home / '.local' / 'bin'}:{base_path}"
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
            if drop_pw is not None and not strace_drops_privs:
                os.setgid(drop_pw.pw_gid)
                os.setuid(drop_pw.pw_uid)

        strace_task: asyncio.Task[None] | None = None
        proc_poll_task: asyncio.Task[None] | None = None
        pty_consumer_task: asyncio.Task[None] | None = None
        stop_watchers = asyncio.Event()

        try:
            proc = subprocess.Popen(
                exec_cmd,
                stdin=slave_fd if using_pty else subprocess.DEVNULL,
                stdout=slave_fd,
                stderr=slave_fd,
                cwd=str(effective_home),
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
                while True:
                    chunk = await pty_queue.get()
                    if chunk is None:
                        break
                    text = chunk.decode("utf-8", errors="replace")
                    await self._emit(
                        "terminal.chunk",
                        stream=terminal_stream_name,
                        pid=child_pid,
                        data=text,
                    )

            async def _tail_strace() -> None:
                pos = 0
                buf = ""
                while not stop_watchers.is_set() or (strace_log.exists() and strace_log.stat().st_size > pos):
                    if strace_log.exists():
                        try:
                            with strace_log.open("r", encoding="utf-8", errors="replace") as fh:
                                fh.seek(pos)
                                chunk = fh.read()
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
                                await self._process_strace_line(ln, honeypot, str(effective_home))
                    if stop_watchers.is_set():
                        break
                    await asyncio.sleep(0.025)
                if buf.strip():
                    await self._process_strace_line(buf, honeypot, str(effective_home))

            async def _poll_proc() -> None:
                while not stop_watchers.is_set():
                    for pinfo in _find_session_processes(child_pgid, exclude_pids={os.getpid()}):
                        pid = pinfo["pid"]
                        if pid not in self._seen_proc_pids:
                            self._seen_proc_pids.add(pid)
                            cmd_parts = pinfo["cmd"].split() if pinfo["cmd"] else []
                            if cmd_parts:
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
            if use_strace:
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

            # Stop watchers & drain remaining PTY/strace output
            stop_watchers.set()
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

            for t in (pty_consumer_task, strace_task, proc_poll_task):
                if t is not None:
                    try:
                        await asyncio.wait_for(t, timeout=3.0)
                    except Exception:
                        t.cancel()

            # Drain shim records
            await shim_mgr.drain_and_stop()

            # Fallback atime-based honeypot read detection (guarantees detection even without strace)
            for rec in honeypot.detect_atime_reads():
                if rec.path not in self._emitted_canary_reads:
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
            await proxy.stop()
            await shim_mgr.drain_and_stop()
            fs_mgr.cleanup()
            shutil.rmtree(workspace, ignore_errors=True)

    async def _process_strace_line(
        self, line: str, honeypot: HoneypotManager, default_cwd: str
    ) -> None:
        parsed = parse_strace_line(line)
        if parsed is None:
            return
        self._syscalls_captured += 1
        sc = parsed["syscall"]
        pid = int(parsed["pid"])

        if sc in ("execve", "execveat") and parsed.get("ret") == 0 and "binary" in parsed:
            await self._emit(
                "process.exec",
                pid=pid,
                ppid=0,
                uid=os.getuid(),
                binary=str(parsed["binary"]),
                argv=list(parsed.get("argv") or []),
                cwd=default_cwd,
            )
        elif sc in ("openat", "openat2") and parsed.get("ret", -1) >= 0 and "path" in parsed:
            await self._handle_file_access_event(
                pid=pid,
                op=parsed.get("op", "read"),
                path=str(parsed["path"]),
                honeypot=honeypot,
            )
        elif sc == "memfd_create" and parsed.get("ret", -1) >= 0:
            self.analyzer.record_memfd_create()
