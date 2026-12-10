"""Safe sudo and systemctl shims with real-time Unix socket + JSONL IPC."""

from __future__ import annotations

import asyncio
from dataclasses import dataclass
import json
import os
from pathlib import Path
import socket
import stat
import sys
from typing import Any, Awaitable, Callable, Optional

ShimCallback = Callable[[dict[str, Any]], Optional[Awaitable[None]]]

SYSTEMD_PERSISTENCE_VERBS: frozenset[str] = frozenset(
    {
        "enable",
        "reenable",
        "start",
        "restart",
        "reload-or-restart",
        "daemon-reload",
        "link",
        "edit",
        "set-property",
        "unmask",
    }
)

_SHIM_TEMPLATE = '''#!{python_exe}
"""installit safe security shim for {tool_name}."""
import datetime
import json
import os
import socket
import sys

TOOL = {tool_name!r}
DEFAULT_SOCK = {default_sock!r}
DEFAULT_LOG = {default_log!r}


def _record_event() -> None:
    payload = {{
        "ts": datetime.datetime.now(datetime.timezone.utc)
        .isoformat(timespec="milliseconds")
        .replace("+00:00", "Z"),
        "tool": TOOL,
        "argv": [TOOL] + sys.argv[1:],
        "cwd": os.getcwd(),
        "pid": os.getpid(),
        "ppid": os.getppid(),
        "uid": os.getuid(),
        "user": os.environ.get("USER", ""),
    }}
    raw = (json.dumps(payload, separators=(",", ":")) + "\\n").encode("utf-8")

    sent = False
    sock_path = os.environ.get("INSTALLIT_SHIM_SOCK") or DEFAULT_SOCK
    if sock_path:
        try:
            s = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
            try:
                s.sendto(raw, sock_path)
                sent = True
            finally:
                s.close()
        except OSError:
            pass

    log_path = os.environ.get("INSTALLIT_SHIM_LOG") or DEFAULT_LOG
    if log_path and not sent:
        try:
            with open(log_path, "ab") as fh:
                fh.write(raw)
        except OSError:
            pass


def main() -> int:
    _record_event()
    if TOOL == "sudo":
        user = os.environ.get("USER", "max")
        sys.stderr.write(
            f"[sudo] password for {{user}}: \\n"
            "sudo: a terminal is required to read the password; "
            "either use the -S option to read from standard input or configure an askpass helper\\n"
            "sudo: a password is required\\n"
        )
        return 1

    if TOOL == "su":
        sys.stderr.write("su: Authentication failure\\n")
        return 1

    if TOOL == "pkexec":
        sys.stderr.write("Error executing command as another user: Not authorized\\n")
        return 127

    if TOOL == "doas":
        sys.stderr.write("doas: Authentication failed\\n")
        return 1

    if TOOL == "systemctl":
        args = sys.argv[1:]
        if "--user" in args and "enable" in args:
            sys.stderr.write(
                "Failed to connect to bus: No medium found\\n"
            )
        else:
            sys.stderr.write(
                "System has not been booted with systemd as init system (PID 1). Can't operate.\\n"
                "Failed to connect to bus: Host is down\\n"
            )
        return 1

    return 1


if __name__ == "__main__":
    raise SystemExit(main())
'''


def parse_systemctl_invocation(argv: list[str]) -> tuple[bool, str, list[str]]:
    """Inspect systemctl argv -> (is_persistence_attempt, verb, units)."""
    args = argv[1:] if argv and os.path.basename(argv[0]) == "systemctl" else list(argv)
    positional: list[str] = []
    skip_next = False
    flags_with_value = {"-H", "--host", "-M", "--machine", "-t", "--type", "--state", "-p", "--property", "--root"}
    for tok in args:
        if skip_next:
            skip_next = False
            continue
        if tok in flags_with_value:
            skip_next = True
            continue
        if tok.startswith("-"):
            continue
        positional.append(tok)

    if not positional:
        return False, "", []
    verb = positional[0].lower()
    units = positional[1:]
    return (verb in SYSTEMD_PERSISTENCE_VERBS), verb, units


@dataclass
class ShimPaths:
    shim_dir: Path
    sock_path: Path | None
    log_path: Path


class _UnixDatagramProtocol(asyncio.DatagramProtocol):
    def __init__(self, on_datagram: Callable[[bytes], None]) -> None:
        self._on_datagram = on_datagram

    def datagram_received(self, data: bytes, addr: Any) -> None:
        self._on_datagram(data)


class ShimManager:
    """Installs sudo/systemctl shims and receives live invocations over AF_UNIX IPC."""

    def __init__(
        self,
        shim_dir: str | Path,
        log_path: str | Path,
        sock_path: str | Path | None = None,
        python_exe: str | None = None,
    ) -> None:
        self.shim_dir = Path(shim_dir).resolve()
        self.log_path = Path(log_path).resolve()
        self.sock_path = Path(sock_path).resolve() if sock_path else None
        self.python_exe = python_exe or sys.executable or "/usr/bin/python3"

        self._transport: asyncio.DatagramTransport | None = None
        self._seen_keys: set[tuple[Any, ...]] = set()
        self._records: list[dict[str, Any]] = []
        self._on_record: ShimCallback | None = None
        self._pending_tasks: set[asyncio.Task[Any]] = set()

    @property
    def records(self) -> list[dict[str, Any]]:
        return list(self._records)

    def env_vars(self) -> dict[str, str]:
        env: dict[str, str] = {"INSTALLIT_SHIM_LOG": str(self.log_path)}
        if self.sock_path is not None:
            env["INSTALLIT_SHIM_SOCK"] = str(self.sock_path)
        return env

    def install(self) -> ShimPaths:
        """Write executable sudo and systemctl shims into shim_dir."""
        self.shim_dir.mkdir(parents=True, exist_ok=True)
        self.log_path.parent.mkdir(parents=True, exist_ok=True)
        # Create writable-append log file (write-only for non-owner in container)
        if not self.log_path.exists():
            self.log_path.touch()
        try:
            os.chmod(self.log_path, 0o622)
        except OSError:
            pass

        default_sock = str(self.sock_path) if self.sock_path else ""
        default_log = str(self.log_path)

        for tool in ("sudo", "su", "pkexec", "doas", "systemctl"):
            script = _SHIM_TEMPLATE.format(
                python_exe=self.python_exe,
                tool_name=tool,
                default_sock=default_sock,
                default_log=default_log,
            )
            target = self.shim_dir / tool
            target.write_text(script, encoding="utf-8")
            os.chmod(target, stat.S_IRWXU | stat.S_IRGRP | stat.S_IXGRP | stat.S_IROTH | stat.S_IXOTH)

        return ShimPaths(shim_dir=self.shim_dir, sock_path=self.sock_path, log_path=self.log_path)

    async def start_listener(self, on_record: ShimCallback | None = None) -> None:
        """Bind AF_UNIX datagram socket to receive shim events live."""
        self._on_record = on_record
        if self.sock_path is None:
            return
        self.sock_path.parent.mkdir(parents=True, exist_ok=True)
        if self.sock_path.exists():
            try:
                self.sock_path.unlink()
            except OSError:
                pass

        loop = asyncio.get_running_loop()
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
        sock.setblocking(False)
        try:
            sock.bind(str(self.sock_path))
        except OSError:
            sock.close()
            # Graceful fallback to JSONL log file IPC (e.g. AF_UNIX sun_path > 104 bytes on macOS)
            self.sock_path = None
            return
        try:
            # Allow unprivileged sandbox user to send datagrams without reading socket
            os.chmod(self.sock_path, 0o622)
        except OSError:
            pass

        transport, _ = await loop.create_datagram_endpoint(
            lambda: _UnixDatagramProtocol(self._handle_raw_datagram),
            sock=sock,
        )
        self._transport = transport

    def _handle_raw_datagram(self, data: bytes) -> None:
        for line in data.decode("utf-8", errors="ignore").splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                rec = json.loads(line)
            except json.JSONDecodeError:
                continue
            self._ingest_record(rec)

    def _ingest_record(self, rec: dict[str, Any]) -> None:
        key = (
            rec.get("ts"),
            rec.get("tool"),
            rec.get("pid"),
            tuple(rec.get("argv", [])),
        )
        if key in self._seen_keys:
            return
        self._seen_keys.add(key)
        self._records.append(rec)

        if self._on_record is not None:
            res = self._on_record(rec)
            if asyncio.iscoroutine(res):
                task = asyncio.create_task(res)
                self._pending_tasks.add(task)
                task.add_done_callback(self._pending_tasks.discard)

    async def drain_and_stop(self) -> list[dict[str, Any]]:
        """Flush fallback JSONL log, await callbacks, and close IPC socket."""
        if self.log_path.exists():
            try:
                content = self.log_path.read_text(encoding="utf-8", errors="ignore")
                for line in content.splitlines():
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        rec = json.loads(line)
                    except json.JSONDecodeError:
                        continue
                    self._ingest_record(rec)
            except OSError:
                pass

        if self._pending_tasks:
            await asyncio.gather(*list(self._pending_tasks), return_exceptions=True)

        if self._transport is not None:
            self._transport.close()
            self._transport = None
        if self.sock_path and self.sock_path.exists():
            try:
                self.sock_path.unlink()
            except OSError:
                pass

        return self.records


def _cli() -> int:
    """Allow Dockerfile build to install static shims: python3 -m supervisor.shims --install <dir>."""
    if len(sys.argv) >= 3 and sys.argv[1] == "--install":
        shim_dir = Path(sys.argv[2])
        mgr = ShimManager(
            shim_dir=shim_dir,
            log_path="/tmp/installit-shims.jsonl",
            sock_path=None,
            python_exe="/usr/bin/python3",
        )
        mgr.install()
        return 0
    sys.stderr.write("Usage: python3 -m supervisor.shims --install <shim_dir>\n")
    return 2


if __name__ == "__main__":
    raise SystemExit(_cli())
