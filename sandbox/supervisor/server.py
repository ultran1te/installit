"""Async HTTP/1.1 + SSE supervisor server for installit.mowalker.ai."""

from __future__ import annotations

import asyncio
from dataclasses import dataclass
import hmac
import json
import os
from pathlib import Path
import platform
import pwd
import shutil
import signal
import sys
import time
from typing import Any

from supervisor import __version__
from supervisor.events import EventFactory, format_sse
from supervisor.probes import (
    probe_ebpf_capabilities,
    probe_loop_overlay_available,
    probe_root_overlay_available,
    probe_system_resources,
)
from supervisor.tracer import RunConfig, SandboxRunner, _ensure_devpts_mounted, probe_strace_available


def probe_capabilities() -> dict[str, Any]:
    """Probe runtime kernel/container capabilities for /health reporting."""
    overlay_supported = False
    try:
        fs_txt = Path("/proc/filesystems").read_text(encoding="utf-8", errors="ignore")
        overlay_supported = ("overlay" in fs_txt) and (os.geteuid() == 0) and bool(shutil.which("mount"))
    except OSError:
        overlay_supported = False

    try:
        user_name = pwd.getpwuid(os.getuid()).pw_name
    except KeyError:
        user_name = str(os.getuid())

    ebpf_caps = probe_ebpf_capabilities()
    root_overlay = probe_root_overlay_available()
    loop_overlay = probe_loop_overlay_available()
    resources = probe_system_resources()

    return {
        "overlayfs": overlay_supported,
        "root_overlay": root_overlay,
        "loop_overlay": loop_overlay,
        "bpf_syscall": ebpf_caps["bpf_syscall"],
        "ebpf": ebpf_caps,
        "strace": probe_strace_available(),
        "pty": _ensure_devpts_mounted(),
        "nftables": shutil.which("nft") is not None,
        "cgroup_v2": Path("/sys/fs/cgroup/cgroup.controllers").exists(),
        "mem_total_mb": resources["mem_total_mb"],
        "mem_available_mb": resources["mem_available_mb"],
        "disk_free_mb": resources["disk_free_mb"],
        "tmp_free_mb": resources["tmp_free_mb"],
        "cpu_count": resources["cpu_count"],
        "user": user_name,
        "sandbox_user": os.environ.get("SANDBOX_USER", "max"),
        "python_version": platform.python_version(),
        "kernel": platform.release(),
    }


@dataclass
class ServerConfig:
    host: str | None = None
    port: int = 8080
    sandbox_token: str = ""
    sandbox_user: str | None = None
    single_run_exit: bool = False
    allow_proxy_hosts: set[str] | None = None
    allow_private_proxy_ips: bool = False
    prefer_overlayfs: bool = True
    prefer_root_overlayfs: bool = True
    prefer_ebpf: bool = True
    prefer_strace: bool = True
    keepalive_interval_sec: float = 15.0


HEALTH_PATHS = frozenset(
    {
        "/",
        "/health",
        "/healthz",
        "/ready",
        "/readyz",
        "/_health",
        "/_synteq/healthz",
        "/_synteq/health",
        "/_synteq/readyz",
    }
)


class SandboxHTTPServer:
    """Zero-dependency async HTTP/1.1 server supporting health probes and streaming SSE /run."""

    def __init__(self, config: ServerConfig | None = None) -> None:
        self.config = config or ServerConfig()
        self._server: asyncio.AbstractServer | None = None
        self._bound_port: int = self.config.port
        self._active_runs: int = 0
        self._capabilities: dict[str, Any] | None = None
        self._shutdown_event = asyncio.Event()

    @property
    def port(self) -> int:
        return self._bound_port

    async def start(self) -> int:
        self._capabilities = probe_capabilities()
        try:
            self._server = await asyncio.start_server(
                self._handle_connection,
                host=self.config.host,
                port=self.config.port,
            )
        except OSError:
            # Fallback to IPv4 wildcard if IPv6/dual-stack is disabled in the microVM
            self._server = await asyncio.start_server(
                self._handle_connection,
                host=self.config.host or "0.0.0.0",
                port=self.config.port,
            )
        sock = self._server.sockets[0]
        self._bound_port = int(sock.getsockname()[1])
        return self._bound_port

    async def stop(self) -> None:
        if self._server is not None:
            self._server.close()
            try:
                await self._server.wait_closed()
            except Exception:
                pass
            self._server = None
        self._shutdown_event.set()

    async def serve_forever(self) -> None:
        await self.start()
        listen_host = self.config.host or "0.0.0.0"
        sys.stderr.write(
            f"[installit-supervisor] listening on http://{listen_host}:{self._bound_port} "
            f"(version={__version__}, single_run_exit={self.config.single_run_exit})\n"
        )
        sys.stderr.flush()
        await self._shutdown_event.wait()
        await self.stop()

    async def _send_json(
        self,
        writer: asyncio.StreamWriter,
        status: int,
        reason: str,
        payload: dict[str, Any],
        *,
        head_only: bool = False,
    ) -> None:
        raw = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        headers = (
            f"HTTP/1.1 {status} {reason}\r\n"
            "Content-Type: application/json; charset=utf-8\r\n"
            f"Content-Length: {len(raw)}\r\n"
            "Cache-Control: no-store\r\n"
            "Connection: close\r\n\r\n"
        ).encode("ascii")
        writer.write(headers if head_only else headers + raw)
        await writer.drain()

    async def _read_request(
        self, reader: asyncio.StreamReader
    ) -> tuple[str, str, dict[str, str], bytes] | None:
        try:
            line_b = await asyncio.wait_for(reader.readline(), timeout=30.0)
        except asyncio.TimeoutError:
            return None
        if not line_b:
            return None
        req_line = line_b.decode("latin-1").strip()
        parts = req_line.split()
        if len(parts) < 2:
            return None
        method = parts[0].upper()
        raw_target = parts[1]
        path = raw_target.split("?", 1)[0]

        headers: dict[str, str] = {}
        while True:
            hl = await asyncio.wait_for(reader.readline(), timeout=30.0)
            if not hl or hl in (b"\r\n", b"\n"):
                break
            decoded = hl.decode("latin-1").rstrip("\r\n")
            if ":" in decoded:
                k, v = decoded.split(":", 1)
                headers[k.strip().lower()] = v.strip()
            if len(headers) > 200:
                break

        body = b""
        if "chunked" in headers.get("transfer-encoding", "").lower():
            buf = bytearray()
            while True:
                sz_line = await asyncio.wait_for(reader.readline(), timeout=30.0)
                if not sz_line:
                    break
                sz = int(sz_line.split(b";", 1)[0].strip(), 16)
                if sz == 0:
                    await reader.readline()
                    break
                if len(buf) + sz > 2_097_152:
                    raise ValueError("Request body exceeds 2 MiB limit")
                buf.extend(await asyncio.wait_for(reader.readexactly(sz), timeout=30.0))
                await reader.readline()
            body = bytes(buf)
        elif "content-length" in headers:
            cl = int(headers["content-length"])
            if cl > 2_097_152:
                raise ValueError("Request body exceeds 2 MiB limit")
            if cl > 0:
                body = await asyncio.wait_for(reader.readexactly(cl), timeout=30.0)

        return method, path, headers, body

    async def _handle_connection(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        try:
            req = await self._read_request(reader)
            if req is None:
                return
            method, path, headers, body = req

            if method in ("GET", "HEAD") and path in HEALTH_PATHS:
                caps = self._capabilities or probe_capabilities()
                sys.stderr.write(f"[installit-supervisor] {method} {path} -> 200\n")
                sys.stderr.flush()
                await self._send_json(
                    writer,
                    200,
                    "OK",
                    {
                        "status": "ok",
                        "service": "installit-sandbox",
                        "version": __version__,
                        "active_runs": self._active_runs,
                        "single_run_exit": self.config.single_run_exit,
                        "capabilities": caps,
                    },
                    head_only=(method == "HEAD"),
                )
                return

            if method == "POST" and path in ("/run", "/"):
                sys.stderr.write(f"[installit-supervisor] {method} {path} -> stream\n")
                sys.stderr.flush()
                await self._handle_run(headers, body, writer)
                return

            if method == "OPTIONS":
                writer.write(
                    b"HTTP/1.1 204 No Content\r\n"
                    b"Allow: GET, HEAD, POST, OPTIONS\r\n"
                    b"Connection: close\r\n\r\n"
                )
                await writer.drain()
                return

            sys.stderr.write(f"[installit-supervisor] {method} {path} -> 404\n")
            sys.stderr.flush()
            await self._send_json(writer, 404, "Not Found", {"error": f"Unknown route {method} {path}"})
        except ValueError as exc:
            try:
                await self._send_json(writer, 400, "Bad Request", {"error": str(exc)})
            except Exception:
                pass
        except (ConnectionResetError, BrokenPipeError, asyncio.CancelledError):
            pass
        except Exception as exc:
            try:
                await self._send_json(writer, 500, "Internal Server Error", {"error": str(exc)})
            except Exception:
                pass
        finally:
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:
                pass

    def _validate_run_request(self, body: bytes) -> RunConfig:
        try:
            data = json.loads(body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ValueError(f"Invalid JSON body: {exc}") from exc

        if not isinstance(data, dict):
            raise ValueError("JSON body must be an object")

        mode = str(data.get("mode", "command")).strip()
        if mode not in ("command", "script"):
            raise ValueError("mode must be 'command' or 'script'")

        command = str(data.get("command") or "")
        script = str(data.get("script") or "")

        if mode == "command":
            if not command.strip():
                raise ValueError("'command' is required when mode is 'command'")
            if len(command) > 65_536:
                raise ValueError("'command' exceeds maximum length of 64 KiB")
        else:
            if not script.strip():
                raise ValueError("'script' is required when mode is 'script'")
            if len(script) > 1_048_576:
                raise ValueError("'script' exceeds maximum length of 1 MiB")

        try:
            timeout_sec = int(float(data.get("timeout_sec", 90)))
        except (TypeError, ValueError) as exc:
            raise ValueError("timeout_sec must be numeric") from exc
        timeout_sec = max(1, min(300, timeout_sec))

        try:
            egress_rps = float(data.get("egress_rps", 5.0))
        except (TypeError, ValueError) as exc:
            raise ValueError("egress_rps must be numeric") from exc
        egress_rps = max(0.5, min(100.0, egress_rps))

        try:
            max_egress_bytes = int(data.get("max_egress_bytes", 52_428_800))
        except (TypeError, ValueError) as exc:
            raise ValueError("max_egress_bytes must be an integer") from exc
        max_egress_bytes = max(1024, min(524_288_000, max_egress_bytes))

        allow_pnpm_scripts = bool(data.get("allow_pnpm_scripts", False))

        return RunConfig(
            mode=mode,  # type: ignore[arg-type]
            command=command,
            script=script,
            timeout_sec=timeout_sec,
            egress_rps=egress_rps,
            max_egress_bytes=max_egress_bytes,
            allow_pnpm_scripts=allow_pnpm_scripts,
            prefer_overlayfs=self.config.prefer_overlayfs,
            prefer_root_overlayfs=self.config.prefer_root_overlayfs,
            prefer_ebpf=self.config.prefer_ebpf,
            prefer_strace=self.config.prefer_strace,
            allow_proxy_hosts=self.config.allow_proxy_hosts,
            allow_private_proxy_ips=self.config.allow_private_proxy_ips,
            drop_privileges_user=self.config.sandbox_user,
        )

    async def _handle_run(
        self, headers: dict[str, str], body: bytes, writer: asyncio.StreamWriter
    ) -> None:
        if self.config.sandbox_token:
            provided = headers.get("x-sandbox-token", "")
            if not hmac.compare_digest(provided, self.config.sandbox_token):
                await self._send_json(
                    writer,
                    401,
                    "Unauthorized",
                    {"error": "Missing or invalid X-Sandbox-Token"},
                )
                return

        try:
            run_cfg = self._validate_run_request(body)
        except ValueError as exc:
            await self._send_json(writer, 400, "Bad Request", {"error": str(exc)})
            return

        # Write SSE response headers immediately
        sse_headers = (
            "HTTP/1.1 200 OK\r\n"
            "Content-Type: text/event-stream; charset=utf-8\r\n"
            "Cache-Control: no-cache\r\n"
            "X-Accel-Buffering: no\r\n"
            "Connection: close\r\n\r\n"
        ).encode("ascii")
        writer.write(sse_headers)
        await writer.drain()

        client_disconnected = False
        write_lock = asyncio.Lock()
        last_write_ts = time.monotonic()

        async def _send_sse(event_type: str, payload: dict[str, Any]) -> None:
            nonlocal client_disconnected, last_write_ts
            if client_disconnected:
                return
            frame = format_sse(event_type, payload).encode("utf-8")
            async with write_lock:
                if client_disconnected:
                    return
                try:
                    writer.write(frame)
                    await writer.drain()
                    last_write_ts = time.monotonic()
                except (ConnectionResetError, BrokenPipeError, OSError):
                    client_disconnected = True

        async def _keepalive_loop() -> None:
            nonlocal client_disconnected, last_write_ts
            interval = float(self.config.keepalive_interval_sec)
            if interval <= 0:
                return
            while not client_disconnected:
                elapsed = time.monotonic() - last_write_ts
                sleep_for = max(0.05, interval - elapsed)
                await asyncio.sleep(sleep_for)
                if client_disconnected:
                    break
                if time.monotonic() - last_write_ts < interval:
                    continue
                async with write_lock:
                    if client_disconnected:
                        break
                    try:
                        writer.write(b": keepalive\n\n")
                        await writer.drain()
                        last_write_ts = time.monotonic()
                    except (ConnectionResetError, BrokenPipeError, OSError):
                        client_disconnected = True
                        break

        self._active_runs += 1
        keepalive_task: asyncio.Task[None] | None = None
        if self.config.keepalive_interval_sec > 0:
            keepalive_task = asyncio.create_task(_keepalive_loop())
        runner = SandboxRunner(config=run_cfg, on_event=_send_sse)
        try:
            await runner.run()
        except Exception as exc:
            err_factory = runner.events if runner.events.seq > 0 else EventFactory()
            etype, err_payload = err_factory.make(
                "run.error",
                message=f"Supervisor error: {exc}",
                recoverable=False,
            )
            await _send_sse(etype, err_payload)
        finally:
            if keepalive_task is not None:
                keepalive_task.cancel()
                try:
                    await keepalive_task
                except (asyncio.CancelledError, Exception):
                    pass
            self._active_runs = max(0, self._active_runs - 1)
            if self.config.single_run_exit:
                loop = asyncio.get_running_loop()
                loop.call_later(0.25, self._shutdown_event.set)


def _load_config_from_env() -> ServerConfig:
    single_run = os.environ.get("SINGLE_RUN_EXIT", "0").strip().lower() in {"1", "true", "yes"}
    sandbox_user = os.environ.get("SANDBOX_USER") or ("max" if os.geteuid() == 0 else None)
    raw_host = os.environ.get("HOST", "").strip()
    raw_port = os.environ.get("PORT", "").strip() or "8080"
    return ServerConfig(
        host=raw_host or None,
        port=int(raw_port),
        sandbox_token=os.environ.get("SANDBOX_TOKEN", ""),
        sandbox_user=sandbox_user,
        single_run_exit=single_run,
    )


def main() -> int:
    cfg = _load_config_from_env()
    server = SandboxHTTPServer(cfg)

    async def _run() -> None:
        loop = asyncio.get_running_loop()
        for sig in (signal.SIGTERM, signal.SIGINT):
            try:
                loop.add_signal_handler(sig, lambda: asyncio.create_task(server.stop()))
            except NotImplementedError:
                pass
        await server.serve_forever()

    try:
        asyncio.run(_run())
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
