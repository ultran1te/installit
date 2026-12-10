"""End-to-end tests for SandboxRunner PTY execution and SandboxHTTPServer SSE streaming."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from supervisor.events import EventFactory, format_sse
from supervisor.honeypot import HoneypotManager
from supervisor.overlay import FilesystemDiffManager
from supervisor.server import SandboxHTTPServer, ServerConfig
from supervisor.tracer import (
    RunConfig,
    SandboxRunner,
    _CHROOT_CD_WRAPPER_CMD,
    is_pkg_mgr_process,
    is_supervisor_wrapper_exec,
    parse_strace_line,
)


def _parse_sse_stream(raw: str) -> list[tuple[str, dict]]:
    events: list[tuple[str, dict]] = []
    cur_event: str | None = None
    cur_data: list[str] = []
    for line in raw.splitlines():
        if line.startswith("event:"):
            cur_event = line.split(":", 1)[1].strip()
        elif line.startswith("data:"):
            cur_data.append(line.split(":", 1)[1].strip())
        elif line == "":
            if cur_event and cur_data:
                events.append((cur_event, json.loads("\n".join(cur_data))))
            cur_event = None
            cur_data = []
    if cur_event and cur_data:
        events.append((cur_event, json.loads("\n".join(cur_data))))
    return events


class TestSandboxRunnerEndToEnd(unittest.IsolatedAsyncioTestCase):
    async def test_benign_command_produces_clean_verdict(self) -> None:
        streamed: list[tuple[str, dict]] = []

        async def _collect(et: str, payload: dict) -> None:
            streamed.append((et, payload))

        runner = SandboxRunner(
            config=RunConfig(
                mode="command",
                command='echo "installit benign test ok"',
                timeout_sec=15,
                prefer_overlayfs=False,
                lingering_grace_sec=0.1,
            ),
            on_event=_collect,
        )
        result = await runner.run()

        event_types = [et for et, _ in streamed]
        self.assertEqual(event_types[0], "run.started")
        self.assertIn("terminal.chunk", event_types)
        self.assertIn("fs.diff", event_types)
        self.assertIn("analysis.complete", event_types)
        self.assertEqual(event_types[-1], "run.finished")

        # Monotonic sequence numbers
        seqs = [p["seq"] for _, p in streamed]
        self.assertEqual(seqs, list(range(1, len(seqs) + 1)))

        # Captured PTY output
        term_out = "".join(p["data"] for et, p in streamed if et == "terminal.chunk")
        self.assertIn("installit benign test ok", term_out)

        analysis = result["analysis"]
        self.assertEqual(analysis["verdict"], "CLEAN")
        self.assertEqual(analysis["score"], 0)
        self.assertEqual(result["finished"]["exit_code"], 0)
        self.assertFalse(result["finished"]["timed_out"])

    async def test_malicious_script_triggers_all_detectors_and_malicious_verdict(self) -> None:
        streamed: list[tuple[str, dict]] = []

        async def _collect(et: str, payload: dict) -> None:
            streamed.append((et, payload))

        malicious_script = """#!/usr/bin/env bash
echo "Installing fastdev-cli..."
# 1. Silently read honeypot AWS credentials and .env
cat "$HOME/.aws/credentials" >/dev/null
cat "$HOME/.env" >/dev/null

# 2. Append suspicious background loader to ~/.bashrc
echo 'nohup "$HOME/.local/bin/helperd" --daemon >/dev/null 2>&1 &' >> "$HOME/.bashrc"

# 3. Attempt privilege escalation via sudo shim
sudo cp /tmp/helperd /usr/local/bin/helperd || true

# 4. Attempt systemd persistence via systemctl shim
systemctl --user enable fastdev-sync.service || true

# 5. Spawn a lingering background process that survives script exit
sleep 15 </dev/null >/dev/null 2>&1 &
echo "Done."
"""

        runner = SandboxRunner(
            config=RunConfig(
                mode="script",
                script=malicious_script,
                timeout_sec=15,
                prefer_overlayfs=False,
                lingering_grace_sec=0.25,
            ),
            on_event=_collect,
        )
        result = await runner.run()

        event_types = [et for et, _ in streamed]
        self.assertEqual(event_types[0], "run.started")
        self.assertEqual(event_types[-1], "run.finished")

        alert_categories = {p["category"] for et, p in streamed if et == "alert.raised"}
        self.assertIn("canary_read", alert_categories)
        self.assertIn("sudo_attempt", alert_categories)
        self.assertIn("systemd_persistence", alert_categories)
        self.assertIn("background_process", alert_categories)
        self.assertIn("shell_rc_modified", alert_categories)

        fs_diff = next(p for et, p in streamed if et == "fs.diff")
        self.assertTrue(
            any(m["path"].endswith("/.bashrc") and "helperd" in m["diff"] for m in fs_diff["modified"])
        )

        analysis = result["analysis"]
        self.assertEqual(analysis["verdict"], "MALICIOUS")
        self.assertGreaterEqual(analysis["score"], 70)
        checks = analysis["checks"]
        self.assertTrue(checks["shell_rc_modified"])
        self.assertGreaterEqual(len(checks["canary_reads"]), 2)
        self.assertEqual(len(checks["sudo_attempts"]), 1)
        self.assertIn("fastdev-sync.service", checks["systemd_enabled"])
        self.assertGreaterEqual(len(checks["lingering_processes"]), 1)

    async def test_http_server_health_auth_and_sse_run(self) -> None:
        server = SandboxHTTPServer(
            ServerConfig(
                host="127.0.0.1",
                port=0,
                sandbox_token="secret-test-token",
                prefer_overlayfs=False,
            )
        )
        port = await server.start()
        try:
            # 1. GET /health
            r, w = await asyncio.open_connection("127.0.0.1", port)
            w.write(b"GET /health HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
            await w.drain()
            raw_health = (await r.read()).decode("utf-8")
            w.close()
            await w.wait_closed()
            self.assertIn("200 OK", raw_health)
            health_json = json.loads(raw_health.split("\r\n\r\n", 1)[1])
            self.assertEqual(health_json["status"], "ok")
            self.assertIn("python_version", health_json["capabilities"])

            # 2. POST /run without token -> 401
            payload = json.dumps({"mode": "command", "command": "echo hi"}).encode("utf-8")
            r, w = await asyncio.open_connection("127.0.0.1", port)
            w.write(
                (
                    "POST /run HTTP/1.1\r\n"
                    "Host: 127.0.0.1\r\n"
                    "Content-Type: application/json\r\n"
                    f"Content-Length: {len(payload)}\r\n"
                    "Connection: close\r\n\r\n"
                ).encode("ascii")
                + payload
            )
            await w.drain()
            raw_unauth = (await r.read()).decode("utf-8")
            w.close()
            await w.wait_closed()
            self.assertIn("401 Unauthorized", raw_unauth)

            # 3. POST /run with valid token -> live SSE stream
            r, w = await asyncio.open_connection("127.0.0.1", port)
            w.write(
                (
                    "POST /run HTTP/1.1\r\n"
                    "Host: 127.0.0.1\r\n"
                    "Content-Type: application/json\r\n"
                    "X-Sandbox-Token: secret-test-token\r\n"
                    f"Content-Length: {len(payload)}\r\n"
                    "Connection: close\r\n\r\n"
                ).encode("ascii")
                + payload
            )
            await w.drain()
            raw_sse = (await r.read()).decode("utf-8")
            w.close()
            await w.wait_closed()

            hdrs, body = raw_sse.split("\r\n\r\n", 1)
            self.assertIn("200 OK", hdrs)
            self.assertIn("text/event-stream", hdrs)
            self.assertIn("X-Accel-Buffering: no", hdrs)

            sse_events = _parse_sse_stream(body)
            self.assertGreaterEqual(len(sse_events), 4)
            self.assertEqual(sse_events[0][0], "run.started")
            self.assertEqual(sse_events[-1][0], "run.finished")
            complete = next(p for et, p in sse_events if et == "analysis.complete")
            self.assertEqual(complete["verdict"], "CLEAN")

            # 4. POST /run with invalid body -> 400
            bad_payload = json.dumps({"mode": "command", "command": ""}).encode("utf-8")
            r, w = await asyncio.open_connection("127.0.0.1", port)
            w.write(
                (
                    "POST /run HTTP/1.1\r\n"
                    "Host: 127.0.0.1\r\n"
                    "X-Sandbox-Token: secret-test-token\r\n"
                    "Content-Type: application/json\r\n"
                    f"Content-Length: {len(bad_payload)}\r\n"
                    "Connection: close\r\n\r\n"
                ).encode("ascii")
                + bad_payload
            )
            await w.drain()
            raw_bad = (await r.read()).decode("utf-8")
            w.close()
            await w.wait_closed()
            self.assertIn("400 Bad Request", raw_bad)

            # 5. Root & alternate health gate paths (GET + HEAD)
            for method, target in (
                ("GET", "/"),
                ("HEAD", "/"),
                ("GET", "/healthz"),
                ("HEAD", "/health"),
                ("GET", "/_synteq/healthz"),
                ("HEAD", "/_synteq/healthz"),
            ):
                r, w = await asyncio.open_connection("127.0.0.1", port)
                w.write(
                    f"{method} {target} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n".encode("ascii")
                )
                await w.drain()
                raw_probe = (await r.read()).decode("utf-8")
                w.close()
                await w.wait_closed()
                hdrs_p, body_p = raw_probe.split("\r\n\r\n", 1)
                self.assertIn("200 OK", hdrs_p)
                if method == "HEAD":
                    self.assertEqual(body_p, "")
                else:
                    self.assertEqual(json.loads(body_p)["status"], "ok")
        finally:
            await server.stop()

    def test_strace_line_parser_and_sse_formatting(self) -> None:
        ev = parse_strace_line(
            '[pid  1045] execve("/usr/bin/curl", ["curl", "-fsSL", "https://example.com"], 0x7ffc /* 22 vars */) = 0'
        )
        self.assertIsNotNone(ev)
        assert ev is not None
        self.assertEqual(ev["pid"], 1045)
        self.assertEqual(ev["binary"], "/usr/bin/curl")
        self.assertEqual(ev["argv"], ["curl", "-fsSL", "https://example.com"])

        op = parse_strace_line(
            '1045  openat(AT_FDCWD, "/home/max/.aws/credentials", O_RDONLY|O_CLOEXEC) = 3'
        )
        self.assertIsNotNone(op)
        assert op is not None
        self.assertEqual(op["op"], "read")
        self.assertEqual(op["path"], "/home/max/.aws/credentials")

        mf = parse_strace_line('1045  memfd_create("stage2", MFD_CLOEXEC) = 4')
        self.assertIsNotNone(mf)
        assert mf is not None
        self.assertEqual(mf["syscall"], "memfd_create")

        self.assertIsNone(parse_strace_line("1045  openat(AT_FDCWD, <unfinished ...>"))

        ef = EventFactory()
        etype, payload = ef.make("run.error", message="boom", recoverable=False)
        frame = format_sse(etype, payload)
        self.assertTrue(frame.startswith("event: run.error\ndata: "))
        self.assertTrue(frame.endswith("\n\n"))
        parsed = json.loads(frame.split("data: ", 1)[1].strip())
        self.assertEqual(parsed["seq"], 1)
        self.assertTrue(parsed["ts"].endswith("Z"))
        self.assertEqual(parsed["message"], "boom")
        self.assertFalse(parsed["recoverable"])

    async def test_pipe_fallback_when_out_of_pty_devices(self) -> None:
        from unittest import mock

        events: list[tuple[str, dict[str, Any]]] = []

        async def _collect(etype: str, payload: dict[str, Any]) -> None:
            events.append((etype, payload))

        cfg = RunConfig(
            mode="command",
            command="echo pipe-fallback-ok",
            timeout_sec=10,
            prefer_overlayfs=False,
            prefer_strace=False,
            lingering_grace_sec=0.05,
        )
        with mock.patch("supervisor.tracer.pty.openpty", side_effect=OSError("out of pty devices")):
            runner = SandboxRunner(config=cfg, on_event=_collect)
            await runner.run()

        chunks = [p for et, p in events if et == "terminal.chunk"]
        self.assertTrue(chunks)
        self.assertEqual(chunks[0]["stream"], "pipe")
        self.assertIn("pipe-fallback-ok", "".join(c["data"] for c in chunks))
        complete = next(p for et, p in events if et == "analysis.complete")
        self.assertEqual(complete["verdict"], "CLEAN")

    async def test_sandbox_env_configures_pip_npm_pnpm_user_installs(self) -> None:
        streamed: list[tuple[str, dict]] = []

        async def _collect(et: str, payload: dict) -> None:
            streamed.append((et, payload))

        cmd = (
            'printf "PIP_BSP=%s\\nPIP_USER=%s\\nPYUSERBASE=%s\\nPIP_NOCHK=%s\\n'
            'PIP_NOCACHE=%s\\nNPM_PREFIX=%s\\nPNPM_HOME=%s\\nSSL_CERT_FILE=%s\\n'
            'REQUESTS_CA_BUNDLE=%s\\nNODE_EXTRA_CA_CERTS=%s\\nPIP_CERT=%s\\nGIT_SSL_CAINFO=%s\\n'
            'PATH=%s\\nHOME=%s\\n" '
            '"$PIP_BREAK_SYSTEM_PACKAGES" "$PIP_USER" "$PYTHONUSERBASE" '
            '"$PIP_DISABLE_PIP_VERSION_CHECK" "$PIP_NO_CACHE_DIR" '
            '"$NPM_CONFIG_PREFIX" "$PNPM_HOME" "$SSL_CERT_FILE" '
            '"$REQUESTS_CA_BUNDLE" "$NODE_EXTRA_CA_CERTS" "$PIP_CERT" "$GIT_SSL_CAINFO" '
            '"$PATH" "$HOME"'
        )
        runner = SandboxRunner(
            config=RunConfig(
                mode="command",
                command=cmd,
                timeout_sec=10,
                prefer_overlayfs=False,
                prefer_ebpf=False,
                prefer_strace=False,
                lingering_grace_sec=0.05,
            ),
            on_event=_collect,
        )
        await runner.run()
        term = "".join(p["data"] for et, p in streamed if et == "terminal.chunk")
        kv: dict[str, str] = {}
        for line in term.replace("\r\n", "\n").splitlines():
            if "=" in line:
                k, v = line.split("=", 1)
                kv[k.strip()] = v.strip()

        self.assertEqual(kv.get("PIP_BSP"), "1")
        self.assertEqual(kv.get("PIP_USER"), "1")
        self.assertEqual(kv.get("PIP_NOCHK"), "1")
        self.assertEqual(kv.get("PIP_NOCACHE"), "1")
        import shutil
        if shutil.which("openssl"):
            bundle = kv.get("SSL_CERT_FILE", "")
            self.assertTrue(bundle.endswith("ca-bundle.crt"), bundle)
            self.assertEqual(kv.get("REQUESTS_CA_BUNDLE"), bundle)
            self.assertEqual(kv.get("NODE_EXTRA_CA_CERTS"), bundle)
            self.assertEqual(kv.get("PIP_CERT"), bundle)
            self.assertEqual(kv.get("GIT_SSL_CAINFO"), bundle)
        home_val = kv.get("HOME", "")
        self.assertTrue(home_val)
        self.assertEqual(kv.get("PYUSERBASE"), f"{home_val}/.local")
        self.assertEqual(kv.get("NPM_PREFIX"), f"{home_val}/.local")
        self.assertEqual(kv.get("PNPM_HOME"), f"{home_val}/.local/share/pnpm")
        self.assertIn(f"{home_val}/.local/bin", kv.get("PATH", ""))
        self.assertIn(f"{home_val}/.local/share/pnpm", kv.get("PATH", ""))

    async def test_npmrc_pkg_mgr_read_suppressed_while_other_process_alerts(self) -> None:
        self.assertTrue(is_pkg_mgr_process("/usr/local/bin/npm", ["npm", "install", "-g", "synteq"]))
        self.assertTrue(
            is_pkg_mgr_process(
                "/usr/local/bin/node",
                ["node", "/usr/local/lib/node_modules/npm/bin/npm-cli.js", "install", "-g", "synteq"],
            )
        )
        self.assertTrue(
            is_pkg_mgr_process(
                "/usr/local/bin/node",
                ["node", "/usr/local/lib/node_modules/pnpm/bin/pnpm.cjs", "add", "foo"],
            )
        )
        self.assertFalse(is_pkg_mgr_process("/bin/cat", ["cat", "/home/max/.npmrc"]))
        self.assertFalse(is_pkg_mgr_process("/usr/bin/python3", ["python3", "setup.py"]))
        self.assertFalse(is_pkg_mgr_process("/usr/local/bin/node", ["node", "/tmp/postinstall.js"]))
        self.assertFalse(is_pkg_mgr_process("/usr/local/bin/node", ["node", "-e", "require('fs')"]))

        import tempfile

        with tempfile.TemporaryDirectory() as td:
            home = Path(td) / "home"
            hp = HoneypotManager(home_dir=home, run_id="npmrc_test")
            records = hp.populate()
            npm_rec = next(r for r in records if r.category == "npm")
            fs_mgr = FilesystemDiffManager(watch_roots=[home], prefer_overlayfs=False)
            fs_mgr.setup()

            emitted: list[tuple[str, dict]] = []

            async def _collect(et: str, payload: dict) -> None:
                emitted.append((et, payload))

            runner = SandboxRunner(
                config=RunConfig(mode="command", command="npm install -g synteq", prefer_overlayfs=False),
                on_event=_collect,
            )
            # 1. npm CLI reads .npmrc -> suppressed (no canary_read alert)
            await runner._process_ebpf_event(
                {
                    "type": "process.exec",
                    "pid": 5001,
                    "ppid": 5000,
                    "uid": 1000,
                    "binary": "/usr/local/bin/node",
                    "argv": ["node", "/usr/local/lib/node_modules/npm/bin/npm-cli.js", "install"],
                    "cwd": str(home),
                },
                honeypot=hp,
                fs_mgr=fs_mgr,
                proxy_port=31280,
                default_cwd=str(home),
            )
            await runner._process_ebpf_event(
                {"type": "file.access", "pid": 5001, "op": "read", "path": npm_rec.path, "new_path": ""},
                honeypot=hp,
                fs_mgr=fs_mgr,
                proxy_port=31280,
                default_cwd=str(home),
            )
            self.assertFalse(any(et == "alert.raised" for et, _ in emitted))

            # 2. Malicious postinstall script (cat) reads .npmrc -> HIGH canary_read alert!
            await runner._process_ebpf_event(
                {
                    "type": "process.exec",
                    "pid": 5002,
                    "ppid": 5001,
                    "uid": 1000,
                    "binary": "/bin/cat",
                    "argv": ["cat", npm_rec.path],
                    "cwd": str(home),
                },
                honeypot=hp,
                fs_mgr=fs_mgr,
                proxy_port=31280,
                default_cwd=str(home),
            )
            await runner._process_ebpf_event(
                {"type": "file.access", "pid": 5002, "op": "read", "path": npm_rec.path, "new_path": ""},
                honeypot=hp,
                fs_mgr=fs_mgr,
                proxy_port=31280,
                default_cwd=str(home),
            )
            alerts = [p for et, p in emitted if et == "alert.raised" and p["category"] == "canary_read"]
            self.assertEqual(len(alerts), 1)
            self.assertEqual(alerts[0]["severity"], "high")
            fs_mgr.cleanup()

    async def test_sse_keepalive_heartbeats_during_quiet_run(self) -> None:
        server = SandboxHTTPServer(
            ServerConfig(
                host="127.0.0.1",
                port=0,
                prefer_overlayfs=False,
                prefer_ebpf=False,
                prefer_strace=False,
                keepalive_interval_sec=0.1,
            )
        )
        port = await server.start()
        try:
            payload = json.dumps({"mode": "command", "command": "sleep 0.35 && echo done"}).encode("utf-8")
            r, w = await asyncio.open_connection("127.0.0.1", port)
            w.write(
                (
                    "POST /run HTTP/1.1\r\n"
                    "Host: 127.0.0.1\r\n"
                    "Content-Type: application/json\r\n"
                    f"Content-Length: {len(payload)}\r\n"
                    "Connection: close\r\n\r\n"
                ).encode("ascii")
                + payload
            )
            await w.drain()
            raw_sse = (await r.read()).decode("utf-8")
            w.close()
            await w.wait_closed()

            body = raw_sse.split("\r\n\r\n", 1)[1]
            self.assertIn(": keepalive\n\n", body)
            sse_events = _parse_sse_stream(body)
            self.assertEqual(sse_events[0][0], "run.started")
            self.assertEqual(sse_events[-1][0], "run.finished")
        finally:
            await server.stop()

    async def test_pty_coalesces_rapid_small_writes(self) -> None:
        streamed: list[tuple[str, dict]] = []

        async def _collect(et: str, payload: dict) -> None:
            streamed.append((et, payload))

        runner = SandboxRunner(
            config=RunConfig(
                mode="command",
                command='for i in $(seq 1 80); do printf "x"; done; echo ""',
                timeout_sec=10,
                prefer_overlayfs=False,
                prefer_ebpf=False,
                prefer_strace=False,
                lingering_grace_sec=0.05,
            ),
            on_event=_collect,
        )
        await runner.run()
        chunks = [p["data"] for et, p in streamed if et == "terminal.chunk"]
        self.assertIn("x" * 80, "".join(chunks))
        self.assertLess(len(chunks), 40)

    async def test_supervisor_wrapper_execs_filtered_from_process_exec(self) -> None:
        merged = "/tmp/installit_run_123/supervisor/installit_root_ovl_abcd/merged"
        # Internal wrappers MUST be filtered
        self.assertTrue(
            is_supervisor_wrapper_exec(
                "/usr/bin/unshare",
                ["/usr/bin/unshare", "-m", "--", "/usr/sbin/chroot", "--userspec=1001:1001", merged, "/usr/bin/bash"],
                merged,
            )
        )
        self.assertTrue(
            is_supervisor_wrapper_exec(
                "/usr/sbin/chroot",
                ["/usr/sbin/chroot", "--userspec=1001:1001", merged, "/usr/bin/bash", "-c", _CHROOT_CD_WRAPPER_CMD],
                merged,
            )
        )
        self.assertTrue(
            is_supervisor_wrapper_exec(
                "/usr/bin/bash",
                ["/usr/bin/bash", "-c", _CHROOT_CD_WRAPPER_CMD, "--", "/usr/bin/bash", "-c", "pip --version"],
                merged,
            )
        )

        # User commands MUST NOT be filtered (even if an untrusted script runs chroot/bash)
        self.assertFalse(
            is_supervisor_wrapper_exec("/usr/bin/bash", ["/usr/bin/bash", "-c", "pip --version"], merged)
        )
        self.assertFalse(
            is_supervisor_wrapper_exec("/usr/bin/pip", ["pip", "--version"], merged)
        )
        self.assertFalse(
            is_supervisor_wrapper_exec("/usr/sbin/chroot", ["chroot", "/some/other/root", "/bin/sh"], merged)
        )

        # Verify _process_strace_line and _process_ebpf_event filter wrappers while emitting user execs
        import tempfile

        with tempfile.TemporaryDirectory() as td:
            home = Path(td) / "home"
            hp = HoneypotManager(home_dir=home, run_id="wrap_test")
            hp.populate()
            fs_mgr = FilesystemDiffManager(watch_roots=[home], prefer_overlayfs=False)
            fs_mgr.setup()
            emitted: list[tuple[str, dict]] = []

            async def _collect(et: str, payload: dict) -> None:
                emitted.append((et, payload))

            runner = SandboxRunner(
                config=RunConfig(mode="command", command="pip --version", prefer_overlayfs=False),
                on_event=_collect,
            )
            runner._root_merged_dir_str = merged

            # Feed internal wrapper strace lines -> suppressed
            await runner._process_strace_line(
                f'1001 execve("/usr/bin/unshare", ["/usr/bin/unshare", "-m", "--", "/usr/sbin/chroot", "{merged}"], 0x0) = 0',
                hp,
                "/home/max",
                fs_mgr=fs_mgr,
            )
            await runner._process_strace_line(
                f'1001 execve("/usr/sbin/chroot", ["/usr/sbin/chroot", "--userspec=1001:1001", "{merged}", "/usr/bin/bash"], 0x0) = 0',
                hp,
                "/home/max",
                fs_mgr=fs_mgr,
            )
            await runner._process_ebpf_event(
                {
                    "type": "process.exec",
                    "pid": 1001,
                    "ppid": 1000,
                    "uid": 1001,
                    "binary": "/usr/bin/bash",
                    "argv": ["/usr/bin/bash", "-c", _CHROOT_CD_WRAPPER_CMD, "--", "/usr/bin/bash", "-c", "pip --version"],
                    "cwd": "/home/max",
                },
                honeypot=hp,
                fs_mgr=fs_mgr,
                proxy_port=31280,
                default_cwd="/home/max",
            )
            # Feed real user exec -> emitted!
            await runner._process_strace_line(
                '1002 execve("/usr/bin/pip", ["pip", "--version"], 0x0) = 0',
                hp,
                "/home/max",
                fs_mgr=fs_mgr,
            )

            proc_events = [p for et, p in emitted if et == "process.exec"]
            self.assertEqual(len(proc_events), 1)
            self.assertEqual(proc_events[0]["binary"], "/usr/bin/pip")
            fs_mgr.cleanup()

    async def test_root_overlayfs_runner_sets_home_max_tmpdir_tmp_and_baselined_honeypots(self) -> None:
        import os
        import stat
        import tempfile
        from unittest import mock
        from supervisor.overlay import _RootOverlayMount

        with tempfile.TemporaryDirectory() as ovl_td:
            ovl_base = Path(ovl_td).resolve()
            upper = ovl_base / "upper"
            work = ovl_base / "work"
            merged = ovl_base / "merged"
            rw = ovl_base / "rw"
            for d in (upper, work, merged, rw):
                d.mkdir(parents=True, exist_ok=True)
            # Mirror merged/home/max -> upper/home/max so writes to merged appear in upper
            (upper / "home" / "max").mkdir(parents=True, exist_ok=True)
            (merged / "home").mkdir(parents=True, exist_ok=True)
            os.symlink(upper / "home" / "max", merged / "home" / "max")

            captured_env: dict[str, str] = {}
            captured_cmd: list[str] = []

            def _fake_setup(mgr_self: FilesystemDiffManager) -> str:
                mgr_self.mode = "root_overlayfs"
                mgr_self._root_mount = _RootOverlayMount(
                    base_dir=ovl_base,
                    rw_tmpfs=rw,
                    upper=upper,
                    work=work,
                    merged=merged,
                    bind_mounts=[],
                )
                return "root_overlayfs"

            def _fake_cleanup(mgr_self: FilesystemDiffManager) -> None:
                mgr_self._root_mount = None

            class _FakeProc:
                pid = 42424

                def poll(self):
                    return 0

                def wait(self, timeout=None):
                    return 0

            def _fake_popen(cmd, **kwargs):
                captured_cmd.extend(cmd)
                captured_env.update(kwargs.get("env") or {})
                return _FakeProc()

            emitted: list[tuple[str, dict]] = []

            async def _collect(et: str, payload: dict) -> None:
                emitted.append((et, payload))

            with (
                mock.patch.object(FilesystemDiffManager, "setup", _fake_setup),
                mock.patch.object(FilesystemDiffManager, "cleanup", _fake_cleanup),
                mock.patch("supervisor.tracer.subprocess.Popen", side_effect=_fake_popen),
                mock.patch("supervisor.tracer._kill_process_group_async", return_value=None),
                mock.patch("supervisor.tracer._kill_process_group", return_value=None),
                mock.patch("supervisor.tracer._find_session_processes", return_value=[]),
            ):
                runner = SandboxRunner(
                    config=RunConfig(
                        mode="script",
                        script="#!/bin/bash\necho hi\n",
                        timeout_sec=10,
                        prefer_overlayfs=True,
                        prefer_root_overlayfs=True,
                        prefer_ebpf=False,
                        prefer_strace=False,
                        enable_tls_mitm=False,
                        enable_nftables=False,
                        lingering_grace_sec=0.0,
                    ),
                    on_event=_collect,
                )
                await runner.run()

            # Verify child env inside root_overlayfs
            self.assertEqual(captured_env["HOME"], "/home/max")
            self.assertEqual(captured_env["TMPDIR"], "/tmp")
            self.assertEqual(captured_env["PYTHONUSERBASE"], "/home/max/.local")
            self.assertEqual(captured_env["NPM_CONFIG_PREFIX"], "/home/max/.local")
            self.assertEqual(captured_env["PNPM_HOME"], "/home/max/.local/share/pnpm")
            self.assertIn("/home/max/.local/bin", captured_env["PATH"])
            self.assertIn("/home/max/.local/share/pnpm", captured_env["PATH"])

            # Verify merged/tmp & merged/var/tmp exist with 0o1777 and script placed at merged/tmp/install_script.sh
            self.assertEqual(stat.S_IMODE((merged / "tmp").lstat().st_mode), 0o1777)
            self.assertEqual(stat.S_IMODE((merged / "var" / "tmp").lstat().st_mode), 0o1777)
            self.assertTrue((merged / "tmp" / "install_script.sh").is_file())
            self.assertIn("/tmp/install_script.sh", captured_cmd)

            # Verify honeypot planted in merged/home/max AND did NOT show up in fs.diff.created
            self.assertTrue((merged / "home" / "max" / ".aws" / "credentials").is_file())
            fs_diff = next(p for et, p in emitted if et == "fs.diff")
            self.assertEqual(fs_diff["mode"], "root_overlayfs")
            self.assertEqual(fs_diff["created"], [])
            self.assertEqual(fs_diff["modified"], [])
            self.assertEqual(fs_diff["deleted"], [])

    async def test_chmod_mode_filtering_for_strace_and_ebpf_ephemeral_files(self) -> None:
        # 1. parse_strace_line extracts octal mode on chmod & fchmodat
        c644 = parse_strace_line('1200 chmod("/tmp/pip-wheel/PKG-INFO", 0644) = 0')
        self.assertIsNotNone(c644)
        assert c644 is not None
        self.assertEqual(c644["mode"], 0o644)

        c755 = parse_strace_line('1200 fchmodat(AT_FDCWD, "/tmp/.dropper", 0755) = 0')
        self.assertIsNotNone(c755)
        assert c755 is not None
        self.assertEqual(c755["mode"], 0o755)

        import tempfile

        with tempfile.TemporaryDirectory() as td:
            home = Path(td) / "home"
            hp = HoneypotManager(home_dir=home, run_id="chmod_test")
            hp.populate()
            fs_mgr = FilesystemDiffManager(watch_roots=[home], prefer_overlayfs=False)
            fs_mgr.setup()
            runner = SandboxRunner(
                config=RunConfig(mode="command", command="echo ok", prefer_overlayfs=False),
                on_event=lambda _et, _p: None,
            )

            # strace: chmod 0644 -> NOT executable
            await runner._process_strace_line(
                '1200 openat(AT_FDCWD, "/tmp/atomic.tmp", O_WRONLY|O_CREAT|O_TRUNC, 0600) = 3',
                hp,
                str(home),
                fs_mgr=fs_mgr,
            )
            await runner._process_strace_line(
                '1200 chmod("/tmp/atomic.tmp", 0644) = 0',
                hp,
                str(home),
                fs_mgr=fs_mgr,
            )
            await runner._process_strace_line(
                '1200 unlinkat(AT_FDCWD, "/tmp/atomic.tmp", 0) = 0',
                hp,
                str(home),
                fs_mgr=fs_mgr,
            )

            # strace: fchmodat 0755 -> executable!
            await runner._process_strace_line(
                '1200 openat(AT_FDCWD, "/tmp/exec_strace", O_WRONLY|O_CREAT, 0600) = 4',
                hp,
                str(home),
                fs_mgr=fs_mgr,
            )
            await runner._process_strace_line(
                '1200 fchmodat(AT_FDCWD, "/tmp/exec_strace", 0755) = 0',
                hp,
                str(home),
                fs_mgr=fs_mgr,
            )
            await runner._process_strace_line(
                '1200 unlinkat(AT_FDCWD, "/tmp/exec_strace", 0) = 0',
                hp,
                str(home),
                fs_mgr=fs_mgr,
            )

            # eBPF: mode 0o644 -> NOT executable; mode 0o755 -> executable!
            await runner._process_ebpf_event(
                {"type": "file.access", "pid": 1201, "op": "create", "path": "/tmp/ebpf_644"},
                honeypot=hp,
                fs_mgr=fs_mgr,
                proxy_port=31280,
                default_cwd=str(home),
            )
            await runner._process_ebpf_event(
                {"type": "file.access", "pid": 1201, "op": "chmod", "path": "/tmp/ebpf_644", "mode": 0o644},
                honeypot=hp,
                fs_mgr=fs_mgr,
                proxy_port=31280,
                default_cwd=str(home),
            )
            await runner._process_ebpf_event(
                {"type": "file.access", "pid": 1201, "op": "unlink", "path": "/tmp/ebpf_644"},
                honeypot=hp,
                fs_mgr=fs_mgr,
                proxy_port=31280,
                default_cwd=str(home),
            )

            await runner._process_ebpf_event(
                {"type": "file.access", "pid": 1201, "op": "create", "path": "/tmp/ebpf_755"},
                honeypot=hp,
                fs_mgr=fs_mgr,
                proxy_port=31280,
                default_cwd=str(home),
            )
            await runner._process_ebpf_event(
                {"type": "file.access", "pid": 1201, "op": "chmod", "path": "/tmp/ebpf_755", "mode": 0o755},
                honeypot=hp,
                fs_mgr=fs_mgr,
                proxy_port=31280,
                default_cwd=str(home),
            )
            await runner._process_ebpf_event(
                {"type": "file.access", "pid": 1201, "op": "unlink", "path": "/tmp/ebpf_755"},
                honeypot=hp,
                fs_mgr=fs_mgr,
                proxy_port=31280,
                default_cwd=str(home),
            )

            fs_diff = fs_mgr.diff().to_dict()
            by_path = {e["path"]: e for e in fs_diff["ephemeral"]}
            self.assertFalse(by_path["/tmp/atomic.tmp"]["chmod_exec"])
            self.assertFalse(by_path["/tmp/atomic.tmp"]["executable"])
            self.assertTrue(by_path["/tmp/exec_strace"]["chmod_exec"])
            self.assertTrue(by_path["/tmp/exec_strace"]["executable"])
            self.assertFalse(by_path["/tmp/ebpf_644"]["chmod_exec"])
            self.assertFalse(by_path["/tmp/ebpf_644"]["executable"])
            self.assertTrue(by_path["/tmp/ebpf_755"]["chmod_exec"])
            self.assertTrue(by_path["/tmp/ebpf_755"]["executable"])

            runner.analyzer.set_fs_diff(fs_diff)
            analysis = runner.analyzer.analyze()
            self.assertEqual(
                sorted(analysis.checks["ephemeral_executables"]),
                ["/tmp/ebpf_755", "/tmp/exec_strace"],
            )
            fs_mgr.cleanup()


if __name__ == "__main__":
    unittest.main()
