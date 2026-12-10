"""End-to-end tests for SandboxRunner PTY execution and SandboxHTTPServer SSE streaming."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from supervisor.events import EventFactory, format_sse
from supervisor.server import SandboxHTTPServer, ServerConfig
from supervisor.tracer import RunConfig, SandboxRunner, parse_strace_line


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


if __name__ == "__main__":
    unittest.main()
