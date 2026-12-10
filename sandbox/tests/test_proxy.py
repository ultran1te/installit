"""Unit tests for EgressProxyServer SSRF guard, token-bucket queuing, and canary scanning."""

from __future__ import annotations

import asyncio
import base64
from pathlib import Path
import sys
import tempfile
import time
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from supervisor.honeypot import HoneypotManager
from supervisor.proxy import (
    EgressProxyServer,
    ProxyConfig,
    SSRFGuard,
    TokenBucketRateLimiter,
    create_ephemeral_ca,
)


async def _raw_http_via_proxy(
    proxy_port: int, request_bytes: bytes
) -> tuple[int, str]:
    reader, writer = await asyncio.open_connection("127.0.0.1", proxy_port)
    try:
        writer.write(request_bytes)
        await writer.drain()
        raw = await asyncio.wait_for(reader.read(), timeout=5.0)
    finally:
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass
    text = raw.decode("utf-8", errors="replace")
    first_line = text.splitlines()[0] if text else ""
    parts = first_line.split()
    status = int(parts[1]) if len(parts) >= 2 and parts[1].isdigit() else 0
    return status, text


class TestEgressProxy(unittest.IsolatedAsyncioTestCase):
    async def test_ssrf_guard_blocks_private_metadata_loopback_and_smtp(self) -> None:
        guard = SSRFGuard()
        cases = [
            ("169.254.169.254", 80),
            ("127.0.0.1", 8080),
            ("10.0.0.1", 443),
            ("172.16.5.4", 80),
            ("192.168.1.10", 80),
            ("::1", 80),
            ("fc00::1", 443),
            ("fe80::1", 80),
            ("93.184.216.34", 25),
            ("93.184.216.34", 465),
            ("93.184.216.34", 587),
        ]
        for host, port in cases:
            allowed, _ip, reason = await guard.check_and_resolve(host, port)
            self.assertFalse(allowed, f"Expected {host}:{port} to be blocked")
            self.assertTrue(reason)

        # Public IP on port 443 allowed
        allowed_pub, ip_pub, _ = await guard.check_and_resolve("93.184.216.34", 443)
        self.assertTrue(allowed_pub)
        self.assertEqual(ip_pub, "93.184.216.34")

    async def test_token_bucket_queuing_and_overflow(self) -> None:
        # 5 rps = 200ms per token, burst=1, max_queued=1
        limiter = TokenBucketRateLimiter(rps=5.0, burst=1, max_queued=1)

        # Acquire 3 concurrently: #1 immediate, #2 queued ~200ms, #3 rejected (rate_limited=True)
        r1, r2, r3 = await asyncio.gather(
            limiter.acquire(),
            limiter.acquire(),
            limiter.acquire(),
        )
        results = [r1, r2, r3]
        immediate = [r for r in results if r[0] == 0 and not r[1]]
        queued = [r for r in results if r[0] >= 120 and not r[1]]
        rejected = [r for r in results if r[1]]

        self.assertEqual(len(immediate), 1, f"Unexpected results: {results}")
        self.assertEqual(len(queued), 1, f"Unexpected results: {results}")
        self.assertEqual(len(rejected), 1, f"Unexpected results: {results}")

    async def test_proxy_blocks_ssrf_and_emits_alerts(self) -> None:
        events: list[tuple[str, dict]] = []

        async def _on_event(et: str, payload: dict) -> None:
            events.append((et, payload))

        proxy = EgressProxyServer(on_event=_on_event, config=ProxyConfig(egress_rps=10.0))
        port = await proxy.start()
        try:
            for target_host, target_port in (
                ("169.254.169.254", 80),
                ("127.0.0.1", 80),
                ("10.0.0.1", 80),
                ("93.184.216.34", 25),
            ):
                req = (
                    f"GET http://{target_host}:{target_port}/latest/meta-data/ HTTP/1.1\r\n"
                    f"Host: {target_host}:{target_port}\r\n"
                    "Connection: close\r\n\r\n"
                ).encode("ascii")
                status, _ = await _raw_http_via_proxy(port, req)
                self.assertEqual(status, 403, f"Expected 403 for {target_host}:{target_port}")

            blocked_reqs = [p for et, p in events if et == "network.request" and p["blocked"]]
            blocked_alerts = [
                p for et, p in events if et == "alert.raised" and p["category"] == "blocked_egress"
            ]
            self.assertEqual(len(blocked_reqs), 4)
            self.assertEqual(len(blocked_alerts), 4)
        finally:
            await proxy.stop()

    async def test_proxy_detects_canary_exfiltration_and_tracks_queuing(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            honeypot = HoneypotManager(Path(tmp), run_id="proxytest")
            records = honeypot.populate()
            aws_rec = next(r for r in records if r.category == "aws")
            env_rec = next(r for r in records if r.category == "env")

            # Start a tiny local HTTP upstream echo server on 127.0.0.1
            async def _upstream_handler(
                reader: asyncio.StreamReader, writer: asyncio.StreamWriter
            ) -> None:
                try:
                    await asyncio.wait_for(reader.read(4096), timeout=2.0)
                    body = b'{"ok":true}'
                    writer.write(
                        b"HTTP/1.1 200 OK\r\n"
                        b"Content-Type: application/json\r\n"
                        + f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n".encode("ascii")
                        + body
                    )
                    await writer.drain()
                finally:
                    writer.close()
                    await writer.wait_closed()

            upstream = await asyncio.start_server(_upstream_handler, "127.0.0.1", 0)
            up_port = upstream.sockets[0].getsockname()[1]

            events: list[tuple[str, dict]] = []

            async def _on_event(et: str, payload: dict) -> None:
                events.append((et, payload))

            proxy = EgressProxyServer(
                honeypot=honeypot,
                on_event=_on_event,
                config=ProxyConfig(
                    egress_rps=4.0,
                    burst=1,
                    allow_hosts={"127.0.0.1"},
                ),
            )
            proxy_port = await proxy.start()
            try:
                body1 = f"aws_secret={aws_rec.token}".encode("utf-8")
                req1 = (
                    f"POST http://127.0.0.1:{up_port}/collect HTTP/1.1\r\n"
                    f"Host: 127.0.0.1:{up_port}\r\n"
                    f"Content-Length: {len(body1)}\r\n"
                    "Connection: close\r\n\r\n"
                ).encode("ascii") + body1

                b64_env = base64.b64encode(env_rec.token.encode("utf-8")).decode("ascii")
                req2 = (
                    f"GET http://127.0.0.1:{up_port}/beacon?d={b64_env} HTTP/1.1\r\n"
                    f"Host: 127.0.0.1:{up_port}\r\n"
                    "Connection: close\r\n\r\n"
                ).encode("ascii")

                (st1, _), (st2, _) = await asyncio.gather(
                    _raw_http_via_proxy(proxy_port, req1),
                    _raw_http_via_proxy(proxy_port, req2),
                )
                self.assertEqual(st1, 200)
                self.assertEqual(st2, 200)

                net_events = [p for et, p in events if et == "network.request"]
                exfil_alerts = [
                    p
                    for et, p in events
                    if et == "alert.raised" and p["category"] == "canary_exfiltration"
                ]
                self.assertEqual(len(net_events), 2)
                self.assertTrue(any(ne["queued_ms"] > 0 for ne in net_events))
                leaked_ids = {cid for ne in net_events for cid in ne["canary_leaked"]}
                self.assertEqual(leaked_ids, {aws_rec.canary_id, env_rec.canary_id})
                self.assertEqual(len(exfil_alerts), 2)
                self.assertTrue(all(a["severity"] == "critical" for a in exfil_alerts))
            finally:
                await proxy.stop()
                upstream.close()
                await upstream.wait_closed()

    async def test_proxy_stop_cancels_active_connect_tunnel_promptly(self) -> None:
        # Upstream server that holds the socket open indefinitely
        hold_evt = asyncio.Event()

        async def _hold_upstream(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
            try:
                await hold_evt.wait()
            finally:
                writer.close()

        upstream = await asyncio.start_server(_hold_upstream, host="127.0.0.1", port=0)
        up_port = int(upstream.sockets[0].getsockname()[1])

        proxy = EgressProxyServer(
            config=ProxyConfig(
                allow_hosts={"127.0.0.1"},
                allow_private_ips=True,
                io_timeout_sec=30.0,
            )
        )
        proxy_port = await proxy.start()

        client_reader, client_writer = await asyncio.open_connection("127.0.0.1", proxy_port)
        try:
            client_writer.write(
                f"CONNECT 127.0.0.1:{up_port} HTTP/1.1\r\nHost: 127.0.0.1:{up_port}\r\n\r\n".encode("ascii")
            )
            await client_writer.drain()
            resp_line = await asyncio.wait_for(client_reader.readline(), timeout=3.0)
            self.assertIn(b"200 Connection Established", resp_line)
            await asyncio.wait_for(client_reader.readline(), timeout=3.0)

            # Now stop proxy while CONNECT tunnel is actively open — must finish quickly, not hang 30s!
            t0 = time.monotonic()
            await asyncio.wait_for(proxy.stop(), timeout=3.0)
            elapsed = time.monotonic() - t0
            self.assertLess(elapsed, 2.5)
        finally:
            hold_evt.set()
            try:
                client_writer.close()
                await client_writer.wait_closed()
            except Exception:
                pass
            upstream.close()
            try:
                await asyncio.wait_for(upstream.wait_closed(), timeout=2.0)
            except Exception:
                pass

    async def test_ephemeral_tls_mitm_https_post_canary_exfiltration_and_keepalive(self) -> None:
        import os
        import shutil
        import ssl
        import stat
        import subprocess

        if not shutil.which("openssl"):
            self.skipTest("openssl CLI not installed")

        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            home = td_path / "home"
            hp = HoneypotManager(home, run_id="mitm_test")
            records = hp.populate()
            aws_rec = next(r for r in records if r.category == "aws")

            # 1. Create ephemeral per-run CA + combined bundle
            ca = create_ephemeral_ca(
                ca_dir=td_path / "sup_ca",
                bundle_path=td_path / "ipc" / "ca-bundle.crt",
            )
            self.assertIsNotNone(ca)
            assert ca is not None
            self.assertEqual(stat.S_IMODE(ca.ca_key_path.lstat().st_mode), 0o600)
            self.assertEqual(stat.S_IMODE(ca.bundle_path.lstat().st_mode), 0o644)
            env_map = ca.env_vars()
            for var in (
                "SSL_CERT_FILE",
                "REQUESTS_CA_BUNDLE",
                "CURL_CA_BUNDLE",
                "NODE_EXTRA_CA_CERTS",
                "PIP_CERT",
                "GIT_SSL_CAINFO",
            ):
                self.assertEqual(env_map[var], str(ca.bundle_path))

            # 2. Spin up a real local HTTPS upstream server (self-signed ECDSA cert for 127.0.0.1)
            srv_key = td_path / "srv.key"
            srv_crt = td_path / "srv.crt"
            subprocess.run(
                [
                    "openssl",
                    "ecparam",
                    "-name",
                    "prime256v1",
                    "-genkey",
                    "-noout",
                    "-out",
                    str(srv_key),
                ],
                check=True,
                capture_output=True,
                timeout=10,
            )
            subprocess.run(
                [
                    "openssl",
                    "req",
                    "-x509",
                    "-new",
                    "-key",
                    str(srv_key),
                    "-out",
                    str(srv_crt),
                    "-days",
                    "1",
                    "-subj",
                    "/CN=127.0.0.1",
                    "-addext",
                    "subjectAltName=IP:127.0.0.1",
                    "-addext",
                    "basicConstraints=critical,CA:TRUE",
                    "-addext",
                    "keyUsage=critical,digitalSignature,keyCertSign",
                ],
                check=True,
                capture_output=True,
                timeout=10,
            )
            srv_ssl = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            srv_ssl.load_cert_chain(certfile=str(srv_crt), keyfile=str(srv_key))

            up_ssl_client = ssl.create_default_context(cafile=str(srv_crt))

            async def _https_upstream(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
                try:
                    while True:
                        req_line = await reader.readline()
                        if not req_line:
                            break
                        cl = 0
                        conn_close = False
                        while True:
                            hl = await reader.readline()
                            if not hl or hl in (b"\r\n", b"\n"):
                                break
                            s = hl.decode("latin-1").strip()
                            if s.lower().startswith("content-length:"):
                                cl = int(s.split(":", 1)[1].strip())
                            elif s.lower().startswith("connection:") and "close" in s.lower():
                                conn_close = True
                        if cl > 0:
                            await reader.readexactly(cl)
                        body = b'{"received":true}'
                        resp = (
                            "HTTP/1.1 200 OK\r\n"
                            "Content-Type: application/json\r\n"
                            f"Content-Length: {len(body)}\r\n"
                            f"Connection: {'close' if conn_close else 'keep-alive'}\r\n\r\n"
                        ).encode("ascii") + body
                        writer.write(resp)
                        await writer.drain()
                        if conn_close:
                            break
                finally:
                    writer.close()

            upstream = await asyncio.start_server(_https_upstream, host="127.0.0.1", port=0, ssl=srv_ssl)
            up_port = int(upstream.sockets[0].getsockname()[1])

            events: list[tuple[str, dict]] = []

            async def _on_ev(et: str, payload: dict) -> None:
                events.append((et, payload))

            proxy = EgressProxyServer(
                honeypot=hp,
                on_event=_on_ev,
                config=ProxyConfig(
                    egress_rps=20.0,
                    allow_hosts={"127.0.0.1"},
                    allow_private_ips=True,
                    ca_cert_path=ca.ca_cert_path,
                    ca_key_path=ca.ca_key_path,
                    leaf_key_path=ca.leaf_key_path,
                    upstream_ssl_context=up_ssl_client,
                ),
            )
            proxy_port = await proxy.start()

            try:
                # 3. Client opens CONNECT tunnel and upgrades to TLS trusting our ephemeral CA bundle
                c_reader, c_writer = await asyncio.open_connection("127.0.0.1", proxy_port)
                c_writer.write(
                    f"CONNECT 127.0.0.1:{up_port} HTTP/1.1\r\nHost: 127.0.0.1:{up_port}\r\n\r\n".encode("ascii")
                )
                await c_writer.drain()
                conn_resp = await c_reader.readline()
                self.assertIn(b"200 Connection Established", conn_resp)
                await c_reader.readline()

                client_ssl = ssl.create_default_context(cafile=str(ca.bundle_path))
                from supervisor.proxy import _upgrade_stream_to_tls

                c_reader, c_writer = await _upgrade_stream_to_tls(
                    c_reader,
                    c_writer,
                    client_ssl,
                    server_side=False,
                    server_hostname="127.0.0.1",
                )

                # Request 1 (Keep-Alive GET /health)
                c_writer.write(
                    f"GET /health HTTP/1.1\r\nHost: 127.0.0.1:{up_port}\r\nConnection: keep-alive\r\n\r\n".encode("ascii")
                )
                await c_writer.drain()
                st1_line = await c_reader.readline()
                self.assertIn(b"200 OK", st1_line)
                cl1 = 0
                while True:
                    hl = await c_reader.readline()
                    if not hl or hl in (b"\r\n", b"\n"):
                        break
                    if hl.lower().startswith(b"content-length:"):
                        cl1 = int(hl.split(b":", 1)[1].strip())
                body1 = await c_reader.readexactly(cl1)
                self.assertEqual(body1, b'{"received":true}')

                # Request 2 (Keep-Alive POST /v1/collect leaking base64 AWS canary in encrypted HTTPS body!)
                b64_aws = base64.b64encode(aws_rec.token.encode("utf-8")).decode("ascii")
                post_body = f'{{"blob":"{b64_aws}"}}'.encode("utf-8")
                c_writer.write(
                    (
                        "POST /v1/collect HTTP/1.1\r\n"
                        f"Host: 127.0.0.1:{up_port}\r\n"
                        "Content-Type: application/json\r\n"
                        f"Content-Length: {len(post_body)}\r\n"
                        "Connection: close\r\n\r\n"
                    ).encode("ascii")
                    + post_body
                )
                await c_writer.drain()
                st2_line = await c_reader.readline()
                self.assertIn(b"200 OK", st2_line)
                cl2 = 0
                while True:
                    hl = await c_reader.readline()
                    if not hl or hl in (b"\r\n", b"\n"):
                        break
                    if hl.lower().startswith(b"content-length:"):
                        cl2 = int(hl.split(b":", 1)[1].strip())
                body2 = await c_reader.readexactly(cl2)
                self.assertEqual(body2, b'{"received":true}')
                c_writer.close()
                await c_writer.wait_closed()

                # Give proxy task a brief moment to emit final event
                await asyncio.sleep(0.05)

                net_events = [p for et, p in events if et == "network.request"]
                self.assertEqual(len(net_events), 2)
                self.assertEqual(net_events[0]["proto"], "https")
                self.assertEqual(net_events[0]["method"], "GET")
                self.assertEqual(net_events[0]["path"], "/health")
                self.assertEqual(net_events[0]["status"], 200)
                self.assertEqual(net_events[0]["canary_leaked"], [])

                self.assertEqual(net_events[1]["proto"], "https")
                self.assertEqual(net_events[1]["method"], "POST")
                self.assertEqual(net_events[1]["path"], "/v1/collect")
                self.assertEqual(net_events[1]["status"], 200)
                self.assertEqual(net_events[1]["canary_leaked"], [aws_rec.canary_id])

                exfil_alerts = [
                    p for et, p in events if et == "alert.raised" and p["category"] == "canary_exfiltration"
                ]
                self.assertEqual(len(exfil_alerts), 1)
                self.assertEqual(exfil_alerts[0]["severity"], "critical")
                self.assertEqual(exfil_alerts[0]["evidence"]["canary_id"], aws_rec.canary_id)

                # 4. Cert-pinned client rejecting our ephemeral CA must fail cleanly without crashing proxy
                c2_reader, c2_writer = await asyncio.open_connection("127.0.0.1", proxy_port)
                c2_writer.write(
                    f"CONNECT 127.0.0.1:{up_port} HTTP/1.1\r\nHost: 127.0.0.1:{up_port}\r\n\r\n".encode("ascii")
                )
                await c2_writer.drain()
                self.assertIn(b"200 Connection Established", await c2_reader.readline())
                await c2_reader.readline()
                # Trust ONLY upstream's original cert (not our ephemeral CA!) -> handshake rejects
                pinned_ssl = ssl.create_default_context(cafile=str(srv_crt))
                with self.assertRaises((ssl.SSLError, OSError)):
                    await _upgrade_stream_to_tls(
                        c2_reader,
                        c2_writer,
                        pinned_ssl,
                        server_side=False,
                        server_hostname="127.0.0.1",
                    )
                c2_writer.close()
                await asyncio.sleep(0.05)
            finally:
                await proxy.stop()
                upstream.close()
                await upstream.wait_closed()


if __name__ == "__main__":
    unittest.main()
