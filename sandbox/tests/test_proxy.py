"""Unit tests for EgressProxyServer SSRF guard, token-bucket queuing, and canary scanning."""

from __future__ import annotations

import asyncio
import base64
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from supervisor.honeypot import HoneypotManager
from supervisor.proxy import EgressProxyServer, ProxyConfig, SSRFGuard, TokenBucketRateLimiter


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


if __name__ == "__main__":
    unittest.main()
