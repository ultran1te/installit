"""Async rate-limited HTTP/HTTPS CONNECT egress proxy with SSRF guard and canary scanning."""

from __future__ import annotations

import asyncio
from dataclasses import dataclass
import hashlib
import ipaddress
import os
from pathlib import Path
import secrets
import shutil
import socket
import ssl
import subprocess
import time
from typing import Any, Awaitable, Callable, Optional
import urllib.parse

from supervisor.honeypot import CanaryHit, HoneypotManager

EventCallback = Callable[[str, dict[str, Any]], Optional[Awaitable[None]]]

BLOCKED_SMTP_PORTS: frozenset[int] = frozenset({25, 465, 587})

_BLOCKED_V4_NETS: tuple[ipaddress.IPv4Network, ...] = (
    ipaddress.IPv4Network("0.0.0.0/8"),
    ipaddress.IPv4Network("10.0.0.0/8"),
    ipaddress.IPv4Network("100.64.0.0/10"),
    ipaddress.IPv4Network("127.0.0.0/8"),
    ipaddress.IPv4Network("169.254.0.0/16"),
    ipaddress.IPv4Network("172.16.0.0/12"),
    ipaddress.IPv4Network("192.168.0.0/16"),
    ipaddress.IPv4Network("224.0.0.0/4"),
    ipaddress.IPv4Network("240.0.0.0/4"),
)

_BLOCKED_V6_NETS: tuple[ipaddress.IPv6Network, ...] = (
    ipaddress.IPv6Network("::/128"),
    ipaddress.IPv6Network("::1/128"),
    ipaddress.IPv6Network("fc00::/7"),
    ipaddress.IPv6Network("fe80::/10"),
    ipaddress.IPv6Network("ff00::/8"),
)


class TokenBucketRateLimiter:
    """Async token-bucket rate limiter with bounded request queuing."""

    def __init__(
        self,
        rps: float = 5.0,
        burst: int | None = None,
        max_queued: int = 32,
    ) -> None:
        if rps <= 0:
            raise ValueError("rps must be positive")
        self.rps = float(rps)
        self.burst = float(burst if burst is not None else max(1, int(rps)))
        self.max_queued = max_queued
        self._tokens = self.burst
        self._last_refill = time.monotonic()
        self._queued = 0
        self._lock = asyncio.Lock()

    async def acquire(self) -> tuple[int, bool]:
        """Acquire a request token.

        Returns (queued_ms, rate_limited). If rate_limited is True, the queue was
        full and the caller should reject the request with HTTP 429.
        """
        wait_sec = 0.0
        async with self._lock:
            now = time.monotonic()
            elapsed = max(0.0, now - self._last_refill)
            self._tokens = min(self.burst, self._tokens + elapsed * self.rps)
            self._last_refill = now

            if self._tokens >= 1.0:
                self._tokens -= 1.0
                return 0, False

            if self._queued >= self.max_queued:
                return 0, True

            self._tokens -= 1.0
            wait_sec = (-self._tokens) / self.rps
            self._queued += 1

        try:
            start = time.monotonic()
            await asyncio.sleep(wait_sec)
            waited_ms = max(1, int(round((time.monotonic() - start) * 1000)))
            return waited_ms, False
        finally:
            async with self._lock:
                self._queued = max(0, self._queued - 1)


def _is_blocked_ip(ip_str: str) -> tuple[bool, str]:
    try:
        addr = ipaddress.ip_address(ip_str)
    except ValueError:
        return True, f"Invalid IP address: {ip_str}"

    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        addr = addr.ipv4_mapped

    if isinstance(addr, ipaddress.IPv4Address):
        for net in _BLOCKED_V4_NETS:
            if addr in net:
                return True, f"Blocked IPv4 range {net} ({addr})"
    else:
        for net in _BLOCKED_V6_NETS:
            if addr in net:
                return True, f"Blocked IPv6 range {net} ({addr})"
    return False, ""


class SSRFGuard:
    """Validates egress destinations against private/metadata ranges and SMTP ports."""

    def __init__(
        self,
        allow_hosts: set[str] | None = None,
        allow_private_ips: bool = False,
    ) -> None:
        self.allow_hosts = {h.lower() for h in (allow_hosts or set())}
        self.allow_private_ips = allow_private_ips

    async def check_and_resolve(self, host: str, port: int) -> tuple[bool, str, str]:
        """Return (allowed, resolved_ip, reason)."""
        clean_host = host.strip().strip("[]").lower()
        if not clean_host:
            return False, "", "Empty host"

        if port <= 0 or port > 65535:
            return False, "", f"Invalid port {port}"

        if port in BLOCKED_SMTP_PORTS:
            return False, "", f"Blocked SMTP port {port}"

        bypass_ip_check = self.allow_private_ips or (clean_host in self.allow_hosts)

        # Direct IP literal check
        try:
            ipaddress.ip_address(clean_host)
            if not bypass_ip_check:
                blocked, reason = _is_blocked_ip(clean_host)
                if blocked:
                    return False, clean_host, reason
            return True, clean_host, ""
        except ValueError:
            pass

        # Resolve DNS via event loop
        loop = asyncio.get_running_loop()
        try:
            infos = await loop.getaddrinfo(
                clean_host,
                port,
                type=socket.SOCK_STREAM,
            )
        except OSError as exc:
            return False, "", f"DNS resolution failed for {clean_host}: {exc}"

        if not infos:
            return False, "", f"DNS returned no addresses for {clean_host}"

        first_ip = str(infos[0][4][0])
        if not bypass_ip_check:
            for info in infos:
                ip_str = str(info[4][0])
                blocked, reason = _is_blocked_ip(ip_str)
                if blocked:
                    return False, ip_str, f"Host {clean_host} resolved to {reason}"

        return True, first_ip, ""


@dataclass
class EphemeralCA:
    """Per-run ephemeral ECDSA P-256 CA and combined trust bundle for TLS MITM."""

    ca_cert_path: Path
    ca_key_path: Path
    leaf_key_path: Path
    bundle_path: Path
    work_dir: Path

    def env_vars(self) -> dict[str, str]:
        bundle = str(self.bundle_path)
        return {
            "SSL_CERT_FILE": bundle,
            "REQUESTS_CA_BUNDLE": bundle,
            "CURL_CA_BUNDLE": bundle,
            "NODE_EXTRA_CA_CERTS": bundle,
            "PIP_CERT": bundle,
            "GIT_SSL_CAINFO": bundle,
        }


def _find_system_ca_bundle() -> Path | None:
    candidates: list[str | None] = [
        "/etc/ssl/certs/ca-certificates.crt",
        "/etc/pki/tls/certs/ca-bundle.crt",
        "/etc/ssl/cert.pem",
        ssl.get_default_verify_paths().cafile,
    ]
    for c in candidates:
        if not c:
            continue
        p = Path(c)
        try:
            if p.is_file() and p.stat().st_size > 0:
                return p
        except OSError:
            continue
    return None


def create_ephemeral_ca(
    ca_dir: str | Path,
    bundle_path: str | Path,
    *,
    openssl_bin: str | None = None,
) -> EphemeralCA | None:
    """Generate a fast per-run ECDSA P-256 Root CA + shared leaf key + combined CA bundle."""
    ossl = openssl_bin if openssl_bin is not None else shutil.which("openssl")
    if not ossl:
        return None

    cdir = Path(ca_dir)
    bpath = Path(bundle_path)
    try:
        cdir.mkdir(parents=True, exist_ok=True)
        os.chmod(cdir, 0o700)
        bpath.parent.mkdir(parents=True, exist_ok=True)

        ca_key = cdir / "ca.key"
        ca_crt = cdir / "ca.crt"
        leaf_key = cdir / "leaf.key"

        r_cakey = subprocess.run(
            [
                ossl,
                "ecparam",
                "-name",
                "prime256v1",
                "-genkey",
                "-noout",
                "-out",
                str(ca_key),
            ],
            capture_output=True,
            text=True,
            timeout=10,
        )
        if r_cakey.returncode != 0 or not ca_key.is_file():
            return None
        os.chmod(ca_key, 0o600)

        r_ca = subprocess.run(
            [
                ossl,
                "req",
                "-x509",
                "-new",
                "-sha256",
                "-key",
                str(ca_key),
                "-out",
                str(ca_crt),
                "-days",
                "1",
                "-subj",
                "/CN=installit Ephemeral Inspection CA",
                "-addext",
                "basicConstraints=critical,CA:TRUE",
                "-addext",
                "keyUsage=critical,keyCertSign,cRLSign",
                "-addext",
                "subjectKeyIdentifier=hash",
                "-addext",
                "authorityKeyIdentifier=keyid:always",
            ],
            capture_output=True,
            text=True,
            timeout=10,
        )
        if r_ca.returncode != 0 or not ca_crt.is_file():
            return None
        os.chmod(ca_crt, 0o644)

        r_leaf = subprocess.run(
            [
                ossl,
                "ecparam",
                "-name",
                "prime256v1",
                "-genkey",
                "-noout",
                "-out",
                str(leaf_key),
            ],
            capture_output=True,
            text=True,
            timeout=10,
        )
        if r_leaf.returncode != 0 or not leaf_key.is_file():
            return None
        os.chmod(leaf_key, 0o600)

        # Build combined CA bundle (system roots + ephemeral CA cert) readable by sandbox user
        parts: list[bytes] = []
        sys_bundle = _find_system_ca_bundle()
        if sys_bundle is not None:
            try:
                parts.append(sys_bundle.read_bytes())
            except OSError:
                pass
        parts.append(ca_crt.read_bytes())
        bpath.write_bytes(b"\n".join(p.rstrip(b"\n") for p in parts if p) + b"\n")
        os.chmod(bpath, 0o644)

        return EphemeralCA(
            ca_cert_path=ca_crt,
            ca_key_path=ca_key,
            leaf_key_path=leaf_key,
            bundle_path=bpath,
            work_dir=cdir,
        )
    except (OSError, subprocess.SubprocessError):
        return None


async def _upgrade_stream_to_tls(
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
    ssl_ctx: ssl.SSLContext,
    *,
    server_side: bool,
    server_hostname: str | None = None,
    timeout: float = 10.0,
) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
    """Upgrade an asyncio StreamReader/StreamWriter pair to TLS across Python 3.9–3.13."""
    if hasattr(writer, "start_tls"):
        await asyncio.wait_for(
            writer.start_tls(
                ssl_ctx,
                server_hostname=server_hostname if not server_side else None,
            ),
            timeout=timeout,
        )
        return reader, writer

    loop = asyncio.get_running_loop()
    transport = writer.transport
    protocol = transport.get_protocol()
    await writer.drain()
    new_transport = await asyncio.wait_for(
        loop.start_tls(
            transport,
            protocol,
            ssl_ctx,
            server_side=server_side,
            server_hostname=server_hostname if not server_side else None,
        ),
        timeout=timeout,
    )
    writer._transport = new_transport  # type: ignore[attr-defined]
    if hasattr(protocol, "_transport"):
        protocol._transport = new_transport  # type: ignore[attr-defined]
    return reader, writer


@dataclass
class ProxyConfig:
    host: str = "127.0.0.1"
    port: int = 0
    egress_rps: float = 5.0
    burst: int | None = None
    max_queued: int = 32
    max_concurrent: int = 32
    max_egress_bytes: int = 52_428_800  # 50 MiB
    max_ingress_bytes: int = 104_857_600  # 100 MiB
    connect_timeout_sec: float = 15.0
    io_timeout_sec: float = 30.0
    allow_hosts: set[str] | None = None
    allow_private_ips: bool = False
    ca_cert_path: Path | None = None
    ca_key_path: Path | None = None
    leaf_key_path: Path | None = None
    upstream_ssl_context: ssl.SSLContext | None = None


class EgressProxyServer:
    """Async HTTP & HTTPS CONNECT proxy enforcing SSRF, rate limits, and canary scanning."""

    def __init__(
        self,
        honeypot: HoneypotManager | None = None,
        on_event: EventCallback | None = None,
        config: ProxyConfig | None = None,
    ) -> None:
        self.honeypot = honeypot
        self.on_event = on_event
        self.config = config or ProxyConfig()
        self.limiter = TokenBucketRateLimiter(
            rps=self.config.egress_rps,
            burst=self.config.burst,
            max_queued=self.config.max_queued,
        )
        self.ssrf = SSRFGuard(
            allow_hosts=self.config.allow_hosts,
            allow_private_ips=self.config.allow_private_ips,
        )
        self._semaphore = asyncio.Semaphore(self.config.max_concurrent)
        self._server: asyncio.AbstractServer | None = None
        self._bound_port: int = 0
        self._total_egress_bytes: int = 0
        self._total_ingress_bytes: int = 0
        self._active_tasks: set[asyncio.Task[Any]] = set()
        self._active_writers: set[asyncio.StreamWriter] = set()
        self._leaf_cert_cache: dict[str, tuple[Path, Path]] = {}
        self._cert_lock = asyncio.Lock()
        self._openssl_bin: str | None = shutil.which("openssl")

    @property
    def port(self) -> int:
        return self._bound_port

    @property
    def proxy_url(self) -> str:
        return f"http://{self.config.host}:{self._bound_port}"

    def env_vars(self) -> dict[str, str]:
        url = self.proxy_url
        return {
            "HTTP_PROXY": url,
            "HTTPS_PROXY": url,
            "ALL_PROXY": url,
            "http_proxy": url,
            "https_proxy": url,
            "all_proxy": url,
            "NO_PROXY": "",
            "no_proxy": "",
        }

    async def start(self) -> int:
        self._server = await asyncio.start_server(
            self._handle_client_wrapper,
            host=self.config.host,
            port=self.config.port,
        )
        sock = self._server.sockets[0]
        self._bound_port = int(sock.getsockname()[1])
        return self._bound_port

    async def stop(self) -> None:
        server = self._server
        self._server = None
        if server is not None:
            server.close()
        # Close active writers and cancel active tunnel/request tasks BEFORE server.wait_closed()
        # (in Python 3.12+, server.wait_closed() waits for existing connections to finish).
        for w in list(self._active_writers):
            try:
                w.close()
            except Exception:
                pass
        self._active_writers.clear()
        tasks = list(self._active_tasks)
        for task in tasks:
            task.cancel()
        if tasks:
            try:
                await asyncio.wait_for(
                    asyncio.gather(*tasks, return_exceptions=True),
                    timeout=2.0,
                )
            except asyncio.TimeoutError:
                pass
        self._active_tasks.clear()
        if server is not None:
            try:
                await asyncio.wait_for(server.wait_closed(), timeout=2.0)
            except Exception:
                pass

    async def _emit(self, event_type: str, payload: dict[str, Any]) -> None:
        if self.on_event is None:
            return
        res = self.on_event(event_type, payload)
        if asyncio.iscoroutine(res):
            await res

    def _scan_canaries(self, *blobs: bytes | str) -> list[CanaryHit]:
        if self.honeypot is None:
            return []
        found: dict[str, CanaryHit] = {}
        for blob in blobs:
            if not blob:
                continue
            for hit in self.honeypot.scan_for_canaries(blob):
                found[hit.canary_id] = hit
        return list(found.values())

    async def _emit_canary_alerts(
        self,
        hits: list[CanaryHit],
        *,
        host: str,
        method: str,
        proto: str,
        path: str,
    ) -> None:
        for hit in hits:
            await self._emit(
                "alert.raised",
                {
                    "severity": "critical",
                    "category": "canary_exfiltration",
                    "title": f"Canary {hit.category.upper()} credential exfiltrated over {proto.upper()}",
                    "detail": (
                        f"Token from {hit.path} ({hit.encoding}-encoded) observed in "
                        f"{method} request to {host}{path}"
                    ),
                    "evidence": {
                        "canary_id": hit.canary_id,
                        "path": hit.path,
                        "host": host,
                        "encoding": hit.encoding,
                        "method": method,
                    },
                },
            )

    async def _handle_client_wrapper(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        task = asyncio.current_task()
        if task is not None:
            self._active_tasks.add(task)
        self._active_writers.add(writer)
        try:
            async with self._semaphore:
                await self._handle_client(reader, writer)
        except (asyncio.CancelledError, ConnectionResetError, BrokenPipeError):
            pass
        except Exception:
            pass
        finally:
            self._active_writers.discard(writer)
            try:
                writer.close()
                await asyncio.wait_for(writer.wait_closed(), timeout=1.0)
            except BaseException:
                pass
            if task is not None:
                self._active_tasks.discard(task)

    async def _send_simple_response(
        self, writer: asyncio.StreamWriter, status: int, reason: str, body: str
    ) -> None:
        raw = body.encode("utf-8")
        resp = (
            f"HTTP/1.1 {status} {reason}\r\n"
            f"Content-Type: text/plain; charset=utf-8\r\n"
            f"Content-Length: {len(raw)}\r\n"
            f"Connection: close\r\n\r\n"
        ).encode("ascii") + raw
        writer.write(resp)
        await writer.drain()

    async def _read_http_headers(
        self, reader: asyncio.StreamReader
    ) -> tuple[str, list[tuple[str, str]]] | None:
        try:
            req_line_b = await asyncio.wait_for(
                reader.readline(), timeout=self.config.io_timeout_sec
            )
        except asyncio.TimeoutError:
            return None
        if not req_line_b:
            return None
        req_line = req_line_b.decode("latin-1").strip()
        if not req_line:
            return None

        headers: list[tuple[str, str]] = []
        while True:
            line_b = await asyncio.wait_for(
                reader.readline(), timeout=self.config.io_timeout_sec
            )
            if not line_b or line_b in (b"\r\n", b"\n"):
                break
            line = line_b.decode("latin-1").rstrip("\r\n")
            if ":" in line:
                k, v = line.split(":", 1)
                headers.append((k.strip(), v.strip()))
            if len(headers) > 200:
                break
        return req_line, headers

    async def _read_http_body(
        self, reader: asyncio.StreamReader, headers: list[tuple[str, str]]
    ) -> bytes:
        hdr_map = {k.lower(): v for k, v in headers}
        te = hdr_map.get("transfer-encoding", "").lower()
        if "chunked" in te:
            buf = bytearray()
            while True:
                size_line = await asyncio.wait_for(
                    reader.readline(), timeout=self.config.io_timeout_sec
                )
                if not size_line:
                    break
                size_hex = size_line.split(b";", 1)[0].strip()
                chunk_size = int(size_hex, 16)
                if chunk_size == 0:
                    # consume trailing CRLF
                    await reader.readline()
                    break
                if len(buf) + chunk_size > self.config.max_egress_bytes:
                    raise ValueError("Egress body limit exceeded")
                data = await asyncio.wait_for(
                    reader.readexactly(chunk_size), timeout=self.config.io_timeout_sec
                )
                buf.extend(data)
                await reader.readline()  # trailing CRLF
            return bytes(buf)

        cl_str = hdr_map.get("content-length")
        if cl_str:
            length = max(0, int(cl_str))
            if length > self.config.max_egress_bytes:
                raise ValueError("Egress body limit exceeded")
            if length == 0:
                return b""
            return await asyncio.wait_for(
                reader.readexactly(length), timeout=self.config.io_timeout_sec
            )
        return b""

    async def _handle_client(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        parsed = await self._read_http_headers(reader)
        if parsed is None:
            return
        req_line, headers = parsed
        parts = req_line.split()
        if len(parts) < 3:
            await self._send_simple_response(writer, 400, "Bad Request", "Malformed request line")
            return
        method, target, version = parts[0].upper(), parts[1], parts[2]
        if method == "CONNECT":
            await self._handle_connect(target, headers, reader, writer)
        else:
            await self._handle_http(method, target, version, headers, reader, writer)

    async def _handle_connect(
        self,
        target: str,
        headers: list[tuple[str, str]],
        client_reader: asyncio.StreamReader,
        client_writer: asyncio.StreamWriter,
    ) -> None:
        # Parse host:port
        if target.startswith("[") and "]:" in target:
            host, port_s = target[1:].split("]:", 1)
        elif ":" in target:
            host, port_s = target.rsplit(":", 1)
        else:
            host, port_s = target, "443"
        try:
            port = int(port_s)
        except ValueError:
            await self._send_simple_response(client_writer, 400, "Bad Request", "Invalid CONNECT port")
            return

        header_blob = "\r\n".join(f"{k}: {v}" for k, v in headers)
        canary_hits = self._scan_canaries(target, header_blob)
        canary_ids = [h.canary_id for h in canary_hits]
        if canary_hits:
            await self._emit_canary_alerts(
                canary_hits, host=host, method="CONNECT", proto="https", path="/"
            )

        allowed, ip, reason = await self.ssrf.check_and_resolve(host, port)
        if not allowed:
            is_dns_error = reason.startswith("DNS ")
            if is_dns_error:
                await self._send_simple_response(
                    client_writer, 502, "Bad Gateway", f"Upstream DNS error: {reason}"
                )
            else:
                await self._send_simple_response(
                    client_writer, 403, "Forbidden", f"Blocked egress: {reason}"
                )
            await self._emit(
                "network.request",
                {
                    "pid": 0,
                    "proto": "https",
                    "method": "CONNECT",
                    "host": host,
                    "ip": ip,
                    "port": port,
                    "path": "/",
                    "status": 502 if is_dns_error else 403,
                    "req_bytes": len(header_blob),
                    "res_bytes": 0,
                    "queued_ms": 0,
                    "rate_limited": False,
                    "blocked": not is_dns_error,
                    "canary_leaked": canary_ids,
                },
            )
            if not is_dns_error:
                await self._emit(
                    "alert.raised",
                    {
                        "severity": "high",
                        "category": "blocked_egress",
                        "title": f"Blocked egress CONNECT to {host}:{port}",
                        "detail": reason,
                        "evidence": {"host": host, "ip": ip, "port": port, "method": "CONNECT"},
                    },
                )
            return

        queued_ms, rate_limited = await self.limiter.acquire()
        if rate_limited:
            await self._send_simple_response(
                client_writer, 429, "Too Many Requests", "Proxy rate limit queue full"
            )
            await self._emit(
                "network.request",
                {
                    "pid": 0,
                    "proto": "https",
                    "method": "CONNECT",
                    "host": host,
                    "ip": ip,
                    "port": port,
                    "path": "/",
                    "status": 429,
                    "req_bytes": len(header_blob),
                    "res_bytes": 0,
                    "queued_ms": queued_ms,
                    "rate_limited": True,
                    "blocked": True,
                    "canary_leaked": canary_ids,
                },
            )
            return

        # If ephemeral CA is configured, perform TLS MITM to inspect decrypted HTTPS payloads
        if self._mitm_enabled():
            await self._handle_connect_mitm(
                host=host,
                ip=ip,
                port=port,
                header_blob=header_blob,
                queued_ms=queued_ms,
                canary_hits=canary_hits,
                canary_ids=canary_ids,
                client_reader=client_reader,
                client_writer=client_writer,
            )
            return

        await self._handle_connect_tunnel(
            host=host,
            ip=ip,
            port=port,
            header_blob=header_blob,
            queued_ms=queued_ms,
            canary_hits=canary_hits,
            canary_ids=canary_ids,
            client_reader=client_reader,
            client_writer=client_writer,
        )

    def _mitm_enabled(self) -> bool:
        return bool(
            self._openssl_bin
            and self.config.ca_cert_path
            and self.config.ca_key_path
            and self.config.ca_cert_path.is_file()
            and self.config.ca_key_path.is_file()
        )

    async def _get_or_mint_leaf_cert(self, host: str) -> tuple[Path, Path]:
        """Dynamically mint (and cache) an ECDSA P-256 leaf cert signed by the run CA."""
        clean = host.strip().strip("[]").lower()
        cached = self._leaf_cert_cache.get(clean)
        if cached is not None and cached[0].is_file() and cached[1].is_file():
            return cached

        async with self._cert_lock:
            cached = self._leaf_cert_cache.get(clean)
            if cached is not None and cached[0].is_file() and cached[1].is_file():
                return cached

            assert self.config.ca_cert_path is not None
            assert self.config.ca_key_path is not None
            assert self._openssl_bin is not None

            cert_dir = self.config.ca_cert_path.parent
            host_hash = hashlib.sha256(clean.encode("utf-8")).hexdigest()[:16]
            leaf_crt = cert_dir / f"leaf_{host_hash}.crt"
            leaf_key = self.config.leaf_key_path or (cert_dir / "leaf.key")
            csr_path = cert_dir / f"leaf_{host_hash}.csr"
            ext_path = cert_dir / f"leaf_{host_hash}.ext"

            def _mint_sync() -> None:
                if not leaf_key.is_file():
                    subprocess.run(
                        [
                            self._openssl_bin,  # type: ignore[list-item]
                            "ecparam",
                            "-name",
                            "prime256v1",
                            "-genkey",
                            "-noout",
                            "-out",
                            str(leaf_key),
                        ],
                        check=True,
                        capture_output=True,
                        timeout=10,
                    )
                    os.chmod(leaf_key, 0o600)

                try:
                    ipaddress.ip_address(clean)
                    san_line = f"subjectAltName=IP:{clean}"
                except ValueError:
                    san_line = f"subjectAltName=DNS:{clean}"

                ext_path.write_text(
                    f"{san_line}\n"
                    "basicConstraints=critical,CA:FALSE\n"
                    "keyUsage=critical,digitalSignature\n"
                    "extendedKeyUsage=serverAuth\n"
                    "subjectKeyIdentifier=hash\n"
                    "authorityKeyIdentifier=keyid,issuer\n",
                    encoding="utf-8",
                )
                cn = clean[:64] if clean else "localhost"
                subprocess.run(
                    [
                        self._openssl_bin,  # type: ignore[list-item]
                        "req",
                        "-new",
                        "-key",
                        str(leaf_key),
                        "-out",
                        str(csr_path),
                        "-subj",
                        f"/CN={cn}",
                    ],
                    check=True,
                    capture_output=True,
                    timeout=10,
                )
                serial_hex = "0x" + secrets.token_hex(8)
                subprocess.run(
                    [
                        self._openssl_bin,  # type: ignore[list-item]
                        "x509",
                        "-req",
                        "-sha256",
                        "-in",
                        str(csr_path),
                        "-CA",
                        str(self.config.ca_cert_path),
                        "-CAkey",
                        str(self.config.ca_key_path),
                        "-set_serial",
                        serial_hex,
                        "-out",
                        str(leaf_crt),
                        "-days",
                        "1",
                        "-extfile",
                        str(ext_path),
                    ],
                    check=True,
                    capture_output=True,
                    timeout=10,
                )
                for tmp_f in (csr_path, ext_path):
                    try:
                        tmp_f.unlink()
                    except OSError:
                        pass

            loop = asyncio.get_running_loop()
            await loop.run_in_executor(None, _mint_sync)
            self._leaf_cert_cache[clean] = (leaf_crt, leaf_key)
            return leaf_crt, leaf_key

    async def _forward_upstream_response(
        self,
        *,
        method: str,
        up_reader: asyncio.StreamReader,
        client_writer: asyncio.StreamWriter,
    ) -> tuple[int, int, bool]:
        """Stream one HTTP/1.1 response from upstream to client.

        Returns (status_code, res_bytes, upstream_closed).
        """
        status_line = await asyncio.wait_for(
            up_reader.readline(), timeout=self.config.io_timeout_sec
        )
        if not status_line:
            return 502, 0, True

        status_code = 502
        sparts = status_line.decode("latin-1", errors="ignore").split()
        if len(sparts) >= 2 and sparts[1].isdigit():
            status_code = int(sparts[1])

        resp_hdr_lines: list[bytes] = [status_line]
        resp_hdr_map: dict[str, str] = {}
        while True:
            hl = await asyncio.wait_for(up_reader.readline(), timeout=self.config.io_timeout_sec)
            if not hl:
                break
            resp_hdr_lines.append(hl)
            if hl in (b"\r\n", b"\n"):
                break
            decoded = hl.decode("latin-1", errors="ignore").rstrip("\r\n")
            if ":" in decoded:
                k, v = decoded.split(":", 1)
                resp_hdr_map[k.strip().lower()] = v.strip()
            if len(resp_hdr_lines) > 250:
                break

        head_blob = b"".join(resp_hdr_lines)
        client_writer.write(head_blob)
        await client_writer.drain()
        res_bytes = len(head_blob)
        self._total_ingress_bytes += res_bytes

        no_body = method == "HEAD" or status_code in (204, 304) or (100 <= status_code < 200)
        te = resp_hdr_map.get("transfer-encoding", "").lower()
        cl_raw = resp_hdr_map.get("content-length")
        resp_conn = resp_hdr_map.get("connection", "").lower()
        upstream_closed = "close" in resp_conn

        if no_body:
            return status_code, res_bytes, upstream_closed

        if "chunked" in te:
            while True:
                sz_line = await asyncio.wait_for(
                    up_reader.readline(), timeout=self.config.io_timeout_sec
                )
                if not sz_line:
                    upstream_closed = True
                    break
                client_writer.write(sz_line)
                res_bytes += len(sz_line)
                self._total_ingress_bytes += len(sz_line)
                sz_token = sz_line.split(b";", 1)[0].strip()
                try:
                    chunk_sz = int(sz_token, 16)
                except ValueError:
                    upstream_closed = True
                    break
                if chunk_sz == 0:
                    # Forward trailing headers + final CRLF
                    while True:
                        trl = await asyncio.wait_for(
                            up_reader.readline(), timeout=self.config.io_timeout_sec
                        )
                        if not trl:
                            upstream_closed = True
                            break
                        client_writer.write(trl)
                        res_bytes += len(trl)
                        self._total_ingress_bytes += len(trl)
                        if trl in (b"\r\n", b"\n"):
                            break
                    await client_writer.drain()
                    break

                remaining = chunk_sz + 2  # include trailing \r\n
                while remaining > 0:
                    data = await asyncio.wait_for(
                        up_reader.read(min(16384, remaining)),
                        timeout=self.config.io_timeout_sec,
                    )
                    if not data:
                        upstream_closed = True
                        break
                    remaining -= len(data)
                    res_bytes += len(data)
                    self._total_ingress_bytes += len(data)
                    client_writer.write(data)
                    await client_writer.drain()
                    if self._total_ingress_bytes > self.config.max_ingress_bytes:
                        upstream_closed = True
                        break
                if upstream_closed:
                    break
            return status_code, res_bytes, upstream_closed

        if cl_raw is not None:
            try:
                remaining = max(0, int(cl_raw))
            except ValueError:
                remaining = 0
            while remaining > 0:
                data = await asyncio.wait_for(
                    up_reader.read(min(16384, remaining)),
                    timeout=self.config.io_timeout_sec,
                )
                if not data:
                    upstream_closed = True
                    break
                remaining -= len(data)
                res_bytes += len(data)
                self._total_ingress_bytes += len(data)
                client_writer.write(data)
                await client_writer.drain()
                if self._total_ingress_bytes > self.config.max_ingress_bytes:
                    upstream_closed = True
                    break
            return status_code, res_bytes, upstream_closed

        # Close-delimited body (no Content-Length or chunked)
        upstream_closed = True
        while True:
            data = await asyncio.wait_for(
                up_reader.read(16384), timeout=self.config.io_timeout_sec
            )
            if not data:
                break
            res_bytes += len(data)
            self._total_ingress_bytes += len(data)
            client_writer.write(data)
            await client_writer.drain()
            if self._total_ingress_bytes > self.config.max_ingress_bytes:
                break
        return status_code, res_bytes, upstream_closed

    async def _handle_connect_mitm(
        self,
        *,
        host: str,
        ip: str,
        port: int,
        header_blob: str,
        queued_ms: int,
        canary_hits: list[CanaryHit],
        canary_ids: list[str],
        client_reader: asyncio.StreamReader,
        client_writer: asyncio.StreamWriter,
    ) -> None:
        """Terminate client TLS with ephemeral CA, inspect inner HTTP/1.1 requests, and forward over upstream TLS."""
        up_ssl_ctx = self.config.upstream_ssl_context or ssl.create_default_context()

        async def _open_upstream_tls() -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
            return await asyncio.wait_for(
                asyncio.open_connection(
                    ip,
                    port,
                    ssl=up_ssl_ctx,
                    server_hostname=host,
                ),
                timeout=self.config.connect_timeout_sec,
            )

        up_reader: asyncio.StreamReader | None = None
        up_writer: asyncio.StreamWriter | None = None
        try:
            up_reader, up_writer = await _open_upstream_tls()
        except ssl.SSLError:
            # Upstream is not speaking TLS (e.g. non-HTTPS protocol); fall back to opaque tunnel
            await self._handle_connect_tunnel(
                host=host,
                ip=ip,
                port=port,
                header_blob=header_blob,
                queued_ms=queued_ms,
                canary_hits=canary_hits,
                canary_ids=canary_ids,
                client_reader=client_reader,
                client_writer=client_writer,
            )
            return
        except Exception as exc:
            await self._send_simple_response(
                client_writer, 502, "Bad Gateway", f"Upstream TLS connection failed: {exc}"
            )
            await self._emit(
                "network.request",
                {
                    "pid": 0,
                    "proto": "https",
                    "method": "CONNECT",
                    "host": host,
                    "ip": ip,
                    "port": port,
                    "path": "/",
                    "status": 502,
                    "req_bytes": len(header_blob),
                    "res_bytes": 0,
                    "queued_ms": queued_ms,
                    "rate_limited": False,
                    "blocked": False,
                    "canary_leaked": canary_ids,
                },
            )
            return

        self._active_writers.add(up_writer)
        try:
            leaf_crt, leaf_key = await self._get_or_mint_leaf_cert(host)
            srv_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            srv_ctx.minimum_version = ssl.TLSVersion.TLSv1_2
            srv_ctx.load_cert_chain(certfile=str(leaf_crt), keyfile=str(leaf_key))
            try:
                srv_ctx.set_alpn_protocols(["http/1.1"])
            except NotImplementedError:
                pass
        except Exception:
            # Cert minting failed; fall back cleanly without crashing
            self._active_writers.discard(up_writer)
            try:
                up_writer.close()
                await asyncio.wait_for(up_writer.wait_closed(), timeout=1.0)
            except BaseException:
                pass
            await self._handle_connect_tunnel(
                host=host,
                ip=ip,
                port=port,
                header_blob=header_blob,
                queued_ms=queued_ms,
                canary_hits=canary_hits,
                canary_ids=canary_ids,
                client_reader=client_reader,
                client_writer=client_writer,
            )
            return

        client_writer.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        await client_writer.drain()

        # Perform client TLS handshake
        try:
            client_reader, client_writer = await _upgrade_stream_to_tls(
                client_reader,
                client_writer,
                srv_ctx,
                server_side=True,
                timeout=self.config.connect_timeout_sec,
            )
        except Exception:
            # Cert-pinned client rejected our ephemeral CA or closed cleanly
            self._active_writers.discard(up_writer)
            try:
                up_writer.close()
                await asyncio.wait_for(up_writer.wait_closed(), timeout=1.0)
            except BaseException:
                pass
            await self._emit(
                "network.request",
                {
                    "pid": 0,
                    "proto": "https",
                    "method": "CONNECT",
                    "host": host,
                    "ip": ip,
                    "port": port,
                    "path": "/",
                    "status": 200,
                    "req_bytes": len(header_blob),
                    "res_bytes": 0,
                    "queued_ms": queued_ms,
                    "rate_limited": False,
                    "blocked": False,
                    "canary_leaked": canary_ids,
                },
            )
            return

        first_req = True
        try:
            while True:
                parsed_req = await self._read_http_headers(client_reader)
                if parsed_req is None:
                    break
                req_line, req_headers = parsed_req
                parts = req_line.split()
                if len(parts) < 2:
                    break
                inner_method = parts[0].upper()
                inner_target = parts[1]
                inner_version = parts[2] if len(parts) >= 3 else "HTTP/1.1"

                hdr_map = {k.lower(): v for k, v in req_headers}
                inner_host = host
                if "host" in hdr_map and hdr_map["host"].strip():
                    h_raw = hdr_map["host"].strip()
                    if h_raw.startswith("[") and "]" in h_raw:
                        inner_host = h_raw[1:].split("]", 1)[0]
                    elif ":" in h_raw:
                        inner_host = h_raw.rsplit(":", 1)[0]
                    else:
                        inner_host = h_raw

                inner_path = inner_target if inner_target.startswith("/") else "/" + inner_target
                try:
                    req_body = await self._read_http_body(client_reader, req_headers)
                except ValueError as exc:
                    await self._send_simple_response(client_writer, 413, "Payload Too Large", str(exc))
                    break

                req_hdr_blob = "\r\n".join(f"{k}: {v}" for k, v in req_headers)
                req_bytes = len(req_body) + len(req_hdr_blob) + len(inner_target)

                # Scan decrypted URL, headers, and body for canary tokens!
                inner_hits = self._scan_canaries(inner_target, inner_path, req_hdr_blob, req_body)
                inner_canary_ids = list(
                    dict.fromkeys(list(canary_ids) + [h.canary_id for h in inner_hits])
                )
                if inner_hits:
                    await self._emit_canary_alerts(
                        inner_hits,
                        host=inner_host,
                        method=inner_method,
                        proto="https",
                        path=inner_path,
                    )

                if self._total_egress_bytes + req_bytes > self.config.max_egress_bytes:
                    await self._send_simple_response(
                        client_writer,
                        413,
                        "Payload Too Large",
                        "Sandbox total egress byte budget exceeded",
                    )
                    await self._emit(
                        "network.request",
                        {
                            "pid": 0,
                            "proto": "https",
                            "method": inner_method,
                            "host": inner_host,
                            "ip": ip,
                            "port": port,
                            "path": inner_path,
                            "status": 413,
                            "req_bytes": req_bytes,
                            "res_bytes": 0,
                            "queued_ms": queued_ms if first_req else 0,
                            "rate_limited": False,
                            "blocked": True,
                            "canary_leaked": inner_canary_ids,
                        },
                    )
                    break
                self._total_egress_bytes += req_bytes

                req_queued_ms = queued_ms if first_req else 0
                if not first_req:
                    req_queued_ms, req_rl = await self.limiter.acquire()
                    if req_rl:
                        await self._send_simple_response(
                            client_writer, 429, "Too Many Requests", "Proxy rate limit queue full"
                        )
                        await self._emit(
                            "network.request",
                            {
                                "pid": 0,
                                "proto": "https",
                                "method": inner_method,
                                "host": inner_host,
                                "ip": ip,
                                "port": port,
                                "path": inner_path,
                                "status": 429,
                                "req_bytes": req_bytes,
                                "res_bytes": 0,
                                "queued_ms": req_queued_ms,
                                "rate_limited": True,
                                "blocked": True,
                                "canary_leaked": inner_canary_ids,
                            },
                        )
                        break
                first_req = False

                # Reopen upstream TLS if previous keep-alive turn closed upstream
                if up_writer is None or up_reader is None or up_reader.at_eof():
                    if up_writer is not None:
                        self._active_writers.discard(up_writer)
                        try:
                            up_writer.close()
                        except Exception:
                            pass
                    try:
                        up_reader, up_writer = await _open_upstream_tls()
                        self._active_writers.add(up_writer)
                    except Exception as exc:
                        await self._send_simple_response(
                            client_writer, 502, "Bad Gateway", f"Upstream reconnect failed: {exc}"
                        )
                        break

                client_wants_close = (
                    "close" in hdr_map.get("connection", "").lower()
                    or inner_version.upper() == "HTTP/1.0"
                )

                out_headers: list[tuple[str, str]] = []
                has_host = False
                for k, v in req_headers:
                    kl = k.lower()
                    if kl in {"proxy-connection", "transfer-encoding", "content-length"}:
                        continue
                    if kl == "host":
                        has_host = True
                    out_headers.append((k, v))
                if not has_host:
                    host_val = inner_host if port == 443 else f"{inner_host}:{port}"
                    out_headers.append(("Host", host_val))
                if req_body or inner_method in {"POST", "PUT", "PATCH"}:
                    out_headers.append(("Content-Length", str(len(req_body))))

                req_wire = (
                    f"{inner_method} {inner_target} {inner_version}\r\n"
                    + "".join(f"{k}: {v}\r\n" for k, v in out_headers)
                    + "\r\n"
                ).encode("latin-1") + req_body

                status_code = 502
                res_bytes = 0
                upstream_closed = True
                try:
                    up_writer.write(req_wire)
                    await up_writer.drain()
                    status_code, res_bytes, upstream_closed = await self._forward_upstream_response(
                        method=inner_method,
                        up_reader=up_reader,
                        client_writer=client_writer,
                    )
                except asyncio.CancelledError:
                    raise
                except Exception:
                    upstream_closed = True

                await self._emit(
                    "network.request",
                    {
                        "pid": 0,
                        "proto": "https",
                        "method": inner_method,
                        "host": inner_host,
                        "ip": ip,
                        "port": port,
                        "path": inner_path,
                        "status": status_code,
                        "req_bytes": req_bytes,
                        "res_bytes": res_bytes,
                        "queued_ms": req_queued_ms,
                        "rate_limited": False,
                        "blocked": False,
                        "canary_leaked": inner_canary_ids,
                    },
                )

                if upstream_closed:
                    self._active_writers.discard(up_writer)
                    try:
                        up_writer.close()
                        await asyncio.wait_for(up_writer.wait_closed(), timeout=1.0)
                    except BaseException:
                        pass
                    up_writer = None
                    up_reader = None

                if client_wants_close:
                    break
        except asyncio.CancelledError:
            raise
        except Exception:
            pass
        finally:
            if up_writer is not None:
                self._active_writers.discard(up_writer)
                try:
                    up_writer.close()
                    await asyncio.wait_for(up_writer.wait_closed(), timeout=1.0)
                except BaseException:
                    pass

    async def _handle_connect_tunnel(
        self,
        *,
        host: str,
        ip: str,
        port: int,
        header_blob: str,
        queued_ms: int,
        canary_hits: list[CanaryHit],
        canary_ids: list[str],
        client_reader: asyncio.StreamReader,
        client_writer: asyncio.StreamWriter,
    ) -> None:
        try:
            up_reader, up_writer = await asyncio.wait_for(
                asyncio.open_connection(ip, port),
                timeout=self.config.connect_timeout_sec,
            )
        except Exception as exc:
            await self._send_simple_response(
                client_writer, 502, "Bad Gateway", f"Upstream connection failed: {exc}"
            )
            await self._emit(
                "network.request",
                {
                    "pid": 0,
                    "proto": "https",
                    "method": "CONNECT",
                    "host": host,
                    "ip": ip,
                    "port": port,
                    "path": "/",
                    "status": 502,
                    "req_bytes": len(header_blob),
                    "res_bytes": 0,
                    "queued_ms": queued_ms,
                    "rate_limited": False,
                    "blocked": False,
                    "canary_leaked": canary_ids,
                },
            )
            return

        client_writer.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        await client_writer.drain()

        req_bytes = 0
        res_bytes = 0
        tunnel_canaries: dict[str, CanaryHit] = {h.canary_id: h for h in canary_hits}

        async def _pipe(
            src: asyncio.StreamReader,
            dst: asyncio.StreamWriter,
            *,
            is_egress: bool,
        ) -> None:
            nonlocal req_bytes, res_bytes
            try:
                while True:
                    chunk = await asyncio.wait_for(
                        src.read(16384), timeout=self.config.io_timeout_sec
                    )
                    if not chunk:
                        break
                    if is_egress:
                        req_bytes += len(chunk)
                        self._total_egress_bytes += len(chunk)
                        if self._total_egress_bytes > self.config.max_egress_bytes:
                            break
                        for hit in self._scan_canaries(chunk):
                            if hit.canary_id not in tunnel_canaries:
                                tunnel_canaries[hit.canary_id] = hit
                                await self._emit_canary_alerts(
                                    [hit], host=host, method="CONNECT", proto="https", path="/"
                                )
                    else:
                        res_bytes += len(chunk)
                        self._total_ingress_bytes += len(chunk)
                        if self._total_ingress_bytes > self.config.max_ingress_bytes:
                            break
                    dst.write(chunk)
                    await dst.drain()
            except Exception:
                pass
            finally:
                try:
                    dst.write_eof()
                except Exception:
                    pass

        self._active_writers.add(up_writer)
        t_egress = asyncio.create_task(_pipe(client_reader, up_writer, is_egress=True))
        t_ingress = asyncio.create_task(_pipe(up_reader, client_writer, is_egress=False))
        try:
            await asyncio.gather(t_egress, t_ingress)
        except asyncio.CancelledError:
            t_egress.cancel()
            t_ingress.cancel()
            await asyncio.gather(t_egress, t_ingress, return_exceptions=True)
            raise
        finally:
            self._active_writers.discard(up_writer)
            for t in (t_egress, t_ingress):
                if not t.done():
                    t.cancel()
            try:
                up_writer.close()
                await asyncio.wait_for(up_writer.wait_closed(), timeout=1.0)
            except BaseException:
                pass

        await self._emit(
            "network.request",
            {
                "pid": 0,
                "proto": "https",
                "method": "CONNECT",
                "host": host,
                "ip": ip,
                "port": port,
                "path": "/",
                "status": 200,
                "req_bytes": req_bytes,
                "res_bytes": res_bytes,
                "queued_ms": queued_ms,
                "rate_limited": False,
                "blocked": False,
                "canary_leaked": list(tunnel_canaries.keys()),
            },
        )

    async def _handle_http(
        self,
        method: str,
        target: str,
        version: str,
        headers: list[tuple[str, str]],
        client_reader: asyncio.StreamReader,
        client_writer: asyncio.StreamWriter,
    ) -> None:
        hdr_map = {k.lower(): v for k, v in headers}
        if target.startswith("http://") or target.startswith("https://"):
            parsed = urllib.parse.urlsplit(target)
            scheme = parsed.scheme.lower()
            host = parsed.hostname or ""
            port = parsed.port or (443 if scheme == "https" else 80)
            path = parsed.path or "/"
            if parsed.query:
                path = f"{path}?{parsed.query}"
        else:
            scheme = "http"
            host_hdr = hdr_map.get("host", "")
            if host_hdr.startswith("[") and "]:" in host_hdr:
                host, port_s = host_hdr[1:].split("]:", 1)
                port = int(port_s)
            elif ":" in host_hdr:
                host, port_s = host_hdr.rsplit(":", 1)
                port = int(port_s)
            else:
                host = host_hdr.strip("[]")
                port = 80
            path = target if target.startswith("/") else "/" + target

        try:
            body = await self._read_http_body(client_reader, headers)
        except ValueError as exc:
            await self._send_simple_response(client_writer, 413, "Payload Too Large", str(exc))
            return

        header_blob = "\r\n".join(f"{k}: {v}" for k, v in headers)
        req_bytes = len(body) + len(header_blob) + len(target)

        # Scan URL, headers, and body for canary tokens!
        canary_hits = self._scan_canaries(target, path, header_blob, body)
        canary_ids = [h.canary_id for h in canary_hits]
        if canary_hits:
            await self._emit_canary_alerts(
                canary_hits, host=host, method=method, proto=scheme, path=path
            )

        # SSRF & abuse check
        allowed, ip, reason = await self.ssrf.check_and_resolve(host, port)
        if not allowed:
            is_dns_error = reason.startswith("DNS ")
            if is_dns_error:
                await self._send_simple_response(
                    client_writer, 502, "Bad Gateway", f"Upstream DNS error: {reason}"
                )
            else:
                await self._send_simple_response(
                    client_writer, 403, "Forbidden", f"Blocked egress: {reason}"
                )
            await self._emit(
                "network.request",
                {
                    "pid": 0,
                    "proto": "https" if scheme == "https" else "http",
                    "method": method,
                    "host": host,
                    "ip": ip,
                    "port": port,
                    "path": path,
                    "status": 502 if is_dns_error else 403,
                    "req_bytes": req_bytes,
                    "res_bytes": 0,
                    "queued_ms": 0,
                    "rate_limited": False,
                    "blocked": not is_dns_error,
                    "canary_leaked": canary_ids,
                },
            )
            if not is_dns_error:
                await self._emit(
                    "alert.raised",
                    {
                        "severity": "high",
                        "category": "blocked_egress",
                        "title": f"Blocked egress {method} to {host}:{port}",
                        "detail": reason,
                        "evidence": {"host": host, "ip": ip, "port": port, "path": path},
                    },
                )
            return

        # Enforce total egress budget
        if self._total_egress_bytes + req_bytes > self.config.max_egress_bytes:
            await self._send_simple_response(
                client_writer, 413, "Payload Too Large", "Sandbox total egress byte budget exceeded"
            )
            await self._emit(
                "network.request",
                {
                    "pid": 0,
                    "proto": "https" if scheme == "https" else "http",
                    "method": method,
                    "host": host,
                    "ip": ip,
                    "port": port,
                    "path": path,
                    "status": 413,
                    "req_bytes": req_bytes,
                    "res_bytes": 0,
                    "queued_ms": 0,
                    "rate_limited": False,
                    "blocked": True,
                    "canary_leaked": canary_ids,
                },
            )
            return
        self._total_egress_bytes += req_bytes

        # Rate-limit token acquisition
        queued_ms, rate_limited = await self.limiter.acquire()
        if rate_limited:
            await self._send_simple_response(
                client_writer, 429, "Too Many Requests", "Proxy rate limit queue full"
            )
            await self._emit(
                "network.request",
                {
                    "pid": 0,
                    "proto": "https" if scheme == "https" else "http",
                    "method": method,
                    "host": host,
                    "ip": ip,
                    "port": port,
                    "path": path,
                    "status": 429,
                    "req_bytes": req_bytes,
                    "res_bytes": 0,
                    "queued_ms": queued_ms,
                    "rate_limited": True,
                    "blocked": True,
                    "canary_leaked": canary_ids,
                },
            )
            return

        # Forward upstream
        ssl_ctx = ssl.create_default_context() if scheme == "https" else None
        try:
            up_reader, up_writer = await asyncio.wait_for(
                asyncio.open_connection(
                    ip,
                    port,
                    ssl=ssl_ctx,
                    server_hostname=host if scheme == "https" else None,
                ),
                timeout=self.config.connect_timeout_sec,
            )
        except Exception as exc:
            await self._send_simple_response(
                client_writer, 502, "Bad Gateway", f"Upstream connection failed: {exc}"
            )
            await self._emit(
                "network.request",
                {
                    "pid": 0,
                    "proto": "https" if scheme == "https" else "http",
                    "method": method,
                    "host": host,
                    "ip": ip,
                    "port": port,
                    "path": path,
                    "status": 502,
                    "req_bytes": req_bytes,
                    "res_bytes": 0,
                    "queued_ms": queued_ms,
                    "rate_limited": False,
                    "blocked": False,
                    "canary_leaked": canary_ids,
                },
            )
            return

        # Rebuild request headers (strip hop-by-hop proxy headers, force Connection: close)
        out_headers: list[tuple[str, str]] = []
        has_host = False
        for k, v in headers:
            kl = k.lower()
            if kl in {"proxy-connection", "connection", "transfer-encoding", "content-length"}:
                continue
            if kl == "host":
                has_host = True
            out_headers.append((k, v))
        if not has_host:
            host_val = host if port in (80, 443) else f"{host}:{port}"
            out_headers.append(("Host", host_val))
        if body:
            out_headers.append(("Content-Length", str(len(body))))
        out_headers.append(("Connection", "close"))

        req_wire = (
            f"{method} {path} HTTP/1.1\r\n"
            + "".join(f"{k}: {v}\r\n" for k, v in out_headers)
            + "\r\n"
        ).encode("latin-1") + body

        status_code = 502
        res_bytes = 0
        try:
            up_writer.write(req_wire)
            await up_writer.drain()

            # Read response status line
            status_line = await asyncio.wait_for(
                up_reader.readline(), timeout=self.config.io_timeout_sec
            )
            if status_line:
                sparts = status_line.decode("latin-1", errors="ignore").split()
                if len(sparts) >= 2 and sparts[1].isdigit():
                    status_code = int(sparts[1])
                client_writer.write(status_line)
                res_bytes += len(status_line)

                while True:
                    chunk = await asyncio.wait_for(
                        up_reader.read(16384), timeout=self.config.io_timeout_sec
                    )
                    if not chunk:
                        break
                    res_bytes += len(chunk)
                    self._total_ingress_bytes += len(chunk)
                    if self._total_ingress_bytes > self.config.max_ingress_bytes:
                        break
                    client_writer.write(chunk)
                    await client_writer.drain()
        except Exception:
            pass
        finally:
            try:
                up_writer.close()
                await up_writer.wait_closed()
            except Exception:
                pass

        await self._emit(
            "network.request",
            {
                "pid": 0,
                "proto": "https" if scheme == "https" else "http",
                "method": method,
                "host": host,
                "ip": ip,
                "port": port,
                "path": path,
                "status": status_code,
                "req_bytes": req_bytes,
                "res_bytes": res_bytes,
                "queued_ms": queued_ms,
                "rate_limited": False,
                "blocked": False,
                "canary_leaked": canary_ids,
            },
        )
