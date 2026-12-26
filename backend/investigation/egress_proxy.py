"""Local SSRF-enforcing, pinned-IP HTTP/CONNECT egress proxy.

Eliminates DNS-rebinding TOCTOU windows for both HTTPX pre-flight requests and
Playwright Chromium (including subresource 30x redirects, iframes, scripts,
images, XHR/fetch, and CONNECT tunnels):

1. Parses and normalizes destination host/port strictly.
2. Enforces allowed HTTP/HTTPS methods (GET/HEAD only on forwarded HTTP) and ports.
3. Resolves DNS once at connect time through BoundedDnsResolver.
4. Validates EVERY returned A/AAAA address against SSRF policy (fails closed on mixed answers).
5. Connects directly to the EXACT validated IP literal (zero second hostname lookup),
   preserving the original Host header (HTTP) and TLS SNI (CONNECT tunnel).
6. Enforces strict connect/read timeouts, Connection: close, and byte-size caps.
"""

from __future__ import annotations

import asyncio
import ipaddress
import logging
from dataclasses import dataclass, field
from datetime import datetime, timezone
from urllib.parse import urlsplit

from backend.investigation.url_safety import (
    BLOCKED_HOSTNAMES,
    DEFAULT_SAFETY_POLICY,
    BoundedDnsResolver,
    DnsResolver,
    NetworkSafetyPolicy,
    UrlSafetyError,
    default_dns_resolver,
    is_ip_blocked,
    normalize_url,
)

logger = logging.getLogger(__name__)

ALLOWED_FORWARD_METHODS = frozenset({"GET", "HEAD"})
MAX_HEADER_BYTES = 65_536
HOP_BY_HOP_HEADERS = frozenset(
    {
        "connection",
        "keep-alive",
        "proxy-authenticate",
        "proxy-authorization",
        "proxy-connection",
        "te",
        "trailer",
        "transfer-encoding",
        "upgrade",
    }
)


class EgressProxyError(Exception):
    """Raised when the local SSRF-enforcing egress proxy cannot start or operate."""


@dataclass(frozen=True)
class ProxyBlockedEvent:
    """Structured record of an outbound request blocked by the egress proxy."""

    url: str
    method: str
    reason: str
    timestamp: datetime = field(default_factory=lambda: datetime.now(timezone.utc))


def _parse_connect_authority(authority: str) -> tuple[str, int]:
    """Parse CONNECT host:port safely without letting ambiguous brackets bypass validation."""
    raw = authority.strip()
    if not raw or any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in raw):
        raise UrlSafetyError("INVALID_URL", "Invalid CONNECT authority.")
    try:
        parsed = urlsplit(f"https://{raw}/")
    except ValueError as exc:
        raise UrlSafetyError("INVALID_URL", f"Malformed CONNECT authority: {exc}") from exc
    if parsed.username is not None or parsed.password is not None:
        raise UrlSafetyError("INVALID_URL", "Credentials disallowed in CONNECT authority.")
    hostname = parsed.hostname
    if not hostname:
        raise UrlSafetyError("INVALID_URL", "CONNECT authority missing hostname.")
    try:
        port = parsed.port
    except ValueError as exc:
        raise UrlSafetyError("INVALID_URL", f"Invalid CONNECT port: {exc}") from exc
    if port is None or port < 1 or port > 65535:
        raise UrlSafetyError("INVALID_URL", "CONNECT authority must specify valid port.")

    if raw.startswith("["):
        try:
            ip_obj = ipaddress.ip_address(hostname)
        except ValueError as exc:
            raise UrlSafetyError("INVALID_URL", f"Invalid bracketed IPv6 in CONNECT: {exc}") from exc
        if not isinstance(ip_obj, ipaddress.IPv6Address):
            raise UrlSafetyError("INVALID_URL", "Bracketed CONNECT host must be IPv6.")
        return str(ip_obj), port

    try:
        ascii_host = hostname.lower().encode("idna").decode("ascii").rstrip(".")
    except UnicodeError as exc:
        raise UrlSafetyError("INVALID_URL", f"Invalid CONNECT hostname encoding: {exc}") from exc
    if not ascii_host:
        raise UrlSafetyError("INVALID_URL", "CONNECT hostname empty after normalization.")
    return ascii_host, port


async def _send_http_error(
    writer: asyncio.StreamWriter,
    status: int,
    reason: str,
    detail: str,
    *,
    proxy_error_code: str | None = None,
) -> None:
    body = f"{status} {reason}: {detail}\n".encode("utf-8", errors="replace")
    extra_hdr = f"X-Aegis-Proxy-Error: {proxy_error_code}\r\n" if proxy_error_code else ""
    header = (
        f"HTTP/1.1 {status} {reason}\r\n"
        f"{extra_hdr}"
        f"Content-Type: text/plain; charset=utf-8\r\n"
        f"Content-Length: {len(body)}\r\n"
        f"Connection: close\r\n\r\n"
    ).encode("ascii")
    try:
        writer.write(header + body)
        await writer.drain()
    except OSError:
        pass


class LocalEgressProxy:
    """Loopback-only HTTP/HTTPS proxy that pins every outbound socket to a validated IP."""

    def __init__(
        self,
        *,
        policy: NetworkSafetyPolicy = DEFAULT_SAFETY_POLICY,
        resolver: DnsResolver = default_dns_resolver,
        connect_timeout: float = 10.0,
        read_timeout: float = 30.0,
        max_response_bytes: int = 10_000_000,
        max_tunnel_bytes: int = 20_000_000,
        dns_timeout: float = 5.0,
        max_dns_workers: int = 8,
        max_dns_in_flight: int = 16,
    ) -> None:
        self._policy = policy
        self._owns_resolver = not isinstance(resolver, BoundedDnsResolver)
        self._resolver = (
            resolver
            if isinstance(resolver, BoundedDnsResolver)
            else BoundedDnsResolver(
                resolver,
                max_workers=max_dns_workers,
                max_in_flight=max_dns_in_flight,
                timeout_seconds=dns_timeout,
            )
        )
        self._connect_timeout = connect_timeout
        self._read_timeout = read_timeout
        self._max_response_bytes = max_response_bytes
        self._max_tunnel_bytes = max_tunnel_bytes
        self._dns_timeout = dns_timeout
        self._server: asyncio.AbstractServer | None = None
        self._port: int | None = None
        self._client_tasks: set[asyncio.Task[None]] = set()
        self.blocked_events: list[ProxyBlockedEvent] = []

    @property
    def proxy_url(self) -> str:
        if self._port is None:
            raise EgressProxyError("Egress proxy has not been started.")
        return f"http://127.0.0.1:{self._port}"

    @property
    def port(self) -> int:
        if self._port is None:
            raise EgressProxyError("Egress proxy has not been started.")
        return self._port

    async def start(self) -> None:
        if self._server is not None:
            return
        try:
            self._server = await asyncio.start_server(
                self._on_client,
                host="127.0.0.1",
                port=0,
            )
        except OSError as exc:
            if self._owns_resolver:
                self._resolver.close(wait=False)
            raise EgressProxyError(f"Failed to bind local egress proxy: {exc}") from exc
        sockets = self._server.sockets or []
        if not sockets:
            await self.close()
            raise EgressProxyError("Local egress proxy started with no listening sockets.")
        self._port = int(sockets[0].getsockname()[1])

    async def close(self) -> None:
        if self._server is not None:
            self._server.close()
            try:
                await self._server.wait_closed()
            except Exception:
                logger.debug("Egress proxy wait_closed failed.", exc_info=True)
            self._server = None
        if self._client_tasks:
            pending = list(self._client_tasks)
            for task in pending:
                task.cancel()
            await asyncio.gather(*pending, return_exceptions=True)
            self._client_tasks.clear()
        if self._owns_resolver:
            self._resolver.close(wait=False)
        self._port = None

    async def __aenter__(self) -> LocalEgressProxy:
        await self.start()
        return self

    async def __aexit__(self, *args: object) -> None:
        await self.close()

    def _record_block(self, url: str, method: str, reason: str) -> None:
        self.blocked_events.append(ProxyBlockedEvent(url=url, method=method, reason=reason))

    def _validate_and_resolve(self, hostname: str, port: int, target_label: str, method: str) -> str:
        """Validate hostname/port, resolve once, verify ALL IPs, return one exact pinned IP."""
        if port not in self._policy.allowed_ports:
            self._record_block(target_label, method, f"PORT_BLOCKED:{port}")
            raise UrlSafetyError("PORT_BLOCKED", f"Destination port {port} is not allowed.")

        if hostname in BLOCKED_HOSTNAMES or hostname.endswith(".internal") or hostname.endswith(".local"):
            if not (self._policy.allow_loopback and hostname == "localhost"):
                self._record_block(target_label, method, "SSRF_BLOCKED")
                raise UrlSafetyError("SSRF_BLOCKED", f"Blocked internal/metadata hostname: {hostname}")

        try:
            ip_obj = ipaddress.ip_address(hostname)
            ips = [str(ip_obj)]
        except ValueError:
            ips = self._resolver.resolve(hostname, port, timeout_seconds=self._dns_timeout)

        if not ips:
            self._record_block(target_label, method, "DNS_RESOLUTION_FAILED")
            raise UrlSafetyError("DNS_RESOLUTION_FAILED", f"No IP addresses returned for {hostname}.")

        # Fail closed if ANY resolved A/AAAA address is prohibited.
        for ip_str in ips:
            blocked, reason = is_ip_blocked(ip_str, policy=self._policy)
            if blocked:
                self._record_block(target_label, method, "SSRF_BLOCKED")
                raise UrlSafetyError("SSRF_BLOCKED", reason or f"Blocked IP: {ip_str}")

        return ips[0]

    def _on_client(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        task = asyncio.create_task(self._handle_client(reader, writer))
        self._client_tasks.add(task)
        task.add_done_callback(self._client_tasks.discard)

    async def _read_headers(self, reader: asyncio.StreamReader) -> tuple[str, list[tuple[str, str]]] | None:
        try:
            raw = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=self._read_timeout)
        except (asyncio.IncompleteReadError, asyncio.LimitOverrunError, asyncio.TimeoutError, OSError):
            return None
        if len(raw) > MAX_HEADER_BYTES:
            return None
        lines = raw.decode("latin-1").split("\r\n")
        if not lines or not lines[0]:
            return None
        request_line = lines[0]
        headers: list[tuple[str, str]] = []
        for line in lines[1:]:
            if not line:
                continue
            if ":" not in line:
                return None
            name, val = line.split(":", 1)
            headers.append((name.strip(), val.strip()))
        return request_line, headers

    async def _handle_client(
        self,
        client_reader: asyncio.StreamReader,
        client_writer: asyncio.StreamWriter,
    ) -> None:
        try:
            parsed_req = await self._read_headers(client_reader)
            if parsed_req is None:
                return
            request_line, headers = parsed_req
            parts = request_line.split(" ")
            if len(parts) != 3:
                await _send_http_error(client_writer, 400, "Bad Request", "Malformed request line.")
                return
            method, target, version = parts[0].upper(), parts[1], parts[2]
            if not version.startswith("HTTP/1."):
                await _send_http_error(client_writer, 400, "Bad Request", "Unsupported HTTP version.")
                return

            if method == "CONNECT":
                await self._handle_connect(target, client_reader, client_writer)
                return

            if method not in ALLOWED_FORWARD_METHODS:
                self._record_block(target, method, f"METHOD_BLOCKED:{method}")
                await _send_http_error(
                    client_writer,
                    405,
                    "Method Not Allowed",
                    f"Passive proxy disallows {method}.",
                    proxy_error_code="METHOD_BLOCKED",
                )
                return

            await self._handle_http_forward(method, target, headers, client_writer)
        except asyncio.CancelledError:
            raise
        except Exception:
            logger.debug("Unhandled egress proxy client error.", exc_info=True)
            await _send_http_error(client_writer, 502, "Bad Gateway", "Proxy error.")
        finally:
            try:
                client_writer.close()
                await client_writer.wait_closed()
            except OSError:
                pass

    async def _handle_connect(
        self,
        authority: str,
        client_reader: asyncio.StreamReader,
        client_writer: asyncio.StreamWriter,
    ) -> None:
        target_label = f"https://{authority}"
        try:
            hostname, port = _parse_connect_authority(authority)
            pinned_ip = self._validate_and_resolve(hostname, port, target_label, "CONNECT")
        except UrlSafetyError as exc:
            if not self.blocked_events or self.blocked_events[-1].url != target_label:
                self._record_block(target_label, "CONNECT", exc.code)
            await _send_http_error(
                client_writer, 403, "Forbidden", exc.code, proxy_error_code=exc.code
            )
            return

        # Connect directly to the validated IP literal — zero second DNS resolution!
        try:
            up_reader, up_writer = await asyncio.wait_for(
                asyncio.open_connection(host=pinned_ip, port=port),
                timeout=self._connect_timeout,
            )
        except (asyncio.TimeoutError, OSError):
            await _send_http_error(
                client_writer,
                502,
                "Bad Gateway",
                "Upstream connection failed.",
                proxy_error_code="TARGET_UNREACHABLE",
            )
            return

        try:
            client_writer.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            await client_writer.drain()
            await self._relay_bidirectional(client_reader, client_writer, up_reader, up_writer)
        finally:
            try:
                up_writer.close()
                await up_writer.wait_closed()
            except OSError:
                pass

    async def _relay_bidirectional(
        self,
        client_reader: asyncio.StreamReader,
        client_writer: asyncio.StreamWriter,
        up_reader: asyncio.StreamReader,
        up_writer: asyncio.StreamWriter,
    ) -> None:
        total_up_to_client = 0
        total_client_to_up = 0

        async def _pipe(
            src: asyncio.StreamReader, dst: asyncio.StreamWriter, is_response: bool
        ) -> None:
            nonlocal total_up_to_client, total_client_to_up
            while True:
                chunk = await asyncio.wait_for(src.read(65536), timeout=self._read_timeout)
                if not chunk:
                    break
                if is_response:
                    total_up_to_client += len(chunk)
                    if total_up_to_client > self._max_tunnel_bytes:
                        break
                else:
                    total_client_to_up += len(chunk)
                    if total_client_to_up > self._max_tunnel_bytes:
                        break
                dst.write(chunk)
                await dst.drain()

        tasks = [
            asyncio.create_task(_pipe(client_reader, up_writer, False)),
            asyncio.create_task(_pipe(up_reader, client_writer, True)),
        ]
        try:
            _, pending = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
            for t in pending:
                t.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)
        except asyncio.CancelledError:
            for t in tasks:
                t.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)
            raise

    async def _handle_http_forward(
        self,
        method: str,
        raw_url: str,
        headers: list[tuple[str, str]],
        client_writer: asyncio.StreamWriter,
    ) -> None:
        normalized_label = raw_url
        try:
            normalized = normalize_url(raw_url)
            normalized_label = normalized
            parsed = urlsplit(normalized)
            if parsed.scheme != "http":
                self._record_block(raw_url, method, "UNSUPPORTED_SCHEME")
                await _send_http_error(
                    client_writer,
                    403,
                    "Forbidden",
                    "HTTP forward only.",
                    proxy_error_code="UNSUPPORTED_SCHEME",
                )
                return
            hostname = parsed.hostname or ""
            port = parsed.port or 80
            pinned_ip = self._validate_and_resolve(hostname, port, normalized, method)
        except UrlSafetyError as exc:
            if not self.blocked_events or self.blocked_events[-1].url not in (raw_url, normalized_label):
                self._record_block(raw_url, method, exc.code)
            await _send_http_error(
                client_writer, 403, "Forbidden", exc.code, proxy_error_code=exc.code
            )
            return

        # Build origin-form path preserving original Host header, forcing Connection: close
        origin_target = parsed.path or "/"
        if parsed.query:
            origin_target = f"{origin_target}?{parsed.query}"

        has_host = False
        forward_headers: list[tuple[str, str]] = []
        for name, val in headers:
            lower = name.lower()
            if lower in HOP_BY_HOP_HEADERS:
                continue
            if lower == "host":
                has_host = True
            forward_headers.append((name, val))
        if not has_host:
            host_val = f"[{hostname}]" if ":" in hostname else hostname
            if port != 80:
                host_val = f"{host_val}:{port}"
            forward_headers.insert(0, ("Host", host_val))
        forward_headers.append(("Connection", "close"))

        # Connect directly to the validated IP literal — zero second DNS lookup!
        try:
            up_reader, up_writer = await asyncio.wait_for(
                asyncio.open_connection(host=pinned_ip, port=port),
                timeout=self._connect_timeout,
            )
        except (asyncio.TimeoutError, OSError):
            await _send_http_error(
                client_writer,
                502,
                "Bad Gateway",
                "Upstream connection failed.",
                proxy_error_code="TARGET_UNREACHABLE",
            )
            return

        try:
            req_lines = [f"{method} {origin_target} HTTP/1.1"]
            req_lines.extend(f"{k}: {v}" for k, v in forward_headers)
            up_writer.write(("\r\n".join(req_lines) + "\r\n\r\n").encode("latin-1"))
            await up_writer.drain()

            total_bytes = 0
            header_buf = bytearray()
            headers_done = False
            while True:
                chunk = await asyncio.wait_for(up_reader.read(65536), timeout=self._read_timeout)
                if not chunk:
                    if not headers_done and header_buf:
                        client_writer.write(bytes(header_buf))
                        await client_writer.drain()
                    break
                if not headers_done:
                    header_buf.extend(chunk)
                    sep_idx = header_buf.find(b"\r\n\r\n")
                    if sep_idx == -1:
                        if len(header_buf) > MAX_HEADER_BYTES:
                            await _send_http_error(
                                client_writer,
                                502,
                                "Bad Gateway",
                                "Upstream headers too large.",
                                proxy_error_code="HEADER_TOO_LARGE",
                            )
                            break
                        continue
                    headers_done = True
                    hdr_bytes = bytes(header_buf[: sep_idx + 4])
                    body_chunk = bytes(header_buf[sep_idx + 4 :])
                    declared_len: int | None = None
                    for line in hdr_bytes.decode("latin-1").split("\r\n")[1:]:
                        if line.lower().startswith("content-length:"):
                            try:
                                declared_len = int(line.split(":", 1)[1].strip())
                            except ValueError:
                                declared_len = None
                            break
                    if (
                        (declared_len is not None and declared_len > self._max_response_bytes)
                        or len(body_chunk) > self._max_response_bytes
                    ):
                        self._record_block(normalized_label, method, "RESPONSE_TOO_LARGE")
                        await _send_http_error(
                            client_writer,
                            413,
                            "Content Too Large",
                            f"Response exceeds {self._max_response_bytes} byte limit.",
                            proxy_error_code="RESPONSE_TOO_LARGE",
                        )
                        break
                    client_writer.write(hdr_bytes)
                    if body_chunk:
                        total_bytes += len(body_chunk)
                        client_writer.write(body_chunk)
                    await client_writer.drain()
                    continue
                total_bytes += len(chunk)
                if total_bytes > self._max_response_bytes:
                    remaining = self._max_response_bytes - (total_bytes - len(chunk))
                    if remaining > 0:
                        client_writer.write(chunk[:remaining])
                        await client_writer.drain()
                    self._record_block(normalized_label, method, "RESPONSE_TOO_LARGE")
                    break
                client_writer.write(chunk)
                await client_writer.drain()
        except (asyncio.TimeoutError, OSError):
            pass
        finally:
            try:
                up_writer.close()
                await up_writer.wait_closed()
            except OSError:
                pass
