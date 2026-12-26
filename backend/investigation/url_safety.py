"""URL normalization, SSRF prevention, DNS validation, and redirect validation.

Production policy strictly rejects localhost, loopback, private IPv4/IPv6,
link-local, cloud metadata, multicast, and reserved addresses.
"""

from __future__ import annotations

import ipaddress
import socket
import threading
from concurrent.futures import ThreadPoolExecutor
from concurrent.futures import TimeoutError as FuturesTimeoutError
from dataclasses import dataclass
from typing import Callable
from urllib.parse import urljoin, urlsplit, urlunsplit

import httpx

from backend.investigation.models import RedirectHop

ALLOWED_SCHEMES = frozenset({"http", "https"})
BLOCKED_HOSTNAMES = frozenset(
    {
        "localhost",
        "localhost.localdomain",
        "metadata.google.internal",
        "metadata",
    }
)
CLOUD_METADATA_IPS = frozenset(
    {
        ipaddress.ip_address("169.254.169.254"),
        ipaddress.ip_address("fd00:ec2::254"),
    }
)
IPV6_TRANSITION_NETWORKS = (
    ipaddress.ip_network("64:ff9b::/96"),    # NAT64
    ipaddress.ip_network("64:ff9b:1::/48"),  # NAT64 local-use
    ipaddress.ip_network("2002::/16"),       # 6to4
    ipaddress.ip_network("2001::/32"),       # Teredo
)

DnsResolver = Callable[[str, int], list[str]]


class UrlSafetyError(Exception):
    """Structured error raised when a URL or network target violates safety policy."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


DEFAULT_ALLOWED_PORTS: frozenset[int] = frozenset({80, 443})


@dataclass(frozen=True)
class NetworkSafetyPolicy:
    """Internal network safety policy.

    Production code must always use DEFAULT_SAFETY_POLICY (allow_loopback=False).
    Loopback overrides are strictly for isolated local test harnesses and are never
    exposed through InvestigationRequest, API schemas, or environment variables.
    """

    allow_loopback: bool = False
    allowed_ports: frozenset[int] = DEFAULT_ALLOWED_PORTS


DEFAULT_SAFETY_POLICY = NetworkSafetyPolicy(allow_loopback=False)


class BoundedDnsResolver:
    """Bounded thread-pool DNS resolver preventing unbounded hung resolver threads.

    Unlike asyncio.to_thread(), hung OS getaddrinfo() calls keep their semaphore slot
    occupied until the OS returns, strictly capping concurrent in-flight lookups and
    failing closed with DNS_BUSY when saturated or DNS_TIMEOUT on timeout.
    """

    def __init__(
        self,
        resolver: DnsResolver | None = None,
        *,
        max_workers: int = 8,
        max_in_flight: int = 16,
        timeout_seconds: float = 5.0,
    ) -> None:
        if max_workers <= 0 or max_in_flight <= 0 or timeout_seconds <= 0:
            raise ValueError("BoundedDnsResolver parameters must be positive.")
        self._resolver: DnsResolver = resolver if resolver is not None else default_dns_resolver
        self._timeout_seconds = timeout_seconds
        self._slots = threading.BoundedSemaphore(max_in_flight)
        self._executor = ThreadPoolExecutor(
            max_workers=max_workers,
            thread_name_prefix="aegis-dns",
        )
        self._closed = False
        self._lock = threading.Lock()

    def resolve(
        self,
        hostname: str,
        port: int,
        *,
        timeout_seconds: float | None = None,
    ) -> list[str]:
        """Resolve hostname within strict concurrency and timeout bounds."""
        with self._lock:
            if self._closed:
                raise UrlSafetyError("DNS_RESOLUTION_FAILED", "DNS resolver is shut down.")
        if not self._slots.acquire(blocking=False):
            raise UrlSafetyError(
                "DNS_BUSY",
                "DNS resolver capacity exhausted by pending lookups; failing closed.",
            )

        def _run() -> list[str]:
            try:
                return self._resolver(hostname, port)
            finally:
                self._slots.release()

        try:
            future = self._executor.submit(_run)
        except Exception as exc:
            self._slots.release()
            raise UrlSafetyError("DNS_RESOLUTION_FAILED", f"DNS submission failed: {exc}") from exc

        effective_timeout = self._timeout_seconds if timeout_seconds is None else timeout_seconds
        try:
            return future.result(timeout=effective_timeout)
        except FuturesTimeoutError as exc:
            raise UrlSafetyError(
                "DNS_TIMEOUT",
                f"DNS resolution timed out after {effective_timeout:.1f}s for {hostname}.",
            ) from exc

    def __call__(self, hostname: str, port: int) -> list[str]:
        return self.resolve(hostname, port)

    def close(self, *, wait: bool = False) -> None:
        """Shut down the underlying worker pool without blocking indefinitely."""
        with self._lock:
            self._closed = True
        self._executor.shutdown(wait=wait, cancel_futures=True)


def effective_allowed_ports(
    policy: NetworkSafetyPolicy,
    target_port: int | None = None,
    extra_ports: frozenset[int] = frozenset(),
) -> frozenset[int]:
    """Return allowed destination ports; includes ephemeral target port only for test loopback mode."""
    ports = set(policy.allowed_ports) | set(extra_ports)
    if policy.allow_loopback and target_port is not None:
        ports.add(target_port)
    return frozenset(ports)


@dataclass(frozen=True)
class ValidatedTarget:
    """Normalized URL paired with its pre-flight validated IP addresses."""

    normalized_url: str
    scheme: str
    hostname: str
    port: int
    resolved_ips: tuple[str, ...]


def normalize_url(raw_url: str) -> str:
    """Validate syntax and canonicalize an HTTP/HTTPS URL."""
    if not isinstance(raw_url, str):
        raise UrlSafetyError("INVALID_URL", "URL must be a string.")

    cleaned = raw_url.strip()
    if not cleaned:
        raise UrlSafetyError("INVALID_URL", "URL cannot be empty.")

    if any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in cleaned):
        raise UrlSafetyError("INVALID_URL", "URL contains whitespace or control characters.")

    try:
        parsed = urlsplit(cleaned)
    except ValueError as exc:
        raise UrlSafetyError("INVALID_URL", f"Malformed URL syntax: {exc}") from exc

    scheme = parsed.scheme.lower()
    if not scheme:
        raise UrlSafetyError("INVALID_URL", "URL must include an http:// or https:// scheme.")
    if scheme not in ALLOWED_SCHEMES:
        raise UrlSafetyError("UNSUPPORTED_SCHEME", f"Unsupported URL scheme: {scheme}")

    if parsed.username is not None or parsed.password is not None:
        raise UrlSafetyError("INVALID_URL", "Embedded credentials in URLs are not permitted.")

    hostname = parsed.hostname
    if not hostname:
        raise UrlSafetyError("INVALID_URL", "URL must contain a valid hostname.")

    host_port = parsed.netloc.rsplit("@", 1)[-1]
    if host_port.startswith("["):
        # Bracketed netlocs must contain a valid IPv6 literal; never reinterpret as a hostname.
        try:
            ip_literal = ipaddress.ip_address(hostname)
        except ValueError as exc:
            raise UrlSafetyError("INVALID_URL", f"Invalid bracketed IPv6 literal: {exc}") from exc
        if not isinstance(ip_literal, ipaddress.IPv6Address):
            raise UrlSafetyError("INVALID_URL", "Bracketed host must be a valid IPv6 address.")
        ascii_host = str(ip_literal)
    else:
        try:
            # Encode IDN first so ideographic dots (e.g. U+3002) normalize to ASCII '.',
            # then strip trailing DNS root dots to prevent blocklist bypasses (e.g. localhost.).
            ascii_host = hostname.lower().encode("idna").decode("ascii").rstrip(".")
        except UnicodeError as exc:
            raise UrlSafetyError("INVALID_URL", f"Invalid hostname encoding: {exc}") from exc

    if not ascii_host:
        raise UrlSafetyError("INVALID_URL", "URL must contain a valid hostname.")

    try:
        port = parsed.port
    except ValueError as exc:
        raise UrlSafetyError("INVALID_URL", f"Invalid port in URL: {exc}") from exc

    default_port = 80 if scheme == "http" else 443
    netloc = ascii_host if ":" not in ascii_host else f"[{ascii_host}]"
    if port is not None and port != default_port:
        netloc = f"{netloc}:{port}"

    path = parsed.path or "/"
    return urlunsplit((scheme, netloc, path, parsed.query, ""))


def is_ip_blocked(
    ip_str: str,
    policy: NetworkSafetyPolicy = DEFAULT_SAFETY_POLICY,
) -> tuple[bool, str | None]:
    """Return (True, reason) if an IP address is disallowed by SSRF policy."""
    try:
        ip_obj = ipaddress.ip_address(ip_str)
    except ValueError:
        return True, f"Invalid IP address: {ip_str}"

    # Unwrap IPv4-mapped IPv6 addresses (e.g., ::ffff:127.0.0.1) so IPv4 rules apply.
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
        ip_obj = ip_obj.ipv4_mapped

    if isinstance(ip_obj, ipaddress.IPv6Address) and any(
        ip_obj in net for net in IPV6_TRANSITION_NETWORKS
    ):
        return True, f"IPv6 transition/tunneling address is blocked: {ip_str}"

    if ip_obj in CLOUD_METADATA_IPS:
        return True, f"Cloud metadata IP is blocked: {ip_str}"

    if ip_obj.is_loopback:
        if policy.allow_loopback:
            return False, None
        return True, f"Loopback IP is blocked: {ip_str}"

    if ip_obj.is_link_local:
        return True, f"Link-local IP is blocked: {ip_str}"

    if ip_obj.is_private:
        return True, f"Private network IP is blocked: {ip_str}"

    if ip_obj.is_multicast:
        return True, f"Multicast IP is blocked: {ip_str}"

    if ip_obj.is_reserved or ip_obj.is_unspecified:
        return True, f"Reserved or unspecified IP is blocked: {ip_str}"

    if not ip_obj.is_global:
        return True, f"Non-global IP is blocked: {ip_str}"

    return False, None


def default_dns_resolver(hostname: str, port: int) -> list[str]:
    """Resolve hostname to unique IPv4/IPv6 strings using system DNS."""
    try:
        infos = socket.getaddrinfo(hostname, port, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise UrlSafetyError("DNS_RESOLUTION_FAILED", f"DNS resolution failed for {hostname}: {exc}") from exc

    ips: list[str] = []
    for info in infos:
        sockaddr = info[4]
        if not sockaddr:
            continue
        ip_str = str(sockaddr[0]).split("%")[0]
        if ip_str not in ips:
            ips.append(ip_str)

    if not ips:
        raise UrlSafetyError("DNS_RESOLUTION_FAILED", f"No IP addresses returned for {hostname}.")
    return ips


def validate_url_safety(
    raw_url: str,
    *,
    policy: NetworkSafetyPolicy = DEFAULT_SAFETY_POLICY,
    resolver: DnsResolver = default_dns_resolver,
) -> ValidatedTarget:
    """Normalize URL, enforce hostname/scheme rules, and validate all resolved IPs."""
    normalized = normalize_url(raw_url)
    parsed = urlsplit(normalized)
    hostname = (parsed.hostname or "").rstrip(".")
    scheme = parsed.scheme
    port = parsed.port or (80 if scheme == "http" else 443)

    if not hostname:
        raise UrlSafetyError("INVALID_URL", "URL must contain a valid hostname.")

    if hostname in BLOCKED_HOSTNAMES or hostname.endswith(".internal") or hostname.endswith(".local"):
        if not (policy.allow_loopback and hostname == "localhost"):
            raise UrlSafetyError("SSRF_BLOCKED", f"Blocked internal/metadata hostname: {hostname}")

    # Direct IP literal check before DNS lookup
    try:
        ipaddress.ip_address(hostname)
        ips = [hostname]
    except ValueError:
        ips = resolver(hostname, port)

    for ip_str in ips:
        blocked, reason = is_ip_blocked(ip_str, policy=policy)
        if blocked:
            raise UrlSafetyError("SSRF_BLOCKED", reason or f"Blocked IP target: {ip_str}")

    return ValidatedTarget(
        normalized_url=normalized,
        scheme=scheme,
        hostname=hostname,
        port=port,
        resolved_ips=tuple(ips),
    )


async def validate_redirect_chain(
    initial_url: str,
    *,
    max_redirects: int = 5,
    timeout_seconds: float = 10.0,
    policy: NetworkSafetyPolicy = DEFAULT_SAFETY_POLICY,
    resolver: DnsResolver = default_dns_resolver,
    transport: httpx.AsyncBaseTransport | None = None,
    use_egress_proxy: bool = True,
) -> tuple[ValidatedTarget, list[RedirectHop]]:
    """Pre-flight HTTP redirect validation without following redirects blindly.

    Validates the initial URL and every redirect hop against SSRF rules,
    detects redirect loops, enforces max_redirects, and when no custom transport
    is supplied routes HTTPX through the local pinned-IP egress proxy to close
    DNS-rebinding TOCTOU windows.
    """
    current_target = validate_url_safety(initial_url, policy=policy, resolver=resolver)
    visited: set[str] = {current_target.normalized_url}
    hops: list[RedirectHop] = []

    async def _run_hops(client: httpx.AsyncClient) -> tuple[ValidatedTarget, list[RedirectHop]]:
        nonlocal current_target
        for step in range(1, max_redirects + 2):
            try:
                # Stream headers only so pre-flight redirect checks never buffer full bodies.
                async with client.stream("GET", current_target.normalized_url) as response:
                    status_code = response.status_code
                    location = response.headers.get("location")
                    proxy_error = response.headers.get("x-aegis-proxy-error")
            except httpx.TimeoutException as exc:
                raise UrlSafetyError(
                    "TARGET_TIMEOUT",
                    f"Pre-flight HTTP request timed out after {timeout_seconds}s.",
                ) from exc
            except httpx.InvalidURL as exc:
                raise UrlSafetyError(
                    "INVALID_REDIRECT",
                    f"Malformed redirect URL from {current_target.normalized_url}: {exc}",
                ) from exc
            except httpx.HTTPError as exc:
                if isinstance(exc, httpx.RemoteProtocolError) and "location header" in str(exc).lower():
                    raise UrlSafetyError(
                        "INVALID_REDIRECT",
                        f"Malformed redirect Location header from {current_target.normalized_url}: {exc}",
                    ) from exc
                raise UrlSafetyError(
                    "TARGET_UNREACHABLE",
                    f"Failed to connect to {current_target.normalized_url}: {exc}",
                ) from exc

            if proxy_error:
                raise UrlSafetyError(
                    proxy_error,
                    f"Egress proxy rejected or failed request to {current_target.normalized_url}: {proxy_error}",
                )

            if status_code not in (301, 302, 303, 307, 308):
                return current_target, hops

            if not location:
                raise UrlSafetyError(
                    "INVALID_REDIRECT",
                    f"HTTP {status_code} response missing Location header.",
                )

            if step > max_redirects:
                raise UrlSafetyError(
                    "TOO_MANY_REDIRECTS",
                    f"Exceeded maximum allowed redirects ({max_redirects}).",
                )

            try:
                next_raw = urljoin(current_target.normalized_url, location)
            except ValueError as exc:
                raise UrlSafetyError("INVALID_REDIRECT", f"Malformed redirect Location header: {exc}") from exc
            next_target = validate_url_safety(next_raw, policy=policy, resolver=resolver)

            if next_target.normalized_url in visited:
                raise UrlSafetyError(
                    "REDIRECT_LOOP",
                    f"Redirect loop detected involving {next_target.normalized_url}.",
                )

            hops.append(
                RedirectHop(
                    step=step,
                    from_url=current_target.normalized_url,
                    to_url=next_target.normalized_url,
                    status_code=status_code,
                )
            )
            visited.add(next_target.normalized_url)
            current_target = next_target

        return current_target, hops

    if transport is not None or not use_egress_proxy:
        client_kwargs: dict[str, object] = {
            "follow_redirects": False,
            "timeout": httpx.Timeout(timeout_seconds),
            "trust_env": False,
        }
        if transport is not None:
            client_kwargs["transport"] = transport
        async with httpx.AsyncClient(**client_kwargs) as client:  # type: ignore[arg-type]
            return await _run_hops(client)

    from backend.investigation.egress_proxy import LocalEgressProxy

    allowed_ports = effective_allowed_ports(policy, target_port=current_target.port)
    proxy_policy = NetworkSafetyPolicy(
        allow_loopback=policy.allow_loopback,
        allowed_ports=allowed_ports,
    )
    async with LocalEgressProxy(
        policy=proxy_policy,
        resolver=resolver,
        connect_timeout=min(timeout_seconds, 10.0),
        read_timeout=timeout_seconds,
    ) as proxy:
        async with httpx.AsyncClient(
            follow_redirects=False,
            timeout=httpx.Timeout(timeout_seconds),
            proxy=proxy.proxy_url,
            trust_env=False,
        ) as client:
            try:
                return await _run_hops(client)
            except UrlSafetyError:
                raise
