"""Security tests for Phase B1 URL validation, SSRF blocking, and redirect safety."""

from __future__ import annotations

import httpx
import pytest

from backend.investigation.url_safety import (
    DEFAULT_SAFETY_POLICY,
    NetworkSafetyPolicy,
    UrlSafetyError,
    validate_redirect_chain,
    validate_url_safety,
)

PUBLIC_IP_RESOLVER = lambda host, port: ["93.184.216.34"]  # noqa: E731


@pytest.mark.parametrize(
    "bad_url",
    [
        "",
        "   ",
        "not-a-url",
        "https://user:pass@example.com/login",
        "https://example.com/\npath",
        "https://:8080/test",
    ],
)
def test_invalid_urls_rejected(bad_url: str) -> None:
    with pytest.raises(UrlSafetyError):
        validate_url_safety(bad_url, resolver=PUBLIC_IP_RESOLVER)


@pytest.mark.parametrize(
    "bad_scheme_url",
    [
        "file:///etc/passwd",
        "ftp://example.com/resource",
        "javascript:alert(1)",
        "data:text/html,<h1>hi</h1>",
        "gopher://example.com:70/1",
    ],
)
def test_unsupported_schemes_rejected(bad_scheme_url: str) -> None:
    with pytest.raises(UrlSafetyError) as exc_info:
        validate_url_safety(bad_scheme_url, resolver=PUBLIC_IP_RESOLVER)
    assert exc_info.value.code == "UNSUPPORTED_SCHEME"


@pytest.mark.parametrize(
    "blocked_target",
    [
        "http://localhost/admin",
        "http://127.0.0.1:8000/",
        "http://127.0.0.2/",
        "http://[::1]/",
        "http://[::ffff:127.0.0.1]/",
        "http://10.0.0.5/",
        "http://172.16.0.1/",
        "http://192.168.1.1/",
        "http://[fc00::1]/",
        "http://169.254.169.254/latest/meta-data/",
        "http://[fe80::1]/",
        "http://metadata.google.internal/computeMetadata/v1/",
        "http://0.0.0.0/",
    ],
)
def test_production_policy_blocks_localhost_private_linklocal_metadata(blocked_target: str) -> None:
    assert DEFAULT_SAFETY_POLICY.allow_loopback is False
    with pytest.raises(UrlSafetyError) as exc_info:
        validate_url_safety(blocked_target, policy=DEFAULT_SAFETY_POLICY)
    assert exc_info.value.code == "SSRF_BLOCKED"


def test_dns_resolution_failure_raises_structured_error() -> None:
    def failing_resolver(host: str, port: int) -> list[str]:
        raise UrlSafetyError("DNS_RESOLUTION_FAILED", f"NXDOMAIN for {host}")

    with pytest.raises(UrlSafetyError) as exc_info:
        validate_url_safety("https://nonexistent.invalid/path", resolver=failing_resolver)
    assert exc_info.value.code == "DNS_RESOLUTION_FAILED"


def test_mixed_public_and_private_dns_answer_rejected() -> None:
    def mixed_resolver(host: str, port: int) -> list[str]:
        return ["93.184.216.34", "10.0.0.1"]

    with pytest.raises(UrlSafetyError) as exc_info:
        validate_url_safety("https://dual-homed.example/", resolver=mixed_resolver)
    assert exc_info.value.code == "SSRF_BLOCKED"


@pytest.mark.asyncio
async def test_redirect_to_private_ip_blocked() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(302, headers={"Location": "http://169.254.169.254/latest/meta-data/"})

    transport = httpx.MockTransport(handler)
    with pytest.raises(UrlSafetyError) as exc_info:
        await validate_redirect_chain(
            "https://public.example/start",
            resolver=PUBLIC_IP_RESOLVER,
            transport=transport,
        )
    assert exc_info.value.code == "SSRF_BLOCKED"


@pytest.mark.asyncio
async def test_multi_hop_redirect_succeeds_within_limit() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/step1":
            return httpx.Response(301, headers={"Location": "/step2"})
        if request.url.path == "/step2":
            return httpx.Response(302, headers={"Location": "https://final.example/landing"})
        return httpx.Response(200, text="OK")

    transport = httpx.MockTransport(handler)
    final_target, hops = await validate_redirect_chain(
        "https://start.example/step1",
        max_redirects=5,
        resolver=PUBLIC_IP_RESOLVER,
        transport=transport,
    )
    assert final_target.normalized_url == "https://final.example/landing"
    assert len(hops) == 2
    assert hops[0].status_code == 301
    assert hops[1].status_code == 302


@pytest.mark.asyncio
async def test_redirect_loop_detected_and_blocked() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/a":
            return httpx.Response(302, headers={"Location": "/b"})
        return httpx.Response(302, headers={"Location": "/a"})

    transport = httpx.MockTransport(handler)
    with pytest.raises(UrlSafetyError) as exc_info:
        await validate_redirect_chain(
            "https://loop.example/a",
            max_redirects=5,
            resolver=PUBLIC_IP_RESOLVER,
            transport=transport,
        )
    assert exc_info.value.code == "REDIRECT_LOOP"


@pytest.mark.asyncio
async def test_excessive_redirects_blocked() -> None:
    counter = {"n": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        counter["n"] += 1
        return httpx.Response(302, headers={"Location": f"/hop-{counter['n']}"})

    transport = httpx.MockTransport(handler)
    with pytest.raises(UrlSafetyError) as exc_info:
        await validate_redirect_chain(
            "https://many.example/hop-0",
            max_redirects=2,
            resolver=PUBLIC_IP_RESOLVER,
            transport=transport,
        )
    assert exc_info.value.code == "TOO_MANY_REDIRECTS"


def test_valid_http_and_https_normalization() -> None:
    t1 = validate_url_safety("HTTP://Example.COM:80/login#frag", resolver=PUBLIC_IP_RESOLVER)
    t2 = validate_url_safety("https://Example.COM:443", resolver=PUBLIC_IP_RESOLVER)
    assert t1.normalized_url == "http://example.com/login"
    assert t2.normalized_url == "https://example.com/"
    assert NetworkSafetyPolicy().allow_loopback is False


@pytest.mark.parametrize(
    "unusual_ipv4_url",
    [
        "http://2130706433/",     # decimal 127.0.0.1
        "http://0177.0.0.1/",     # octal 127.0.0.1
        "http://127.1/",          # shortened 127.0.0.1
        "http://0x7f000001/",     # hexadecimal 127.0.0.1
    ],
)
def test_unusual_ipv4_representations_blocked(unusual_ipv4_url: str) -> None:
    with pytest.raises(UrlSafetyError) as exc_info:
        validate_url_safety(unusual_ipv4_url, policy=DEFAULT_SAFETY_POLICY)
    assert exc_info.value.code in {"SSRF_BLOCKED", "DNS_RESOLUTION_FAILED"}


@pytest.mark.parametrize(
    "transition_ipv6_url",
    [
        "http://[64:ff9b::127.0.0.1]/",  # NAT64
        "http://[2002:7f00:1::]/",       # 6to4
        "http://[2001:0::1]/",           # Teredo
    ],
)
def test_ipv6_transition_addresses_blocked(transition_ipv6_url: str) -> None:
    with pytest.raises(UrlSafetyError) as exc_info:
        validate_url_safety(transition_ipv6_url, policy=DEFAULT_SAFETY_POLICY)
    assert exc_info.value.code == "SSRF_BLOCKED"


def test_evidence_dir_rejects_path_traversal(tmp_path: Path) -> None:
    from pathlib import Path as _Path
    from uuid import uuid4

    from backend.investigation.browser import _safe_investigation_dir

    valid_id = uuid4()
    resolved = _safe_investigation_dir(tmp_path, valid_id)
    assert tmp_path.resolve() in resolved.parents

    with pytest.raises(ValueError):
        # Passing a non-UUID traversal string via type-ignore simulates tampering
        _safe_investigation_dir(tmp_path, "../../etc"  # type: ignore[arg-type]
        )


@pytest.mark.parametrize(
    "trailing_dot_url",
    [
        "http://localhost./",
        "http://localhost.../",
        "http://metadata.google.internal./",
        "http://service.local./",
        "http://127.0.0.1./",
        "http://localhost\u3002/",
        "http://./",
    ],
)
def test_trailing_dot_hostnames_blocked(trailing_dot_url: str) -> None:
    with pytest.raises(UrlSafetyError) as exc_info:
        # Use PUBLIC_IP_RESOLVER to prove hostname blocklist/validation itself rejects it.
        validate_url_safety(trailing_dot_url, policy=DEFAULT_SAFETY_POLICY, resolver=PUBLIC_IP_RESOLVER)
    assert exc_info.value.code in {"SSRF_BLOCKED", "INVALID_URL"}


@pytest.mark.asyncio
async def test_redirect_validation_streams_without_buffering_body() -> None:
    class _UnreadableBodyStream(httpx.AsyncByteStream):
        async def __aiter__(self):  # type: ignore[no-untyped-def]
            raise AssertionError("Pre-flight redirect check must not read response body")
            yield b""  # pragma: no cover

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, stream=_UnreadableBodyStream())

    transport = httpx.MockTransport(handler)
    target, hops = await validate_redirect_chain(
        "https://public.example/large",
        resolver=PUBLIC_IP_RESOLVER,
        transport=transport,
    )
    assert target.normalized_url == "https://public.example/large"
    assert hops == []


@pytest.mark.parametrize(
    "malformed_ipv6_url",
    [
        "http://[::1]./",
        "http://[::1/",
        "http://[not-ipv6]/",
        "http://[gggg::1]/",
        "http://[127.0.0.1]/",
        "http://[2001:db8::1]foo/",
    ],
)
def test_malformed_bracketed_ipv6_raises_structured_error(malformed_ipv6_url: str) -> None:
    with pytest.raises(UrlSafetyError) as exc_info:
        validate_url_safety(
            malformed_ipv6_url,
            policy=DEFAULT_SAFETY_POLICY,
            resolver=PUBLIC_IP_RESOLVER,
        )
    assert exc_info.value.code == "INVALID_URL"


def test_valid_bracketed_ipv6_handled_correctly() -> None:
    # Public IPv6 literal passes normalization and IP validation.
    target = validate_url_safety(
        "https://[2606:2800:220:1:248:1893:25c8:1946]/",
        policy=DEFAULT_SAFETY_POLICY,
        resolver=PUBLIC_IP_RESOLVER,
    )
    assert target.normalized_url == "https://[2606:2800:220:1:248:1893:25c8:1946]/"
    assert target.resolved_ips == ("2606:2800:220:1:248:1893:25c8:1946",)

    # Loopback IPv6 literal blocked in production policy, allowed only in test loopback policy.
    with pytest.raises(UrlSafetyError) as exc_info:
        validate_url_safety("http://[::1]:8080/", policy=DEFAULT_SAFETY_POLICY)
    assert exc_info.value.code == "SSRF_BLOCKED"

    loop_target = validate_url_safety("http://[::1]:8080/", policy=NetworkSafetyPolicy(allow_loopback=True))
    assert loop_target.normalized_url == "http://[::1]:8080/"


@pytest.mark.asyncio
async def test_redirect_to_malformed_ipv6_returns_structured_error() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(302, headers={"location": "http://[::1]./"})

    transport = httpx.MockTransport(handler)
    with pytest.raises(UrlSafetyError) as exc_info:
        await validate_redirect_chain(
            "https://public.example/start",
            resolver=PUBLIC_IP_RESOLVER,
            transport=transport,
        )
    assert exc_info.value.code in {"INVALID_URL", "INVALID_REDIRECT"}
