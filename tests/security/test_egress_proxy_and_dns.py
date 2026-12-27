"""Security tests for LocalEgressProxy (pinned-IP DNS rebinding defense) & BoundedDnsResolver."""

from __future__ import annotations

import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from uuid import uuid4

import httpx
import pytest

from backend.investigation.browser import capture_website_passively
from backend.investigation.egress_proxy import EgressProxyError, LocalEgressProxy
from backend.investigation.models import InvestigationOptions
from backend.investigation.url_safety import (
    DEFAULT_SAFETY_POLICY,
    BoundedDnsResolver,
    NetworkSafetyPolicy,
    UrlSafetyError,
)


def _start_target_server() -> tuple[ThreadingHTTPServer, int]:
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def do_GET(self) -> None:  # noqa: N802
            if self.path == "/echo-host":
                body = f"HOST={self.headers.get('Host', '')}".encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "text/plain")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            if self.path == "/big":
                body = b"A" * 50_000
                self.send_response(200)
                self.send_header("Content-Type", "text/plain")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            if self.path == "/subres-redir":
                body = (
                    b"<html><head><title>Proxy Redirect Test</title></head><body>"
                    b"<script src='/hop-to-meta'></script></body></html>"
                )
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            if self.path == "/hop-to-meta":
                self.send_response(302)
                self.send_header("Location", "http://169.254.169.254/latest/meta-data/")
                self.end_headers()
                return
            self.send_response(404)
            self.end_headers()

    srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    return srv, port


def test_bounded_dns_resolver_timeout_and_saturation() -> None:
    gate = threading.Event()

    def slow_dns(host: str, port: int) -> list[str]:
        gate.wait(timeout=2.0)
        return ["93.184.216.34"]

    bounded = BoundedDnsResolver(slow_dns, max_workers=2, max_in_flight=1, timeout_seconds=0.1)
    try:
        with pytest.raises(UrlSafetyError) as exc1:
            bounded.resolve("slow.example", 80)
        assert exc1.value.code == "DNS_TIMEOUT"

        # Single hung lookup occupies slot -> second fails closed immediately as DNS_BUSY.
        with pytest.raises(UrlSafetyError) as exc2:
            bounded.resolve("another.example", 80)
        assert exc2.value.code == "DNS_BUSY"
    finally:
        gate.set()
        bounded.close(wait=True)


@pytest.mark.asyncio
async def test_egress_proxy_pins_ip_blocks_rebinding_mixed_ports_and_methods() -> None:
    srv, port = _start_target_server()
    try:
        calls = {"count": 0}

        def rebinding_resolver(host: str, p: int) -> list[str]:
            calls["count"] += 1
            if host == "rebind.test":
                # 1st lookup: mock allowed loopback IP; 2nd lookup: forbidden metadata IP.
                return ["127.0.0.1"] if calls["count"] == 1 else ["169.254.169.254"]
            if host == "mixed.test":
                return ["93.184.216.34", "10.0.0.5"]
            if host == "mapped.test":
                return ["::ffff:127.0.0.1"]
            return ["127.0.0.1"]

        loop_policy = NetworkSafetyPolicy(allow_loopback=True, allowed_ports=frozenset({80, 443, port}))
        async with LocalEgressProxy(
            policy=loop_policy,
            resolver=rebinding_resolver,
            max_response_bytes=10_000,
        ) as proxy:
            async with httpx.AsyncClient(proxy=proxy.proxy_url, trust_env=False) as client:
                # 1. Valid request connects to pinned 127.0.0.1 preserving original Host header.
                r1 = await client.get(f"http://rebind.test:{port}/echo-host")
                assert r1.status_code == 200
                assert f"HOST=rebind.test:{port}" in r1.text
                assert calls["count"] == 1  # Zero second DNS resolution!

                # 2. Rebinding on next request is blocked at connect time (Connection: close).
                r2 = await client.get(f"http://rebind.test:{port}/echo-host")
                assert r2.status_code == 403
                assert r2.headers.get("x-aegis-proxy-error") == "SSRF_BLOCKED"

                # 3. Mixed public + private DNS answer fails closed.
                r3 = await client.get(f"http://mixed.test:{port}/echo-host")
                assert r3.status_code == 403

                # 4. Disallowed port blocked.
                r4 = await client.get("http://rebind.test:22/")
                assert r4.status_code == 403
                assert r4.headers.get("x-aegis-proxy-error") == "PORT_BLOCKED"

                # 5. Disallowed HTTP method (POST) blocked at proxy layer.
                r5 = await client.post(f"http://127.0.0.1:{port}/echo-host", content=b"x=1")
                assert r5.status_code == 405
                assert r5.headers.get("x-aegis-proxy-error") == "METHOD_BLOCKED"

                # 6. Response size cap enforced (returns 413 with structured proxy error header).
                r6 = await client.get(f"http://127.0.0.1:{port}/big")
                assert r6.status_code == 413
                assert r6.headers.get("x-aegis-proxy-error") == "RESPONSE_TOO_LARGE"
                assert len(r6.content) <= 10_000

        # Production policy blocks loopback, metadata, and IPv4-mapped IPv6 even via CONNECT.
        async with LocalEgressProxy(
            policy=DEFAULT_SAFETY_POLICY,
            resolver=lambda h, p: ["::ffff:127.0.0.1"] if h == "mapped.test" else ["169.254.169.254"],
        ) as prod_proxy:
            async with httpx.AsyncClient(proxy=prod_proxy.proxy_url, trust_env=False) as client:
                for blocked_url in (
                    "http://127.0.0.1/",
                    "http://169.254.169.254/latest/meta-data/",
                    "http://mapped.test/",
                    "http://localhost/",
                ):
                    rb = await client.get(blocked_url)
                    assert rb.status_code == 403
            # Direct raw CONNECT tunnel checks (metadata, IPv4-mapped IPv6, disallowed port).
            import asyncio

            for target_auth, expected_code in (
                ("169.254.169.254:443", "SSRF_BLOCKED"),
                ("mapped.test:443", "SSRF_BLOCKED"),
                ("example.test:22", "PORT_BLOCKED"),
            ):
                reader, writer = await asyncio.open_connection("127.0.0.1", prod_proxy.port)
                writer.write(f"CONNECT {target_auth} HTTP/1.1\r\nHost: {target_auth}\r\n\r\n".encode("ascii"))
                await writer.drain()
                resp = await asyncio.wait_for(reader.read(4096), timeout=5.0)
                writer.close()
                await writer.wait_closed()
                text = resp.decode("latin-1")
                assert "403 Forbidden" in text
                assert f"X-Aegis-Proxy-Error: {expected_code}" in text
    finally:
        srv.shutdown()
        srv.server_close()


@pytest.mark.asyncio
async def test_browser_fails_closed_when_egress_proxy_unavailable(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def broken_start(self: LocalEgressProxy) -> None:
        raise EgressProxyError("Simulated bind failure")

    monkeypatch.setattr(LocalEgressProxy, "start", broken_start)
    out = await capture_website_passively(
        investigation_id=uuid4(),
        requested_url="https://example.test/",
        target_url="https://example.test/",
        preflight_redirects=[],
        options=InvestigationOptions(capture_screenshot=False),
        evidence_root=tmp_path,
        policy=DEFAULT_SAFETY_POLICY,
    )
    assert out.snapshot is None
    assert any(e.code == "EGRESS_PROXY_UNAVAILABLE" for e in out.errors)


@pytest.mark.asyncio
async def test_browser_subresource_redirect_to_metadata_blocked_by_egress_proxy(
    tmp_path: Path,
) -> None:
    srv, port = _start_target_server()
    try:
        out = await capture_website_passively(
            investigation_id=uuid4(),
            requested_url=f"http://127.0.0.1:{port}/subres-redir",
            target_url=f"http://127.0.0.1:{port}/subres-redir",
            preflight_redirects=[],
            options=InvestigationOptions(capture_screenshot=False, timeout_seconds=10),
            evidence_root=tmp_path,
            policy=NetworkSafetyPolicy(allow_loopback=True),
        )
        assert out.snapshot is not None
        assert out.snapshot.http_headers_path is not None
        assert any(
            "169.254.169.254" in b.url and b.reason == "SSRF_BLOCKED"
            for b in out.blocked_subrequests
        )
    finally:
        srv.shutdown()
        srv.server_close()


@pytest.mark.asyncio
async def test_egress_proxy_shutdown_restart_and_browser_dead_proxy_fail_closed(
    tmp_path: Path,
) -> None:
    import asyncio

    srv, port = _start_target_server()
    try:
        proxy = LocalEgressProxy(
            policy=NetworkSafetyPolicy(allow_loopback=True, allowed_ports=frozenset({80, 443, port}))
        )
        await proxy.start()
        first_port = proxy.port
        await proxy.close()

        # Stale closed port must refuse connections immediately.
        with pytest.raises(OSError):
            await asyncio.open_connection("127.0.0.1", first_port)

        # Restart cleanly works and serves validated pinned IP traffic again.
        await proxy.start()
        try:
            async with httpx.AsyncClient(proxy=proxy.proxy_url, trust_env=False) as client:
                r = await client.get(f"http://127.0.0.1:{port}/echo-host")
                assert r.status_code == 200
        finally:
            await proxy.close()

        # Calling validate_redirect_chain via dead proxy fails closed (never silent direct bypass).
        from playwright.async_api import async_playwright

        async with async_playwright() as p:
            browser = await p.chromium.launch(
                headless=True,
                args=[
                    f"--proxy-server=http://127.0.0.1:{first_port}",
                    "--proxy-bypass-list=<-loopback>",
                    "--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE 127.0.0.1",
                ],
            )
            try:
                ctx = await browser.new_context(proxy={"server": f"http://127.0.0.1:{first_port}", "bypass": ""})
                page = await ctx.new_page()
                with pytest.raises(Exception):
                    await page.goto(f"http://127.0.0.1:{port}/echo-host", timeout=5000)
                await ctx.close()
            finally:
                await browser.close()
    finally:
        srv.shutdown()
        srv.server_close()
