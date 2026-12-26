"""Browser-level security tests for Playwright route guard, WebSockets, and subresources."""

from __future__ import annotations

import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from uuid import uuid4

import pytest

from backend.investigation.models import CollectionStatus, InvestigationOptions, InvestigationRequest
from backend.investigation.service import WebsiteInvestigationService
from backend.investigation.url_safety import NetworkSafetyPolicy

TEST_LOOPBACK_POLICY = NetworkSafetyPolicy(allow_loopback=True)


def _start_browser_security_server() -> tuple[ThreadingHTTPServer, int]:
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def do_GET(self) -> None:  # noqa: N802
            if self.path == "/ssrf-subresources":
                body = (
                    b"<html><head><title>Subresource Test</title></head><body>"
                    b"<script src='http://10.0.0.5/evil.js'></script>"
                    b"<iframe src='http://169.254.169.254/latest/meta-data/'></iframe>"
                    b"<script>"
                    b"try { new WebSocket('ws://127.0.0.1:59998/ws'); } catch (e) {}"
                    b"</script>"
                    b"</body></html>"
                )
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return

            if self.path == "/subresource-redirect-page":
                body = (
                    b"<html><head><title>Subresource Redirect Test</title></head><body>"
                    b"<script src='/redirect-to-metadata'></script>"
                    b"</body></html>"
                )
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return

            if self.path == "/redirect-to-metadata":
                self.send_response(302)
                self.send_header("Location", "http://169.254.169.254/latest/meta-data/")
                self.end_headers()
                return

            self.send_response(404)
            self.end_headers()

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, port


@pytest.fixture(scope="module")
def sec_server() -> int:
    server, port = _start_browser_security_server()
    try:
        yield port
    finally:
        server.shutdown()
        server.server_close()


@pytest.mark.asyncio
async def test_private_script_iframe_and_websocket_blocked_and_surfaced(
    sec_server: int, tmp_path: Path
) -> None:
    service = WebsiteInvestigationService(evidence_root=tmp_path, policy=TEST_LOOPBACK_POLICY)
    req = InvestigationRequest(
        indicator_id=uuid4(),
        target_url=f"http://127.0.0.1:{sec_server}/ssrf-subresources",
        options=InvestigationOptions(capture_screenshot=False, timeout_seconds=10),
    )

    result = await service.investigate(req)

    assert result.collection_status == CollectionStatus.PARTIAL
    assert any(err.code == "SUBREQUEST_BLOCKED" for err in result.errors)

    blocked_urls = {b.url: b for b in result.blocked_subrequests}
    assert "http://10.0.0.5/evil.js" in blocked_urls
    assert blocked_urls["http://10.0.0.5/evil.js"].resource_type == "script"
    assert blocked_urls["http://10.0.0.5/evil.js"].reason == "SSRF_BLOCKED"

    assert "http://169.254.169.254/latest/meta-data/" in blocked_urls
    assert blocked_urls["http://169.254.169.254/latest/meta-data/"].resource_type == "document"
    assert blocked_urls["http://169.254.169.254/latest/meta-data/"].reason == "SSRF_BLOCKED"

    assert "ws://127.0.0.1:59998/ws" in blocked_urls
    assert blocked_urls["ws://127.0.0.1:59998/ws"].resource_type == "websocket"
    assert blocked_urls["ws://127.0.0.1:59998/ws"].reason == "WEBSOCKET_BLOCKED"


@pytest.mark.asyncio
async def test_subresource_redirect_behavior_observed_honestly(
    sec_server: int, tmp_path: Path
) -> None:
    """Verify server-side 302 subresource redirect to metadata IP is blocked by LocalEgressProxy.

    Playwright's page.route() alone does not reliably re-intercept server-side 302
    redirects on subresources; LocalEgressProxy enforces connect-time SSRF blocking
    on every hop (including subresource redirects) and surfaces the blocked event.
    """
    service = WebsiteInvestigationService(evidence_root=tmp_path, policy=TEST_LOOPBACK_POLICY)
    req = InvestigationRequest(
        indicator_id=uuid4(),
        target_url=f"http://127.0.0.1:{sec_server}/subresource-redirect-page",
        options=InvestigationOptions(capture_screenshot=False, timeout_seconds=5),
    )

    result = await service.investigate(req)
    assert result.website is not None
    assert result.website.page_title == "Subresource Redirect Test"
    assert any(
        "169.254.169.254" in b.url and b.reason == "SSRF_BLOCKED"
        for b in result.blocked_subrequests
    )
