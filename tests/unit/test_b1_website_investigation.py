"""Unit and local-mock-server tests for Phase B1 passive website investigation."""

from __future__ import annotations

import hashlib
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from uuid import uuid4

import pytest

from backend.investigation.models import (
    CollectionStatus,
    FindingStatus,
    InvestigationOptions,
    InvestigationRequest,
)
from backend.investigation.service import WebsiteInvestigationService
from backend.investigation.url_safety import NetworkSafetyPolicy

# Isolated test-only loopback policy; never exposed in production API/config.
TEST_LOOPBACK_POLICY = NetworkSafetyPolicy(allow_loopback=True)


class _MockSiteState:
    def __init__(self) -> None:
        self.form_submissions: int = 0


def _start_local_server() -> tuple[ThreadingHTTPServer, int, _MockSiteState]:
    state = _MockSiteState()

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def do_GET(self) -> None:  # noqa: N802
            if self.path == "/normal":
                body = (
                    b"<html><head><title>Synthetic Safe Page</title></head>"
                    b"<body><h1>Welcome</h1><p>No forms here.</p></body></html>"
                )
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return

            if self.path == "/no-title":
                body = b"<html><body><p>Page without title.</p></body></html>"
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return

            if self.path == "/with-form":
                body = (
                    b"<html><head><title>Login Portal</title></head><body>"
                    b"<form action='/submit-form' method='POST'>"
                    b"<input type='text' name='user'/>"
                    b"<input type='password' name='pass'/>"
                    b"<button type='submit'>Login</button>"
                    b"</form></body></html>"
                )
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return

            if self.path == "/captcha":
                body = (
                    b"<html><head><title>Verify</title></head>"
                    b"<body><div class='g-recaptcha'></div><p>Verify you are human</p></body></html>"
                )
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return

            if self.path == "/slow":
                time.sleep(3.0)
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b"<html><body>Slow</body></html>")
                return

            if self.path == "/redirect-to-normal":
                self.send_response(302)
                self.send_header("Location", "/normal")
                self.end_headers()
                return

            self.send_response(404)
            self.end_headers()

        def do_POST(self) -> None:  # noqa: N802
            if self.path == "/submit-form":
                state.form_submissions += 1
            self.send_response(200)
            self.end_headers()

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, port, state


@pytest.fixture(scope="module")
def mock_server() -> tuple[int, _MockSiteState]:
    server, port, state = _start_local_server()
    try:
        yield port, state
    finally:
        server.shutdown()
        server.server_close()


@pytest.mark.asyncio
async def test_valid_page_without_forms_and_screenshot_sha256(
    mock_server: tuple[int, _MockSiteState], tmp_path: Path
) -> None:
    port, _ = mock_server
    service = WebsiteInvestigationService(evidence_root=tmp_path, policy=TEST_LOOPBACK_POLICY)
    req = InvestigationRequest(indicator_id=uuid4(), target_url=f"http://127.0.0.1:{port}/normal")

    result = await service.investigate(req)

    assert result.collection_status == CollectionStatus.COMPLETED
    assert result.website is not None
    assert result.website.http_status == 200
    assert result.website.page_title == "Synthetic Safe Page"
    assert result.website.forms == []
    assert result.website.screenshot_path is not None
    assert result.website.screenshot_sha256 is not None

    ss_file = tmp_path / result.website.screenshot_path
    assert ss_file.exists()
    actual_sha = hashlib.sha256(ss_file.read_bytes()).hexdigest()
    assert actual_sha == result.website.screenshot_sha256

    form_finding = next(f for f in result.findings if f.criterion_code == "WEB_HTML_FORMS")
    assert form_finding.status == FindingStatus.ABSENT


@pytest.mark.asyncio
async def test_missing_title_reported_as_absent(
    mock_server: tuple[int, _MockSiteState], tmp_path: Path
) -> None:
    port, _ = mock_server
    service = WebsiteInvestigationService(evidence_root=tmp_path, policy=TEST_LOOPBACK_POLICY)
    req = InvestigationRequest(
        indicator_id=uuid4(),
        target_url=f"http://127.0.0.1:{port}/no-title",
        options=InvestigationOptions(capture_screenshot=False),
    )

    result = await service.investigate(req)

    assert result.collection_status == CollectionStatus.COMPLETED
    assert result.website is not None
    assert result.website.page_title is None
    title_finding = next(f for f in result.findings if f.criterion_code == "WEB_PAGE_TITLE")
    assert title_finding.status == FindingStatus.ABSENT

    ss_finding = next(f for f in result.findings if f.criterion_code == "WEB_SCREENSHOT_CAPTURE")
    assert ss_finding.status == FindingStatus.NOT_ASSESSABLE


@pytest.mark.asyncio
async def test_page_with_forms_detected_and_never_submitted(
    mock_server: tuple[int, _MockSiteState], tmp_path: Path
) -> None:
    port, state = mock_server
    initial_submissions = state.form_submissions
    service = WebsiteInvestigationService(evidence_root=tmp_path, policy=TEST_LOOPBACK_POLICY)
    req = InvestigationRequest(indicator_id=uuid4(), target_url=f"http://127.0.0.1:{port}/with-form")

    result = await service.investigate(req)

    assert result.collection_status == CollectionStatus.COMPLETED
    assert result.website is not None
    assert len(result.website.forms) == 1
    assert result.website.forms[0].method == "POST"
    assert result.website.forms[0].has_password_field is True
    assert state.form_submissions == initial_submissions  # Zero submissions!

    form_finding = next(f for f in result.findings if f.criterion_code == "WEB_HTML_FORMS")
    assert form_finding.status == FindingStatus.PRESENT


@pytest.mark.asyncio
async def test_captcha_page_marks_gated_content_not_assessable(
    mock_server: tuple[int, _MockSiteState], tmp_path: Path
) -> None:
    port, _ = mock_server
    service = WebsiteInvestigationService(evidence_root=tmp_path, policy=TEST_LOOPBACK_POLICY)
    req = InvestigationRequest(indicator_id=uuid4(), target_url=f"http://127.0.0.1:{port}/captcha")

    result = await service.investigate(req)

    assert result.collection_status == CollectionStatus.PARTIAL
    assert result.website is not None
    assert result.website.captcha_detected is True
    gated = next(f for f in result.findings if f.criterion_code == "WEB_PROTECTED_CONTENT")
    assert gated.status == FindingStatus.NOT_ASSESSABLE
    assert gated.not_assessable_reason == "CAPTCHA_GATED"


@pytest.mark.asyncio
async def test_screenshot_failure_preserves_partial_investigation(
    mock_server: tuple[int, _MockSiteState],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from playwright.async_api import Error as PlaywrightError
    from playwright.async_api import Page

    async def broken_screenshot(*args: Any, **kwargs: Any) -> bytes:
        raise PlaywrightError("Simulated screenshot failure")

    monkeypatch.setattr(Page, "screenshot", broken_screenshot)

    port, _ = mock_server
    service = WebsiteInvestigationService(evidence_root=tmp_path, policy=TEST_LOOPBACK_POLICY)
    req = InvestigationRequest(indicator_id=uuid4(), target_url=f"http://127.0.0.1:{port}/normal")

    result = await service.investigate(req)

    assert result.collection_status == CollectionStatus.PARTIAL
    assert result.website is not None
    assert result.website.page_title == "Synthetic Safe Page"
    assert result.website.screenshot_path is None
    assert any(err.code == "SCREENSHOT_FAILED" for err in result.errors)


@pytest.mark.asyncio
async def test_timeout_and_unavailable_website_handled_cleanly(
    mock_server: tuple[int, _MockSiteState], tmp_path: Path
) -> None:
    port, _ = mock_server
    service = WebsiteInvestigationService(evidence_root=tmp_path, policy=TEST_LOOPBACK_POLICY)

    # Timeout case
    timeout_req = InvestigationRequest(
        indicator_id=uuid4(),
        target_url=f"http://127.0.0.1:{port}/slow",
        options=InvestigationOptions(timeout_seconds=1),
    )
    timeout_res = await service.investigate(timeout_req)
    assert timeout_res.collection_status == CollectionStatus.FAILED
    assert any(err.code == "TARGET_TIMEOUT" for err in timeout_res.errors)

    # Unavailable port case
    unreachable_req = InvestigationRequest(
        indicator_id=uuid4(),
        target_url="http://127.0.0.1:59999/down",
        options=InvestigationOptions(timeout_seconds=5),
    )
    unreachable_res = await service.investigate(unreachable_req)
    assert unreachable_res.collection_status == CollectionStatus.FAILED
    assert any(err.code == "TARGET_UNREACHABLE" for err in unreachable_res.errors)


@pytest.mark.asyncio
async def test_oversized_html_produces_partial_and_not_assessable(
    mock_server: tuple[int, _MockSiteState], tmp_path: Path
) -> None:
    port, _ = mock_server
    service = WebsiteInvestigationService(evidence_root=tmp_path, policy=TEST_LOOPBACK_POLICY)
    # Normal page is > 100 bytes; set max_html_bytes=10000 and test with a padded/monkeypatched HTML or small cap
    # Use monkeypatch-free approach: request normal page with max_html_bytes=10_000? Normal page is ~120 bytes.
    # Instead, test /oversized? Actually let's check: InvestigationOptions.max_html_bytes ge=10_000.
    # So we'll add /oversized route or monkeypatch page.content. Let's monkeypatch page.content cleanly.
    from playwright.async_api import Page

    async def huge_content(*args: Any, **kwargs: Any) -> str:
        return "<html><title>Huge</title><body>" + ("A" * 15000) + "</body></html>"

    orig_content = Page.content
    Page.content = huge_content  # type: ignore[method-assign]
    try:
        req = InvestigationRequest(
            indicator_id=uuid4(),
            target_url=f"http://127.0.0.1:{port}/normal",
            options=InvestigationOptions(capture_screenshot=False, max_html_bytes=10_000),
        )
        result = await service.investigate(req)
    finally:
        Page.content = orig_content  # type: ignore[method-assign]

    assert result.collection_status == CollectionStatus.PARTIAL
    assert result.website is not None
    assert result.website.html_snapshot_path is None
    assert any(err.code == "HTML_SIZE_EXCEEDED" for err in result.errors)
    html_finding = next(f for f in result.findings if f.criterion_code == "WEB_HTML_SNAPSHOT")
    assert html_finding.status == FindingStatus.NOT_ASSESSABLE
    assert html_finding.not_assessable_reason == "HTML_SIZE_EXCEEDED"


@pytest.mark.asyncio
async def test_production_service_blocks_localhost_end_to_end(tmp_path: Path) -> None:
    service = WebsiteInvestigationService(evidence_root=tmp_path)  # Default production policy
    req = InvestigationRequest(indicator_id=uuid4(), target_url="http://127.0.0.1:8000/")

    result = await service.investigate(req)

    assert result.collection_status == CollectionStatus.BLOCKED
    assert result.website is None
    assert result.errors[0].code == "SSRF_BLOCKED"
