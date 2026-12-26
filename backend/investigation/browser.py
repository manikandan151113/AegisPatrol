"""Safe, passive-only Playwright browser lifecycle and DOM extraction (Phase B1)."""

from __future__ import annotations

import asyncio
import hashlib
import logging
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit
from uuid import UUID, uuid4

from playwright.async_api import Error as PlaywrightError
from playwright.async_api import Page, Route, WebSocketRoute, async_playwright

from backend.investigation.models import (
    BlockedSubrequest,
    EvidenceMetadata,
    FormSummary,
    InvestigationError,
    InvestigationOptions,
    RedirectHop,
    WebsiteSnapshot,
    utc_now,
)
from backend.investigation.url_safety import (
    DEFAULT_SAFETY_POLICY,
    DnsResolver,
    NetworkSafetyPolicy,
    UrlSafetyError,
    default_dns_resolver,
    validate_url_safety,
)

logger = logging.getLogger(__name__)

CAPTCHA_MARKERS = (
    "g-recaptcha",
    "h-captcha",
    "cf-turnstile",
    "captcha",
    "verify you are human",
)


@dataclass
class BrowserCaptureOutput:
    """Raw output returned by passive Playwright page inspection."""

    snapshot: WebsiteSnapshot | None
    evidence: list[EvidenceMetadata] = field(default_factory=list)
    errors: list[InvestigationError] = field(default_factory=list)
    blocked_subrequests: list[BlockedSubrequest] = field(default_factory=list)
    timed_out: bool = False


def _safe_investigation_dir(evidence_root: Path, investigation_id: UUID) -> Path:
    """Resolve investigation evidence directory with path-traversal protection."""
    root_resolved = evidence_root.resolve()
    target = (root_resolved / "investigations" / str(investigation_id)).resolve()
    if root_resolved not in target.parents:
        raise ValueError("Resolved evidence directory escapes configured evidence root.")
    return target


def _write_artifact(
    target_path: Path,
    content: bytes,
    evidence_root: Path,
) -> tuple[str, str, int]:
    """Write artifact bytes once and return (relative_posix_path, sha256_hex, byte_size)."""
    target_path.parent.mkdir(parents=True, exist_ok=True)
    target_path.write_bytes(content)
    sha256_hex = hashlib.sha256(content).hexdigest()
    rel_path = target_path.resolve().relative_to(evidence_root.resolve()).as_posix()
    return rel_path, sha256_hex, len(content)


def _detect_captcha(html_content: str, visible_text: str) -> bool:
    """Passively detect common CAPTCHA/anti-bot markers without attempting bypass."""
    combined = f"{html_content[:50000]}\n{visible_text[:10000]}".lower()
    return any(marker in combined for marker in CAPTCHA_MARKERS)


async def _extract_forms(page: Page) -> list[FormSummary]:
    """Passively inspect form structure in the DOM without filling or submitting."""
    raw_forms: list[dict[str, Any]] = await page.evaluate(
        """() => {
            return Array.from(document.querySelectorAll('form')).slice(0, 50).map(form => {
                const inputs = Array.from(form.querySelectorAll('input, select, textarea'));
                const inputTypes = inputs.map(el => (el.getAttribute('type') || el.tagName).toLowerCase());
                return {
                    action: form.getAttribute('action'),
                    method: (form.getAttribute('method') || 'GET').toUpperCase(),
                    input_types: inputTypes,
                    has_password_field: inputTypes.includes('password'),
                    has_file_upload: inputTypes.includes('file')
                };
            });
        }"""
    )
    return [FormSummary(**item) for item in raw_forms]


async def capture_website_passively(
    *,
    investigation_id: UUID,
    requested_url: str,
    target_url: str,
    preflight_redirects: list[RedirectHop],
    options: InvestigationOptions,
    evidence_root: Path,
    policy: NetworkSafetyPolicy = DEFAULT_SAFETY_POLICY,
    resolver: DnsResolver = default_dns_resolver,
) -> BrowserCaptureOutput:
    """Navigate passively to target_url in a restricted Playwright context."""
    errors: list[InvestigationError] = []
    evidence: list[EvidenceMetadata] = []
    blocked_subrequests: list[BlockedSubrequest] = []
    timeout_ms = options.timeout_seconds * 1000

    inv_dir = _safe_investigation_dir(evidence_root, investigation_id)

    async with async_playwright() as p:
        browser = await p.chromium.launch(headless=True)
        context = await browser.new_context(
            accept_downloads=False,
            service_workers="block",
            ignore_https_errors=False,
            java_script_enabled=True,
        )

        try:
            page = await context.new_page()
            page.set_default_timeout(timeout_ms)
            page.set_default_navigation_timeout(timeout_ms)

            # Close any popup windows immediately without interacting.
            page.on("popup", lambda popup: asyncio.create_task(popup.close()))

            async def _route_guard(route: Route) -> None:
                req = route.request
                if req.resource_type == "websocket":
                    blocked_subrequests.append(
                        BlockedSubrequest(
                            url=req.url,
                            resource_type=req.resource_type,
                            reason="WEBSOCKET_BLOCKED",
                            timestamp=utc_now(),
                        )
                    )
                    await route.abort("blockedbyclient")
                    return

                scheme = urlsplit(req.url).scheme.lower()
                if scheme in ("data", "about"):
                    await route.continue_()
                    return

                if scheme not in ("http", "https"):
                    blocked_subrequests.append(
                        BlockedSubrequest(
                            url=req.url,
                            resource_type=req.resource_type,
                            reason=f"UNSUPPORTED_SCHEME:{scheme}",
                            timestamp=utc_now(),
                        )
                    )
                    await route.abort("blockedbyclient")
                    return

                try:
                    validate_url_safety(req.url, policy=policy, resolver=resolver)
                except UrlSafetyError as exc:
                    blocked_subrequests.append(
                        BlockedSubrequest(
                            url=req.url,
                            resource_type=req.resource_type,
                            reason=exc.code,
                            timestamp=utc_now(),
                        )
                    )
                    await route.abort("blockedbyclient")
                    return

                await route.continue_()

            async def _ws_guard(ws_route: WebSocketRoute) -> None:
                blocked_subrequests.append(
                    BlockedSubrequest(
                        url=ws_route.url,
                        resource_type="websocket",
                        reason="WEBSOCKET_BLOCKED",
                        timestamp=utc_now(),
                    )
                )
                await ws_route.close()

            await page.route("**/*", _route_guard)
            await page.route_web_socket("**/*", _ws_guard)

            try:
                response = await page.goto(target_url, wait_until="domcontentloaded", timeout=timeout_ms)
            except PlaywrightError as exc:
                msg = str(exc)
                is_timeout = "Timeout" in msg or "timeout" in msg
                code = "BROWSER_TIMEOUT" if is_timeout else "NAVIGATION_FAILED"
                errors.append(InvestigationError(code=code, message=msg, step="browser_goto"))
                return BrowserCaptureOutput(
                    snapshot=None,
                    evidence=evidence,
                    errors=errors,
                    blocked_subrequests=blocked_subrequests,
                    timed_out=is_timeout,
                )

            http_status = response.status if response is not None else None
            final_url = page.url

            raw_title = (await page.title()).strip()
            page_title = raw_title if raw_title else None

            raw_text = await page.evaluate(
                "() => (document.body && document.body.innerText) ? document.body.innerText : ''"
            )
            truncated = len(raw_text) > options.max_text_chars
            visible_text = raw_text[: options.max_text_chars] if raw_text else ""

            forms = await _extract_forms(page)
            html_content = await page.content()
            captcha_detected = _detect_captcha(html_content, visible_text)

            html_raw_bytes = html_content.encode("utf-8")
            rel_html: str | None = None
            html_sha: str | None = None
            if len(html_raw_bytes) > options.max_html_bytes:
                errors.append(
                    InvestigationError(
                        code="HTML_SIZE_EXCEEDED",
                        message=(
                            f"HTML snapshot size ({len(html_raw_bytes)} bytes) exceeds "
                            f"max_html_bytes ({options.max_html_bytes})."
                        ),
                        step="browser_html_snapshot",
                    )
                )
            else:
                html_ev_id = uuid4()
                html_path = inv_dir / "page_content" / f"{html_ev_id}.html"
                rel_html, html_sha, html_bytes = _write_artifact(
                    html_path, html_raw_bytes, evidence_root
                )
                evidence.append(
                    EvidenceMetadata(
                        evidence_id=html_ev_id,
                        investigation_id=investigation_id,
                        artifact_type="html_snapshot",
                        storage_path=rel_html,
                        sha256_hash=html_sha,
                        byte_size=html_bytes,
                        collection_method="headless_render_readonly",
                        verification_status="VERIFIED",
                    )
                )

            screenshot_rel: str | None = None
            screenshot_sha: str | None = None
            if options.capture_screenshot:
                try:
                    png_bytes = await page.screenshot(full_page=True, timeout=min(timeout_ms, 10000))
                    ss_ev_id = uuid4()
                    ss_path = inv_dir / "screenshots" / f"{ss_ev_id}.png"
                    screenshot_rel, screenshot_sha, ss_bytes = _write_artifact(
                        ss_path, png_bytes, evidence_root
                    )
                    evidence.append(
                        EvidenceMetadata(
                            evidence_id=ss_ev_id,
                            investigation_id=investigation_id,
                            artifact_type="screenshot",
                            storage_path=screenshot_rel,
                            sha256_hash=screenshot_sha,
                            byte_size=ss_bytes,
                            collection_method="headless_render_readonly",
                            verification_status="VERIFIED",
                        )
                    )
                except PlaywrightError as exc:
                    logger.warning("Screenshot capture failed for %s: %s", investigation_id, exc)
                    errors.append(
                        InvestigationError(
                            code="SCREENSHOT_FAILED",
                            message=f"Screenshot capture failed: {exc}",
                            step="browser_screenshot",
                        )
                    )

            snapshot = WebsiteSnapshot(
                requested_url=requested_url,
                final_url=final_url,
                http_status=http_status,
                redirect_chain=preflight_redirects,
                page_title=page_title,
                visible_text=visible_text,
                visible_text_truncated=truncated,
                forms=forms,
                captcha_detected=captcha_detected,
                screenshot_path=screenshot_rel,
                screenshot_sha256=screenshot_sha,
                html_snapshot_path=rel_html,
                html_sha256=html_sha,
                collected_at=utc_now(),
            )
            return BrowserCaptureOutput(
                snapshot=snapshot,
                evidence=evidence,
                errors=errors,
                blocked_subrequests=blocked_subrequests,
                timed_out=False,
            )
        finally:
            await context.close()
            await browser.close()
