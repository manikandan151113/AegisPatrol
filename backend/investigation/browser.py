"""Safe, passive-only Playwright browser lifecycle and DOM extraction (Phase B1)."""

from __future__ import annotations

import asyncio
import json
import logging
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit
from uuid import UUID

from playwright.async_api import Error as PlaywrightError
from playwright.async_api import Page, Route, WebSocketRoute, async_playwright

from backend.evidence import (
    ArtifactType,
    AuditAction,
    AuditLogger,
    EvidenceConflictError,
    EvidenceProvenance,
    EvidenceSecurityError,
    EvidenceSizeError,
    EvidenceStorageError,
    EvidenceStore,
)
from backend.investigation.egress_proxy import EgressProxyError, LocalEgressProxy
from backend.investigation.models import (
    BlockedSubrequest,
    EvidenceMetadata,
    FormSummary,
    InvestigationError,
    InvestigationOptions,
    RedirectHop,
    WebsiteAccessState,
    WebsiteSnapshot,
    utc_now,
)
from backend.investigation.url_safety import (
    DEFAULT_SAFETY_POLICY,
    BoundedDnsResolver,
    DnsResolver,
    NetworkSafetyPolicy,
    UrlSafetyError,
    default_dns_resolver,
    effective_allowed_ports,
    normalize_url,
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
GEO_RESTRICTED_MARKERS = (
    "not available in your country",
    "not available in your region",
    "geo-restricted",
    "geographically restricted",
    "access from your country is restricted",
)
EXPIRED_MARKERS = (
    "domain has expired",
    "this domain is expired",
    "page has expired",
    "offer expired",
)
# Only trusted on short pages, so an article that mentions these words isn't misread.
SHORT_NOTICE_CHARS = 1500
SUSPENDED_MARKERS = (
    "account suspended",
    "account has been suspended",
    "this account has been disabled",
    "website has been suspended",
)
PRIVATE_PROFILE_MARKERS = ("this account is private", "this profile is private")
SENSITIVE_HEADERS = frozenset(
    {"set-cookie", "cookie", "authorization", "proxy-authorization", "x-api-key"}
)


def _sanitize_headers(raw_headers: dict[str, str], *, max_headers: int = 64) -> dict[str, str]:
    sanitized: dict[str, str] = {}
    for key, val in list(raw_headers.items())[:max_headers]:
        k_lower = str(key).strip().lower()
        if not k_lower:
            continue
        sanitized[k_lower] = "[REDACTED]" if k_lower in SENSITIVE_HEADERS else str(val)[:1024]
    return sanitized


def _classify_website_access_state(
    *,
    http_status: int | None,
    content_type: str,
    captcha_detected: bool,
    visible_text: str,
    has_errors: bool,
) -> WebsiteAccessState:
    if captcha_detected:
        return WebsiteAccessState.CAPTCHA_PROTECTED
    if http_status == 401:
        return WebsiteAccessState.AUTH_REQUIRED
    if http_status == 410:
        return WebsiteAccessState.EXPIRED_OR_GONE
    lowered = visible_text[:4000].lower()
    if http_status == 403 and any(m in lowered for m in GEO_RESTRICTED_MARKERS):
        return WebsiteAccessState.GEO_RESTRICTED
    if len(visible_text) <= SHORT_NOTICE_CHARS:
        if any(m in lowered for m in SUSPENDED_MARKERS):
            return WebsiteAccessState.ACCOUNT_SUSPENDED
        if any(m in lowered for m in PRIVATE_PROFILE_MARKERS):
            return WebsiteAccessState.PRIVATE_PROFILE
    if http_status == 403:
        return WebsiteAccessState.ACCESS_DENIED
    if http_status is not None and http_status >= 400:
        return WebsiteAccessState.UNAVAILABLE
    if any(m in lowered for m in EXPIRED_MARKERS):
        return WebsiteAccessState.EXPIRED_OR_GONE
    if content_type and not any(
        allowed in content_type.lower() for allowed in ("text/html", "application/xhtml", "text/plain")
    ):
        return WebsiteAccessState.UNSUPPORTED_CONTENT
    if not visible_text.strip():
        return WebsiteAccessState.EMPTY_PAGE
    if has_errors:
        return WebsiteAccessState.PARTIAL_COLLECTION
    return WebsiteAccessState.ACCESSIBLE


@dataclass
class BrowserCaptureOutput:
    """Raw output returned by passive Playwright page inspection."""

    snapshot: WebsiteSnapshot | None
    evidence: list[EvidenceMetadata] = field(default_factory=list)
    errors: list[InvestigationError] = field(default_factory=list)
    blocked_subrequests: list[BlockedSubrequest] = field(default_factory=list)
    timed_out: bool = False


def _safe_investigation_dir(evidence_root: Path, investigation_id: UUID) -> Path:
    """Resolve investigation evidence directory via EvidenceStore (compatibility wrapper)."""
    try:
        return EvidenceStore(evidence_root=evidence_root).safe_investigation_dir(investigation_id)
    except EvidenceSecurityError as exc:
        raise ValueError(str(exc)) from exc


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
    require_egress_proxy: bool = True,
) -> BrowserCaptureOutput:
    """Navigate passively to target_url in a restricted Playwright context behind LocalEgressProxy."""
    errors: list[InvestigationError] = []
    evidence: list[EvidenceMetadata] = []
    blocked_subrequests: list[BlockedSubrequest] = []
    timeout_ms = options.timeout_seconds * 1000
    dns_timeout = min(float(options.timeout_seconds), 5.0)

    evidence_store = EvidenceStore(evidence_root=evidence_root)
    audit_logger = AuditLogger(evidence_store)
    evidence_store.safe_investigation_dir(investigation_id)

    try:
        canonical_requested = normalize_url(requested_url)
    except UrlSafetyError:
        canonical_requested = None

    parsed_target = urlsplit(target_url)
    target_port = parsed_target.port or (443 if parsed_target.scheme.lower() == "https" else 80)
    proxy_policy = NetworkSafetyPolicy(
        allow_loopback=policy.allow_loopback,
        allowed_ports=effective_allowed_ports(policy, target_port=target_port),
    )
    bounded_resolver = (
        resolver
        if isinstance(resolver, BoundedDnsResolver)
        else BoundedDnsResolver(resolver, timeout_seconds=dns_timeout)
    )
    owns_resolver = not isinstance(resolver, BoundedDnsResolver)

    proxy: LocalEgressProxy | None = None
    if require_egress_proxy:
        proxy = LocalEgressProxy(
            policy=proxy_policy,
            resolver=bounded_resolver,
            connect_timeout=min(float(options.timeout_seconds), 10.0),
            read_timeout=float(options.timeout_seconds),
            dns_timeout=dns_timeout,
        )
        try:
            await proxy.start()
        except EgressProxyError as exc:
            if owns_resolver:
                bounded_resolver.close(wait=False)
            errors.append(
                InvestigationError(
                    code="EGRESS_PROXY_UNAVAILABLE",
                    message=f"Mandatory SSRF egress proxy failed to start (fail closed): {exc}",
                    step="egress_proxy",
                )
            )
            return BrowserCaptureOutput(
                snapshot=None,
                evidence=evidence,
                errors=errors,
                blocked_subrequests=blocked_subrequests,
                timed_out=False,
            )

    try:
        async with async_playwright() as p:
            browser = None
            context = None
            popup_tasks: set[asyncio.Task[None]] = set()

            try:
                launch_args: list[str] = []
                if proxy is not None:
                    # Force all browser traffic (including loopback and DNS) strictly through LocalEgressProxy.
                    launch_args = [
                        "--proxy-bypass-list=<-loopback>",
                        "--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE 127.0.0.1",
                    ]
                browser = await p.chromium.launch(headless=True, args=launch_args)
                context_kwargs: dict[str, Any] = {
                    "accept_downloads": False,
                    "service_workers": "block",
                    "ignore_https_errors": False,
                    "java_script_enabled": True,
                }
                if proxy is not None:
                    context_kwargs["proxy"] = {"server": proxy.proxy_url, "bypass": ""}
                context = await browser.new_context(**context_kwargs)

                page = await context.new_page()
                page.set_default_timeout(timeout_ms)
                page.set_default_navigation_timeout(timeout_ms)

                # Close any popup windows immediately without interacting; track tasks for clean teardown.
                async def _safe_close_popup(popup: Page) -> None:
                    try:
                        await popup.close()
                    except Exception:
                        logger.debug("Popup close failed during passive capture teardown.", exc_info=True)

                def _on_popup(popup: Page) -> None:
                    task = asyncio.create_task(_safe_close_popup(popup))
                    popup_tasks.add(task)
                    task.add_done_callback(popup_tasks.discard)

                page.on("popup", _on_popup)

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
                        await asyncio.get_running_loop().run_in_executor(
                            None,
                            lambda: validate_url_safety(
                                req.url, policy=proxy_policy, resolver=bounded_resolver
                            ),
                        )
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
                    lower_msg = msg.lower()
                    is_timeout = "timeout" in lower_msg
                    is_tls = any(tok in lower_msg for tok in ("err_cert", "ssl", "tls"))
                    code = (
                        "BROWSER_TIMEOUT"
                        if is_timeout
                        else ("TLS_VALIDATION_FAILED" if is_tls else "NAVIGATION_FAILED")
                    )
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
                raw_resp_headers: dict[str, str] = {}
                if response is not None:
                    try:
                        all_hdrs = await response.all_headers()
                        raw_resp_headers = {str(k): str(v) for k, v in all_hdrs.items()}
                    except Exception:
                        raw_resp_headers = dict(getattr(response, "headers", {}) or {})
                sanitized_headers = _sanitize_headers(raw_resp_headers)
                content_type = sanitized_headers.get("content-type", "")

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
                    try:
                        html_record = evidence_store.store_bytes(
                            investigation_id=investigation_id,
                            artifact_type=ArtifactType.HTML_SNAPSHOT,
                            content=html_raw_bytes,
                            extension="html",
                            mime_type="text/html; charset=utf-8",
                            provenance=EvidenceProvenance(
                                collection_method="headless_render_readonly",
                                source_url=final_url,
                            ),
                        )
                        audit_logger.record_event(
                            investigation_id=investigation_id,
                            evidence_id=html_record.evidence_id,
                            action=AuditAction.EVIDENCE_CREATED,
                            details={"artifact_type": html_record.artifact_type.value, "sha256": html_record.sha256_hash},
                        )
                        rel_html = html_record.storage_path
                        html_sha = html_record.sha256_hash
                        evidence.append(
                            EvidenceMetadata(
                                evidence_id=html_record.evidence_id,
                                investigation_id=investigation_id,
                                artifact_type="html_snapshot",
                                storage_path=html_record.storage_path,
                                sha256_hash=html_record.sha256_hash,
                                byte_size=html_record.byte_size,
                                collected_at=html_record.created_at,
                                collection_method="headless_render_readonly",
                                verification_status="VERIFIED",
                            )
                        )
                    except EvidenceSizeError as exc:
                        errors.append(
                            InvestigationError(
                                code="HTML_SIZE_EXCEEDED",
                                message=f"HTML snapshot exceeded EvidenceStore limit: {exc}",
                                step="browser_html_snapshot",
                            )
                        )
                    except (EvidenceConflictError, EvidenceStorageError, EvidenceSecurityError) as exc:
                        logger.warning("HTML snapshot storage failed for %s: %s", investigation_id, exc)
                        errors.append(
                            InvestigationError(
                                code="HTML_STORAGE_FAILED",
                                message=f"HTML snapshot persistence failed: {exc}",
                                step="browser_html_snapshot",
                            )
                        )

                # Persist sanitized HTTP response headers evidence artifact when available.
                headers_rel: str | None = None
                headers_sha: str | None = None
                if sanitized_headers:
                    try:
                        hdr_bytes = json.dumps(
                            {
                                "final_url": final_url,
                                "http_status": http_status,
                                "headers": sanitized_headers,
                            },
                            sort_keys=True,
                            indent=2,
                        ).encode("utf-8")
                        hdr_rec = evidence_store.store_bytes(
                            investigation_id=investigation_id,
                            artifact_type=ArtifactType.HTTP_HEADERS,
                            content=hdr_bytes,
                            extension="json",
                            mime_type="application/json",
                            provenance=EvidenceProvenance(
                                collection_method="headless_render_readonly",
                                source_url=final_url,
                            ),
                        )
                        audit_logger.record_event(
                            investigation_id=investigation_id,
                            evidence_id=hdr_rec.evidence_id,
                            action=AuditAction.EVIDENCE_CREATED,
                            details={"artifact_type": hdr_rec.artifact_type.value, "sha256": hdr_rec.sha256_hash},
                        )
                        headers_rel = hdr_rec.storage_path
                        headers_sha = hdr_rec.sha256_hash
                        evidence.append(
                            EvidenceMetadata(
                                evidence_id=hdr_rec.evidence_id,
                                investigation_id=investigation_id,
                                artifact_type="http_headers",
                                storage_path=hdr_rec.storage_path,
                                sha256_hash=hdr_rec.sha256_hash,
                                byte_size=hdr_rec.byte_size,
                                collected_at=hdr_rec.created_at,
                                collection_method="headless_render_readonly",
                                verification_status="VERIFIED",
                            )
                        )
                    except (EvidenceConflictError, EvidenceSizeError, EvidenceStorageError, EvidenceSecurityError) as exc:
                        logger.warning("HTTP headers storage failed for %s: %s", investigation_id, exc)
                        errors.append(
                            InvestigationError(
                                code="HTTP_HEADERS_STORAGE_FAILED",
                                message=f"HTTP headers persistence failed: {exc}",
                                step="browser_http_headers",
                            )
                        )

                # Persist redirect chain artifact when redirects were observed.
                redir_rel: str | None = None
                redir_sha: str | None = None
                if preflight_redirects:
                    try:
                        redir_bytes = json.dumps(
                            {
                                "requested_url": requested_url,
                                "final_url": final_url,
                                "hops": [hop.model_dump() for hop in preflight_redirects],
                            },
                            sort_keys=True,
                            indent=2,
                        ).encode("utf-8")
                        redir_rec = evidence_store.store_bytes(
                            investigation_id=investigation_id,
                            artifact_type=ArtifactType.REDIRECT_CHAIN,
                            content=redir_bytes,
                            extension="json",
                            mime_type="application/json",
                            provenance=EvidenceProvenance(
                                collection_method="passive_http",
                                source_url=requested_url,
                            ),
                        )
                        audit_logger.record_event(
                            investigation_id=investigation_id,
                            evidence_id=redir_rec.evidence_id,
                            action=AuditAction.EVIDENCE_CREATED,
                            details={"artifact_type": redir_rec.artifact_type.value, "sha256": redir_rec.sha256_hash},
                        )
                        redir_rel = redir_rec.storage_path
                        redir_sha = redir_rec.sha256_hash
                        evidence.append(
                            EvidenceMetadata(
                                evidence_id=redir_rec.evidence_id,
                                investigation_id=investigation_id,
                                artifact_type="redirect_chain",
                                storage_path=redir_rec.storage_path,
                                sha256_hash=redir_rec.sha256_hash,
                                byte_size=redir_rec.byte_size,
                                collected_at=redir_rec.created_at,
                                collection_method="passive_http",
                                verification_status="VERIFIED",
                            )
                        )
                    except (EvidenceConflictError, EvidenceSizeError, EvidenceStorageError, EvidenceSecurityError) as exc:
                        logger.warning("Redirect chain storage failed for %s: %s", investigation_id, exc)
                        errors.append(
                            InvestigationError(
                                code="REDIRECT_CHAIN_STORAGE_FAILED",
                                message=f"Redirect chain persistence failed: {exc}",
                                step="browser_redirect_chain",
                            )
                        )

                screenshot_rel: str | None = None
                screenshot_sha: str | None = None
                if options.capture_screenshot:
                    try:
                        png_bytes = await page.screenshot(full_page=True, timeout=min(timeout_ms, 10000))
                        ss_record = evidence_store.store_bytes(
                            investigation_id=investigation_id,
                            artifact_type=ArtifactType.SCREENSHOT,
                            content=png_bytes,
                            extension="png",
                            mime_type="image/png",
                            provenance=EvidenceProvenance(
                                collection_method="headless_render_readonly",
                                source_url=final_url,
                            ),
                        )
                        audit_logger.record_event(
                            investigation_id=investigation_id,
                            evidence_id=ss_record.evidence_id,
                            action=AuditAction.EVIDENCE_CREATED,
                            details={"artifact_type": ss_record.artifact_type.value, "sha256": ss_record.sha256_hash},
                        )
                        screenshot_rel = ss_record.storage_path
                        screenshot_sha = ss_record.sha256_hash
                        evidence.append(
                            EvidenceMetadata(
                                evidence_id=ss_record.evidence_id,
                                investigation_id=investigation_id,
                                artifact_type="screenshot",
                                storage_path=ss_record.storage_path,
                                sha256_hash=ss_record.sha256_hash,
                                byte_size=ss_record.byte_size,
                                collected_at=ss_record.created_at,
                                collection_method="headless_render_readonly",
                                verification_status="VERIFIED",
                            )
                        )
                    except EvidenceSizeError as exc:
                        logger.warning("Screenshot exceeded EvidenceStore limit for %s: %s", investigation_id, exc)
                        errors.append(
                            InvestigationError(
                                code="SCREENSHOT_SIZE_EXCEEDED",
                                message=f"Screenshot exceeded EvidenceStore limit: {exc}",
                                step="browser_screenshot",
                            )
                        )
                    except (EvidenceConflictError, EvidenceStorageError, EvidenceSecurityError) as exc:
                        logger.warning("Screenshot storage failed for %s: %s", investigation_id, exc)
                        errors.append(
                            InvestigationError(
                                code="SCREENSHOT_STORAGE_FAILED",
                                message=f"Screenshot persistence failed: {exc}",
                                step="browser_screenshot",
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

                access_state = _classify_website_access_state(
                    http_status=http_status,
                    content_type=content_type,
                    captcha_detected=captcha_detected,
                    visible_text=visible_text,
                    has_errors=bool(errors),
                )

                snapshot = WebsiteSnapshot(
                    requested_url=requested_url,
                    canonical_url=canonical_requested,
                    final_url=final_url,
                    http_status=http_status,
                    response_headers=sanitized_headers,
                    access_state=access_state,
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
                    http_headers_path=headers_rel,
                    http_headers_sha256=headers_sha,
                    redirect_chain_path=redir_rel,
                    redirect_chain_sha256=redir_sha,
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
                if popup_tasks:
                    pending = list(popup_tasks)
                    for task in pending:
                        task.cancel()
                    await asyncio.gather(*pending, return_exceptions=True)
                if context is not None:
                    try:
                        await context.close()
                    except Exception as exc:
                        logger.warning(
                            "Playwright context close failed for %s: %s", investigation_id, exc
                        )
                        errors.append(
                            InvestigationError(
                                code="BROWSER_CONTEXT_CLOSE_FAILED",
                                message=f"Context cleanup failed: {exc}",
                                step="browser_cleanup",
                            )
                        )
                if browser is not None:
                    try:
                        await browser.close()
                    except Exception as exc:
                        logger.warning(
                            "Playwright browser close failed for %s: %s", investigation_id, exc
                        )
                        errors.append(
                            InvestigationError(
                                code="BROWSER_CLOSE_FAILED",
                                message=f"Browser cleanup failed: {exc}",
                                step="browser_cleanup",
                            )
                        )
    finally:
        if proxy is not None:
            existing_urls = {b.url for b in blocked_subrequests}
            for ev in proxy.blocked_events:
                if ev.url not in existing_urls:
                    blocked_subrequests.append(
                        BlockedSubrequest(
                            url=ev.url,
                            resource_type=f"proxy_{ev.method.lower()}",
                            reason=ev.reason,
                            timestamp=ev.timestamp,
                        )
                    )
                    existing_urls.add(ev.url)
            await proxy.close()
        if owns_resolver:
            bounded_resolver.close(wait=False)
