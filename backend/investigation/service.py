"""Phase B1 passive website investigation service orchestration."""

from __future__ import annotations

import logging
from pathlib import Path
from uuid import uuid4

import httpx

from backend.investigation.browser import capture_website_passively
from backend.investigation.models import (
    CollectionStatus,
    InvestigationError,
    InvestigationRequest,
    InvestigationResult,
    utc_now,
)
from backend.investigation.url_safety import (
    DEFAULT_SAFETY_POLICY,
    DnsResolver,
    NetworkSafetyPolicy,
    UrlSafetyError,
    default_dns_resolver,
    validate_redirect_chain,
)
from backend.investigation.website_analyzer import analyze_website_snapshot

logger = logging.getLogger(__name__)

STANDARD_LIMITATIONS = [
    "Playwright route interception validates subrequests pre-flight, but browser DNS resolution has a residual DNS-rebinding/TOCTOU window unless paired with an isolated egress proxy or OS firewall.",
    "Phase B1 covers passive website inspection only; infrastructure (B2) and payment (B3) fields are empty.",
]


class WebsiteInvestigationService:
    """Executes Phase B1 passive, SSRF-guarded website investigations."""

    def __init__(
        self,
        *,
        evidence_root: Path = Path("evidence"),
        policy: NetworkSafetyPolicy = DEFAULT_SAFETY_POLICY,
        resolver: DnsResolver = default_dns_resolver,
        preflight_transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self._evidence_root = evidence_root
        self._policy = policy
        self._resolver = resolver
        self._preflight_transport = preflight_transport

    @property
    def evidence_root(self) -> Path:
        """Return configured evidence storage root path."""
        return self._evidence_root

    async def investigate(self, request: InvestigationRequest) -> InvestigationResult:
        """Run URL safety checks, redirect validation, passive Playwright capture, and analysis."""
        investigation_id = uuid4()
        started_at = utc_now()

        try:
            final_target, redirects = await validate_redirect_chain(
                request.target_url,
                max_redirects=request.options.max_redirects,
                timeout_seconds=float(request.options.timeout_seconds),
                policy=self._policy,
                resolver=self._resolver,
                transport=self._preflight_transport,
            )
        except UrlSafetyError as exc:
            logger.warning("Target blocked/failed pre-flight (%s): %s", exc.code, exc.message)
            status = (
                CollectionStatus.BLOCKED
                if exc.code in {"SSRF_BLOCKED", "UNSUPPORTED_SCHEME", "INVALID_URL"}
                else CollectionStatus.FAILED
            )
            return InvestigationResult(
                investigation_id=investigation_id,
                indicator_id=request.indicator_id,
                requested_url=request.target_url,
                collection_status=status,
                errors=[InvestigationError(code=exc.code, message=exc.message, step="url_safety")],
                limitations=list(STANDARD_LIMITATIONS),
                started_at=started_at,
                completed_at=utc_now(),
            )

        capture = await capture_website_passively(
            investigation_id=investigation_id,
            requested_url=request.target_url,
            target_url=final_target.normalized_url,
            preflight_redirects=redirects,
            options=request.options,
            evidence_root=self._evidence_root,
            policy=self._policy,
            resolver=self._resolver,
        )

        if capture.snapshot is None:
            return InvestigationResult(
                investigation_id=investigation_id,
                indicator_id=request.indicator_id,
                requested_url=request.target_url,
                collection_status=CollectionStatus.FAILED,
                evidence=capture.evidence,
                blocked_subrequests=capture.blocked_subrequests,
                errors=capture.errors,
                limitations=list(STANDARD_LIMITATIONS),
                started_at=started_at,
                completed_at=utc_now(),
            )

        findings = analyze_website_snapshot(
            investigation_id=investigation_id,
            snapshot=capture.snapshot,
            evidence=capture.evidence,
            errors=capture.errors,
            capture_screenshot=request.options.capture_screenshot,
        )

        errors = list(capture.errors)
        if capture.blocked_subrequests:
            errors.append(
                InvestigationError(
                    code="SUBREQUEST_BLOCKED",
                    message=(
                        f"Blocked {len(capture.blocked_subrequests)} disallowed "
                        "subresource/WebSocket request(s) during passive rendering."
                    ),
                    step="browser_route_guard",
                )
            )

        has_nonfatal_errors = bool(errors) or capture.snapshot.captcha_detected
        collection_status = CollectionStatus.PARTIAL if has_nonfatal_errors else CollectionStatus.COMPLETED

        return InvestigationResult(
            investigation_id=investigation_id,
            indicator_id=request.indicator_id,
            requested_url=request.target_url,
            collection_status=collection_status,
            website=capture.snapshot,
            findings=findings,
            evidence=capture.evidence,
            blocked_subrequests=capture.blocked_subrequests,
            errors=errors,
            limitations=list(STANDARD_LIMITATIONS),
            started_at=started_at,
            completed_at=utc_now(),
        )
