"""Deterministic Phase B1 website findings analyzer."""

from __future__ import annotations

from uuid import UUID

from backend.investigation.models import (
    EvidenceMetadata,
    FindingStatus,
    WebsiteFinding,
    WebsiteSnapshot,
)


def analyze_website_snapshot(
    *,
    investigation_id: UUID,
    snapshot: WebsiteSnapshot,
    evidence: list[EvidenceMetadata],
) -> list[WebsiteFinding]:
    """Convert passive website snapshot into structured WebsiteFinding records."""
    evidence_ids = [item.evidence_id for item in evidence]
    findings: list[WebsiteFinding] = []

    # 1. Page title presence
    if snapshot.page_title:
        findings.append(
            WebsiteFinding(
                investigation_id=investigation_id,
                criterion_code="WEB_PAGE_TITLE",
                title="HTML Page Title",
                status=FindingStatus.PRESENT,
                severity_hint="low",
                evidence_ids=evidence_ids,
                details={"page_title": snapshot.page_title},
            )
        )
    else:
        findings.append(
            WebsiteFinding(
                investigation_id=investigation_id,
                criterion_code="WEB_PAGE_TITLE",
                title="HTML Page Title",
                status=FindingStatus.ABSENT,
                severity_hint="low",
                evidence_ids=evidence_ids,
                details={"reason": "No non-empty <title> element observed."},
            )
        )

    # 2. Form presence (structural only; never submitted)
    if snapshot.forms:
        has_password = any(form.has_password_field for form in snapshot.forms)
        findings.append(
            WebsiteFinding(
                investigation_id=investigation_id,
                criterion_code="WEB_HTML_FORMS",
                title="HTML Forms Detected (Passive Inspection Only)",
                status=FindingStatus.PRESENT,
                severity_hint="medium" if has_password else "low",
                evidence_ids=evidence_ids,
                details={
                    "form_count": len(snapshot.forms),
                    "has_password_field": has_password,
                    "forms": [form.model_dump() for form in snapshot.forms],
                },
            )
        )
    else:
        findings.append(
            WebsiteFinding(
                investigation_id=investigation_id,
                criterion_code="WEB_HTML_FORMS",
                title="HTML Forms Detected (Passive Inspection Only)",
                status=FindingStatus.ABSENT,
                severity_hint="low",
                evidence_ids=evidence_ids,
                details={"form_count": 0},
            )
        )

    # 3. Redirect chain observation
    if snapshot.redirect_chain:
        findings.append(
            WebsiteFinding(
                investigation_id=investigation_id,
                criterion_code="WEB_REDIRECT_CHAIN",
                title="HTTP Redirects Observed",
                status=FindingStatus.PRESENT,
                severity_hint="low",
                evidence_ids=evidence_ids,
                details={
                    "hop_count": len(snapshot.redirect_chain),
                    "hops": [hop.model_dump() for hop in snapshot.redirect_chain],
                },
            )
        )
    else:
        findings.append(
            WebsiteFinding(
                investigation_id=investigation_id,
                criterion_code="WEB_REDIRECT_CHAIN",
                title="HTTP Redirects Observed",
                status=FindingStatus.ABSENT,
                severity_hint="low",
                evidence_ids=evidence_ids,
                details={"hop_count": 0},
            )
        )

    # 4. CAPTCHA / Anti-bot gate detection
    if snapshot.captcha_detected:
        findings.append(
            WebsiteFinding(
                investigation_id=investigation_id,
                criterion_code="WEB_CAPTCHA_GATE",
                title="CAPTCHA or Anti-Bot Challenge Detected",
                status=FindingStatus.PRESENT,
                severity_hint="medium",
                evidence_ids=evidence_ids,
                details={"note": "Passive inspection stopped at challenge; never bypassed."},
            )
        )
        findings.append(
            WebsiteFinding(
                investigation_id=investigation_id,
                criterion_code="WEB_PROTECTED_CONTENT",
                title="Gated Content Assessment",
                status=FindingStatus.NOT_ASSESSABLE,
                not_assessable_reason="CAPTCHA_GATED",
                severity_hint="unknown",
                evidence_ids=evidence_ids,
                details={},
            )
        )

    # 5. HTML snapshot & screenshot availability
    if snapshot.html_snapshot_path is None:
        findings.append(
            WebsiteFinding(
                investigation_id=investigation_id,
                criterion_code="WEB_HTML_SNAPSHOT",
                title="HTML Snapshot Capture",
                status=FindingStatus.NOT_ASSESSABLE,
                not_assessable_reason="HTML_SIZE_EXCEEDED",
                severity_hint="unknown",
                evidence_ids=evidence_ids,
                details={},
            )
        )

    if snapshot.screenshot_path is None:
        findings.append(
            WebsiteFinding(
                investigation_id=investigation_id,
                criterion_code="WEB_SCREENSHOT_CAPTURE",
                title="Visual Screenshot Capture",
                status=FindingStatus.NOT_ASSESSABLE,
                not_assessable_reason="SCREENSHOT_UNAVAILABLE_OR_DISABLED",
                severity_hint="unknown",
                evidence_ids=evidence_ids,
                details={},
            )
        )

    return findings
