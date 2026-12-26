"""Orchestrated risk scoring: Person A's formula over approved criteria only.

Why this exists
---------------
Person A's `RiskScoringService` scores *every* finding stored for an investigation and
gives any criterion code it does not know a placeholder weight of 2.0. Person B stores
observational findings (`WEB_PAGE_TITLE`, `INFRA_TLS_CERTIFICATE`, ...) and unconfigured
payment slots (`PAYMENT_SLOT_01..16`). Scored directly, a site with a *valid* TLS
certificate becomes riskier, and a CAPTCHA gate alone becomes 100% CRITICAL.

This module keeps Person A's deterministic formula (`calculate_website_risk` /
`calculate_payment_risk`) but feeds it only findings whose criterion code is in Person
A's approved rule catalogues, using Person B's `filter_scorable_findings`. Everything
else is listed in the breakdown as excluded, so nothing is hidden from the officer.
Until the team maps Person B observations onto approved criteria, scores will honestly
come out as INSUFFICIENT_DATA.
"""

from __future__ import annotations

import json
from typing import Any

from sqlalchemy.orm import Session

from backend.database.models import Finding, Investigation, RiskAssessment, generate_uuid, utc_now_iso
from backend.database.repositories import AuditLogRepository
from backend.intelligence.risk_engine import (
    PAYMENT_RULE_CATALOGUE,
    SCORING_VERSION,
    WEBSITE_RULE_CATALOGUE,
    calculate_payment_risk,
    calculate_website_risk,
)
from backend.investigation.person_a_adapter import filter_scorable_findings

ORCHESTRATION_SCORING_VERSION = f"{SCORING_VERSION}+orch-approved-only.1"
SCORABLE_INVESTIGATION_STATUSES = frozenset({"COMPLETED", "PARTIAL"})
APPROVED_WEBSITE_CODES = frozenset(WEBSITE_RULE_CATALOGUE)
APPROVED_PAYMENT_CODES = frozenset(PAYMENT_RULE_CATALOGUE)


class ScoringConflict(Exception):
    """Investigation is not in a state that can be scored."""


class ScoringNotFound(Exception):
    """Investigation does not exist."""


def _finding_to_dict(f: Finding) -> dict[str, Any]:
    try:
        evidence_ids = json.loads(f.evidence_ids_json or "[]")
    except ValueError:
        evidence_ids = []
    try:
        details = json.loads(f.details_json or "{}")
    except ValueError:
        details = {}
    return {
        "criterion_code": f.criterion_code,
        "title": f.title,
        "status": f.status,
        "not_assessable_reason": f.not_assessable_reason,
        "evidence_ids": evidence_ids,
        "details": details,
        "category": f.category,
    }


def split_findings(findings: list[Finding]) -> dict[str, Any]:
    """Split stored findings into scorable website/payment lists and an excluded list."""
    web_all = [_finding_to_dict(f) for f in findings if f.category in ("website", "infrastructure")]
    pay_all = [_finding_to_dict(f) for f in findings if f.category == "payment"]

    web_scorable = filter_scorable_findings(web_all, approved_rule_codes=APPROVED_WEBSITE_CODES)
    pay_scorable = filter_scorable_findings(pay_all, approved_rule_codes=APPROVED_PAYMENT_CODES)

    web_codes = {f["criterion_code"] for f in web_scorable}
    pay_codes = {f["criterion_code"] for f in pay_scorable}
    excluded = [
        {
            "criterion_code": f["criterion_code"],
            "category": f["category"],
            "status": f["status"],
            "reason": "NOT_IN_APPROVED_RULE_CATALOGUE",
        }
        for f in web_all + pay_all
        if f["criterion_code"] not in (web_codes if f["category"] != "payment" else pay_codes)
    ]
    return {"website": web_scorable, "payment": pay_scorable, "excluded": excluded}


def score_investigation(
    db: Session,
    investigation_id: str,
    *,
    model_confidence: float | None = None,
    model_classification: dict[str, Any] | None = None,
) -> RiskAssessment:
    """Compute and store a new RiskAssessment for one investigation (append-only)."""
    inv = db.query(Investigation).filter(Investigation.id == investigation_id).first()
    if inv is None:
        raise ScoringNotFound(investigation_id)
    if inv.status not in SCORABLE_INVESTIGATION_STATUSES:
        raise ScoringConflict(
            f"Investigation status is {inv.status}; only COMPLETED or PARTIAL investigations can be scored."
        )
    if model_confidence is not None and not 0.0 <= model_confidence <= 1.0:
        raise ValueError("model_confidence must be between 0.0 and 1.0.")

    findings = db.query(Finding).filter(Finding.investigation_id == investigation_id).all()
    parts = split_findings(findings)
    web = calculate_website_risk(parts["website"])
    pay = calculate_payment_risk(parts["payment"])

    breakdown = {
        "website_risk": web,
        "payment_risk": pay,
        "excluded_findings": parts["excluded"],
        "investigation_status": inv.status,
        "partial_collection": inv.status == "PARTIAL",
        "scoring_policy": (
            "Person A deterministic formula over Person A approved rule catalogue only; "
            "observational and unconfigured findings are excluded, never scored."
        ),
        "placeholder_catalogue_notice": (
            "Website and payment rule weights are TBD placeholders pending official specifications."
        ),
        # Advisory local-model view (website and fraud type). Never used in the percentages above.
        "model_classification": model_classification,
    }

    assessment = RiskAssessment(
        id=generate_uuid(),
        investigation_id=investigation_id,
        website_score_pct=web["score_percentage"],
        website_coverage_pct=web["coverage_percentage"],
        website_risk_band=web["risk_band"],
        payment_score_pct=pay["score_percentage"],
        payment_coverage_pct=pay["coverage_percentage"],
        payment_risk_band=pay["risk_band"],
        model_confidence=model_confidence,
        breakdown_json=json.dumps(breakdown, ensure_ascii=False),
        scoring_version=ORCHESTRATION_SCORING_VERSION,
        assessed_at=utc_now_iso(),
    )
    db.add(assessment)
    db.commit()
    db.refresh(assessment)

    AuditLogRepository(db).log_event(
        actor_type="system",
        actor_id="orchestration_scoring",
        action="RISK_SCORE_COMPUTED",
        entity_type="risk_assessments",
        entity_id=assessment.id,
        details={
            "investigation_id": investigation_id,
            "website_risk_band": web["risk_band"],
            "payment_risk_band": pay["risk_band"],
            "excluded_count": len(parts["excluded"]),
            "scoring_version": ORCHESTRATION_SCORING_VERSION,
        },
    )
    return assessment


def assessment_to_dict(row: RiskAssessment) -> dict[str, Any]:
    """Serialize a RiskAssessment in the 05_API_CONTRACT.md §2.6 shape (plus breakdown extras)."""
    breakdown = json.loads(row.breakdown_json or "{}")

    def _cat(key: str, score: float | None, band: str, coverage: float, confidence: float | None) -> dict[str, Any]:
        b = breakdown.get(key, {})
        return {
            "score_percentage": score,
            "risk_band": band,
            "assessable_criteria_count": b.get("assessable_criteria_count", 0),
            "total_criteria_count": b.get("total_criteria_count", 0),
            "coverage_percentage": coverage,
            "not_assessable_criteria": b.get("not_assessable_criteria", []),
            "contributing_rules": b.get("contributing_rules", []),
            "model_confidence": confidence,
            "linked_evidence_ids": b.get("linked_evidence_ids", []),
        }

    return {
        "risk_assessment_id": row.id,
        "investigation_id": row.investigation_id,
        # The model classifies the website, so its confidence belongs to website risk only.
        "website_risk": _cat(
            "website_risk", row.website_score_pct, row.website_risk_band, row.website_coverage_pct, row.model_confidence
        ),
        "payment_risk": _cat("payment_risk", row.payment_score_pct, row.payment_risk_band, row.payment_coverage_pct, None),
        "model_classification": breakdown.get("model_classification"),
        "excluded_findings": breakdown.get("excluded_findings", []),
        "partial_collection": breakdown.get("partial_collection", False),
        "scoring_version": row.scoring_version,
        "assessed_at": row.assessed_at,
    }
