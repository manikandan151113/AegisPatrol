"""Orchestrated risk scoring: Person A's formula over approved criteria only.

Why this exists
---------------
Person B stores observational findings (`WEB_PAGE_TITLE`, `INFRA_TLS_CERTIFICATE`, ...)
and unconfigured payment slots (`PAYMENT_SLOT_01..16`). They are facts, not fraud criteria,
so they must never raise a score.

This module keeps Person A's deterministic formula (`calculate_website_risk` /
`calculate_payment_risk`) but feeds it only findings whose criterion code is in Person
A's approved rule catalogues, using Person B's `filter_scorable_findings`. Everything
else is listed in the breakdown as excluded, so nothing is hidden from the officer.

Person A's catalogues and band thresholds are empty until the official rules are approved,
so results are `UNCONFIGURED` with no percentage. They are read on every call: once rules
are supplied there, percentages work here without further changes.

Until then, RISK_RULES_PROFILE=provisional scores both risks with `provisional_rules.py`.
Those results are marked PROVISIONAL everywhere.
"""

from __future__ import annotations

import json
from typing import Any

from sqlalchemy.orm import Session

from backend.database.models import Complaint, Evidence, Finding, Indicator, Investigation, RiskAssessment, generate_uuid, utc_now_iso
from backend.database.repositories import AuditLogRepository
from backend.evidence import EvidenceStore
from backend.intelligence import risk_engine
from backend.intelligence.risk_engine import (
    RISK_BAND_UNCONFIGURED,
    SCORING_VERSION,
    InvalidFindingError,
    calculate_payment_risk,
    calculate_website_risk,
)
from backend.investigation.person_a_adapter import filter_scorable_findings
from backend.orchestration import provisional_rules
from backend.orchestration.classifier import html_to_text
from backend.orchestration.evidence import verify_evidence_row

ORCHESTRATION_SCORING_VERSION = f"{SCORING_VERSION}+orch-approved-only.1"
PROVISIONAL_SCORING_VERSION = f"{provisional_rules.PROVISIONAL_VERSION}+orch.1"
SCORABLE_INVESTIGATION_STATUSES = frozenset({"COMPLETED", "PARTIAL"})


class ScoringConflict(Exception):
    """Investigation is not in a state that can be scored."""


class ScoringNotFound(Exception):
    """Investigation does not exist."""


def uses_provisional_rules(profile: str) -> bool:
    """Provisional rules apply only when asked for, and never once any official ones exist."""
    return profile == "provisional" and not (risk_engine.WEBSITE_RULE_CATALOGUE or risk_engine.PAYMENT_RULE_CATALOGUE)


def scoring_version(profile: str) -> str:
    return PROVISIONAL_SCORING_VERSION if uses_provisional_rules(profile) else ORCHESTRATION_SCORING_VERSION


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


def _verified_bytes(db: Session, store: EvidenceStore | None, inv_id: str, kind: str) -> tuple[bytes | None, str | None]:
    """Content of one evidence file, only if it still matches its recorded hash."""
    row = db.query(Evidence).filter(Evidence.investigation_id == inv_id, Evidence.artifact_type == kind).first()
    if store is None or row is None or verify_evidence_row(store, row)["status"] != "VERIFIED":
        return None, None
    return store.read_bytes_safe(row.storage_path), row.id


def _provisional_payment_criteria(
    db: Session, store: EvidenceStore | None, inv: Investigation, gated: bool
) -> list[dict[str, Any]]:
    html, html_id = (None, None) if gated else _verified_bytes(db, store, inv.id, "html_snapshot")
    raw, raw_id = _verified_bytes(db, store, inv.id, "payment_analysis_json")
    indicators = None
    if raw is not None:
        try:
            indicators = list(json.loads(raw)["indicators"])
        except (ValueError, KeyError, TypeError):
            indicators, raw_id = None, None
    others = 0
    upis = provisional_rules.upi_ids(indicators or [])
    if upis:
        own = db.query(Indicator.complaint_id).filter(Indicator.id == inv.indicator_id).scalar()
        others = (
            db.query(Indicator.complaint_id)
            .join(Complaint, Complaint.id == Indicator.complaint_id)
            .filter(Indicator.indicator_type == "upi_id", Indicator.normalized_value.in_(upis), Indicator.complaint_id != own)
            .distinct()
            .count()
        )
    text = html_to_text(html) if html is not None else None
    return provisional_rules.derive_payment_criteria(text, html_id, indicators, raw_id, others)


def split_findings(findings: list[Finding]) -> dict[str, Any]:
    """Split stored findings into scorable website/payment lists and an excluded list."""
    web_all = [_finding_to_dict(f) for f in findings if f.category in ("website", "infrastructure")]
    pay_all = [_finding_to_dict(f) for f in findings if f.category == "payment"]

    web_scorable = filter_scorable_findings(web_all, approved_rule_codes=frozenset(risk_engine.WEBSITE_RULE_CATALOGUE))
    pay_scorable = filter_scorable_findings(pay_all, approved_rule_codes=frozenset(risk_engine.PAYMENT_RULE_CATALOGUE))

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
    rules_profile: str = "official",
    evidence_store: EvidenceStore | None = None,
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
    provisional = uses_provisional_rules(rules_profile)
    version = scoring_version(rules_profile)
    try:
        if provisional:
            observed = [_finding_to_dict(f) for f in findings if f.category in ("website", "infrastructure")]
            criteria = provisional_rules.derive_website_criteria(observed, inv.target_url, inv.started_at)
            web = calculate_website_risk(
                criteria, catalogue=provisional_rules.WEBSITE_RULES, band_thresholds=provisional_rules.BAND_THRESHOLDS
            )
            gated = any(f["criterion_code"] == "WEB_CAPTCHA_GATE" and f["status"] == "PRESENT" for f in observed)
            pay = calculate_payment_risk(
                _provisional_payment_criteria(db, evidence_store, inv, gated),
                catalogue=provisional_rules.PAYMENT_RULES,
                band_thresholds=provisional_rules.BAND_THRESHOLDS,
            )
        else:
            web = calculate_website_risk(parts["website"])
            pay = calculate_payment_risk(parts["payment"])
    except InvalidFindingError as exc:
        raise ScoringConflict(f"Stored findings can't be scored: {exc}") from exc
    unconfigured = RISK_BAND_UNCONFIGURED in (web["risk_band"], pay["risk_band"])

    breakdown = {
        "website_risk": web,
        "payment_risk": pay,
        "excluded_findings": parts["excluded"],
        "investigation_status": inv.status,
        "partial_collection": inv.status == "PARTIAL",
        "scoring_policy": (
            "Person A deterministic formula over provisional criteria derived from stored observations; "
            "a criterion that can't be decided is left out, never counted as safe."
            if provisional
            else "Person A deterministic formula over Person A approved rule catalogue only; "
            "observational and unconfigured findings are excluded, never scored."
        ),
        "configuration_status": (
            "PROVISIONAL" if provisional else RISK_BAND_UNCONFIGURED if unconfigured else "CONFIGURED"
        ),
        "configuration_notice": (
            "Scored with provisional rules that are not officially approved."
            if provisional
            else "Official criteria, weights or risk band thresholds are not approved yet, so scores are withheld."
            if unconfigured
            else "Scored with the supplied criteria, weights and risk band thresholds."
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
        scoring_version=version,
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
            "scoring_version": version,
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
        "configuration_status": breakdown.get("configuration_status"),
        "scoring_version": row.scoring_version,
        "assessed_at": row.assessed_at,
    }
