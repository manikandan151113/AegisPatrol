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

Until then, RISK_RULES_PROFILE=provisional scores both risks with `config/risk_rules.json`.
Those results are marked PROVISIONAL everywhere until the file records who approved it.
"""

from __future__ import annotations

import json
from typing import Any

from sqlalchemy.orm import Session

from backend.database.models import Complaint, Finding, Indicator, Investigation, RiskAssessment, generate_uuid, utc_now_iso
from backend.database.repositories import AuditLogRepository
from backend.evidence import EvidenceStore
from backend.intelligence import risk_engine
from backend.intelligence.risk_engine import (
    RISK_BAND_INSUFFICIENT_DATA,
    RISK_BAND_UNCONFIGURED,
    SCORING_VERSION,
    InvalidFindingError,
    _determine_risk_band,
    calculate_payment_risk,
    calculate_website_risk,
)
from backend.investigation.person_a_adapter import filter_scorable_findings
from backend.orchestration import provisional_rules
from backend.orchestration.criteria import as_findings, payment_flags, phrase_flags, website_flags
from backend.orchestration.facts import host_of, load_facts, record_observation, summary
from backend.orchestration.intel import blacklisted_names, earlier_observation, related_sites, site_intelligence
from backend.orchestration.rules_config import RulesConfig, RulesConfigError, load_rules

ORCHESTRATION_SCORING_VERSION = f"{SCORING_VERSION}+orch-approved-only.1"
SCORABLE_INVESTIGATION_STATUSES = frozenset({"COMPLETED", "PARTIAL"})


class ScoringConflict(Exception):
    """Investigation is not in a state that can be scored."""


class ScoringNotFound(Exception):
    """Investigation does not exist."""


def uses_provisional_rules(profile: str) -> bool:
    """Provisional rules apply only when asked for, and never once any official ones exist."""
    return profile == "provisional" and not (risk_engine.WEBSITE_RULE_CATALOGUE or risk_engine.PAYMENT_RULE_CATALOGUE)


def scoring_version(profile: str) -> str:
    """Changes whenever the rules file does, so a reused check is scored again with the new rules."""
    if not uses_provisional_rules(profile):
        return ORCHESTRATION_SCORING_VERSION
    try:
        rules = load_rules()
    except RulesConfigError:
        return "rules-file-invalid"  # scoring itself then reports what is wrong with the file
    return f"rules-{rules.version}-{rules.fingerprint}+{rules.approval.status.lower()}"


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


def _configured_criteria(
    db: Session, store: EvidenceStore | None, inv: Investigation, findings: list[Finding], rules: RulesConfig
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Website and payment results for every rule in config/risk_rules.json."""
    facts = load_facts(db, store, inv)
    observed = [_finding_to_dict(f) for f in findings if f.category in ("website", "infrastructure")]
    base = {c["criterion_code"]: c for c in provisional_rules.derive_website_criteria(observed, inv.target_url, inv.started_at)}
    if (facts.findings.get("WEB_CAPTCHA_GATE") or {}).get("status") == "PRESENT":
        facts.readable = False  # the text belongs to the challenge page, not the site
    own = db.query(Indicator.complaint_id).filter(Indicator.id == inv.indicator_id).scalar()
    now = record_observation(db, facts, rules.gateways) if store is not None else summary(facts, rules.gateways)
    earlier = earlier_observation(db, inv.id)
    website, payment = rules.catalogue("website"), rules.catalogue("payment")
    web_flags = website_flags(
        facts, base, rules, site_intelligence(db, host_of(inv.target_url), host_of(facts.final_url), exclude_complaint=own),
        related_sites(db, inv.id), earlier, now, blacklisted_names(db, facts.target_domain),
    ) | phrase_flags(facts, rules, "website")
    results = {c["criterion_code"]: c for c in as_findings(web_flags, website)}
    web = [{**c, "title": website[code]["title"]} for code, c in {**base, **results}.items() if code in website]

    upis, others = facts.payees("upi_id"), 0
    if upis:
        others = (
            db.query(Indicator.complaint_id)
            .join(Complaint, Complaint.id == Indicator.complaint_id)
            .filter(Indicator.indicator_type == "upi_id", Indicator.normalized_value.in_(upis), Indicator.complaint_id != own)
            .distinct()
            .count()
        )
    text = None if facts.readable is False else facts.text
    basic = provisional_rules.derive_payment_criteria(text, facts.text_evidence_id, facts.payment, facts.payment_evidence_id, others)
    pay_flags = payment_flags(facts, rules, earlier) | phrase_flags(facts, rules, "payment")
    pay = as_findings(pay_flags, payment) + [
        {**c, "title": payment[c["criterion_code"]]["title"]} for c in basic if c["criterion_code"] in payment
    ]
    return web, pay


def overall_risk(web: dict[str, Any], pay: dict[str, Any], rules: RulesConfig) -> dict[str, Any]:
    """Website and payment scores combined by the configured shares. A part with no score is left out."""
    parts = [(r["score_percentage"], share) for r, share in
             ((web, rules.overall.website_share), (pay, rules.overall.payment_share)) if r["score_percentage"] is not None]
    listed = web["contributing_rules"] + pay["contributing_rules"]
    flags = sum(1 for r in listed if r["status"] == "PRESENT")
    score = round(sum(s * w for s, w in parts) / sum(w for _, w in parts), 2) if parts else None
    return {
        "score_percentage": score,
        "risk_level": _determine_risk_band(score, len(listed), rules.thresholds),
        "red_flag_count": flags,
        "applicable_criteria_count": len(listed),
        "red_flag_percentage": round(flags / len(listed) * 100, 2) if parts and listed else None,
    }


def page_access(findings: list[Finding]) -> dict[str, Any] | None:
    """Whether the page could be read. None for checks made before this was recorded."""
    row = next((f for f in findings if f.criterion_code == "WEB_PAGE_ACCESS"), None)
    if row is None:
        return None
    details = _finding_to_dict(row)["details"] or {}
    return {"readable": row.status == "PRESENT", "state": details.get("access_state"), "http_status": details.get("http_status")}


def withhold_unseen(risk: dict[str, Any], access: dict[str, Any] | None) -> dict[str, Any]:
    """A page nobody could read is never called low risk. A higher score from other evidence still counts."""
    if access is None or access["readable"] or risk["risk_band"] != "LOW":
        return risk
    return {**risk, "score_percentage": None, "risk_band": RISK_BAND_INSUFFICIENT_DATA}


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
    access = page_access(findings)
    provisional = uses_provisional_rules(rules_profile)
    try:
        rules = load_rules() if provisional else None
        version = scoring_version(rules_profile)
    except RulesConfigError as exc:
        raise ScoringConflict(str(exc)) from exc
    approved = rules is not None and rules.approval.status == "APPROVED"
    try:
        if provisional:
            web_found, pay_found = _configured_criteria(db, evidence_store, inv, findings, rules)
            web = calculate_website_risk(web_found, catalogue=rules.catalogue("website"), band_thresholds=rules.thresholds)
            pay = calculate_payment_risk(pay_found, catalogue=rules.catalogue("payment"), band_thresholds=rules.thresholds)
        else:
            web = calculate_website_risk(parts["website"])
            pay = calculate_payment_risk(parts["payment"])
    except InvalidFindingError as exc:
        raise ScoringConflict(f"Stored findings can't be scored: {exc}") from exc
    web, pay = withhold_unseen(web, access), withhold_unseen(pay, access)
    unconfigured = RISK_BAND_UNCONFIGURED in (web["risk_band"], pay["risk_band"])

    breakdown = {
        "website_risk": web,
        "payment_risk": pay,
        "excluded_findings": parts["excluded"],
        "investigation_status": inv.status,
        "partial_collection": inv.status == "PARTIAL",
        "page_access": access,
        "overall": overall_risk(web, pay, rules) if rules else None,
        "scoring_policy": (
            "Person A deterministic formula over provisional criteria derived from stored observations; "
            "a criterion that can't be decided is left out, never counted as safe."
            if provisional
            else "Person A deterministic formula over Person A approved rule catalogue only; "
            "observational and unconfigured findings are excluded, never scored."
        ),
        "configuration_status": (
            "CONFIGURED" if approved else "PROVISIONAL" if provisional else RISK_BAND_UNCONFIGURED if unconfigured else "CONFIGURED"
        ),
        "configuration_notice": (
            f"Scored with rules approved by {rules.approval.approved_by} on {rules.approval.approved_on}."
            if approved
            else "Scored with provisional rules that are not officially approved."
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
        "page_access": breakdown.get("page_access"),
        "overall": breakdown.get("overall"),
        "configuration_status": breakdown.get("configuration_status"),
        "scoring_version": row.scoring_version,
        "assessed_at": row.assessed_at,
    }
