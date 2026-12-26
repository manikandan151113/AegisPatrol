import json
from typing import List, Dict, Any, Optional
from sqlalchemy.orm import Session
from backend.database.models import (
    Investigation,
    Finding,
    RiskAssessment,
    generate_uuid,
    utc_now_iso,
)
from backend.database.repositories import AuditLogRepository

SCORING_VERSION = "0.1.0-tbd-placeholder"

# Configurable Website Criteria Catalogue (Placeholder until official NCRP rules are finalized)
WEBSITE_RULE_CATALOGUE: Dict[str, Dict[str, Any]] = {
    "WEB_01_NO_TLS": {"title": "Missing or invalid HTTPS/TLS certificate", "weight": 2.0, "is_placeholder": True},
    "WEB_02_YOUNG_DOMAIN": {"title": "Newly registered domain (< 30 days)", "weight": 2.5, "is_placeholder": True},
    "WEB_03_BRAND_IMPERSONATION": {"title": "Brand or government impersonation cues", "weight": 3.0, "is_placeholder": True},
    "WEB_04_CREDENTIAL_FORM": {"title": "Suspicious credential or OTP harvesting form", "weight": 2.5, "is_placeholder": True},
    "WEB_05_SUSPICIOUS_REDIRECT": {"title": "Multiple cross-domain redirects", "weight": 1.5, "is_placeholder": True},
    "WEB_06_HIDDEN_WHOIS": {"title": "Obfuscated or privacy-shielded WHOIS registration", "weight": 1.0, "is_placeholder": True},
}

# Configurable Payment Red-Flag Placeholder Catalogue
# NOTE: Official 16 payment red-flag definitions were marked TBD in project-context; replace when supplied.
PAYMENT_RULE_CATALOGUE: Dict[str, Dict[str, Any]] = {
    f"TBD_PAY_{i:02d}": {
        "title": f"Configurable Placeholder Payment Red-Flag Rule #{i:02d} (Awaiting Official 16-Rule Spec)",
        "weight": 2.0,
        "is_placeholder": True,
    }
    for i in range(1, 17)
}

def _determine_risk_band(score_pct: Optional[float], coverage_pct: float) -> str:
    if score_pct is None or coverage_pct == 0.0:
        return "INSUFFICIENT_DATA"
    if score_pct >= 75.0:
        return "CRITICAL"
    if score_pct >= 50.0:
        return "HIGH"
    if score_pct >= 25.0:
        return "MEDIUM"
    return "LOW"

def _compute_category_risk(
    findings: List[Dict[str, Any]],
    rule_catalogue: Dict[str, Dict[str, Any]],
) -> Dict[str, Any]:
    """
    Deterministic risk calculation excluding NOT_ASSESSABLE items from the denominator.
    Never treats missing data as zero-risk.
    """
    findings_by_code = {f["criterion_code"]: f for f in findings}

    # Combine catalogue rules with any dynamic criteria returned by investigation findings
    all_codes = list(dict.fromkeys(list(rule_catalogue.keys()) + list(findings_by_code.keys())))

    total_applicable_weight = 0.0
    total_assessable_weight = 0.0
    weighted_assessable_risk = 0.0

    assessable_count = 0
    not_assessable_criteria: List[str] = []
    contributing_rules: List[Dict[str, Any]] = []
    linked_evidence_ids: List[str] = []

    for code in all_codes:
        rule_meta = rule_catalogue.get(
            code,
            {"title": findings_by_code.get(code, {}).get("title", code), "weight": 2.0, "is_placeholder": True},
        )
        weight = float(rule_meta["weight"])
        total_applicable_weight += weight

        finding = findings_by_code.get(code)
        if not finding or finding.get("status") == "NOT_ASSESSABLE":
            not_assessable_criteria.append(code)
            continue

        status = finding["status"]  # PRESENT or ABSENT
        total_assessable_weight += weight
        assessable_count += 1

        for ev_id in finding.get("evidence_ids", []):
            if ev_id not in linked_evidence_ids:
                linked_evidence_ids.append(ev_id)

        if status == "PRESENT":
            weighted_assessable_risk += weight
            contributing_rules.append({
                "criterion_code": code,
                "title": finding.get("title") or rule_meta["title"],
                "status": "PRESENT",
                "weight": weight,
                "reason": finding.get("details", {}).get("reason", "Risk indicator observed in passive evidence."),
                "evidence_ids": finding.get("evidence_ids", []),
            })
        elif status == "ABSENT":
            contributing_rules.append({
                "criterion_code": code,
                "title": finding.get("title") or rule_meta["title"],
                "status": "ABSENT",
                "weight": weight,
                "reason": "Criterion assessed and confirmed absent.",
                "evidence_ids": finding.get("evidence_ids", []),
            })

    if total_assessable_weight > 0:
        score_pct = round((weighted_assessable_risk / total_assessable_weight) * 100.0, 2)
    else:
        score_pct = None

    if total_applicable_weight > 0:
        coverage_pct = round((total_assessable_weight / total_applicable_weight) * 100.0, 2)
    else:
        coverage_pct = 0.0

    risk_band = _determine_risk_band(score_pct, coverage_pct)

    return {
        "score_percentage": score_pct,
        "risk_band": risk_band,
        "assessable_criteria_count": assessable_count,
        "total_criteria_count": len(all_codes),
        "coverage_percentage": coverage_pct,
        "not_assessable_criteria": not_assessable_criteria,
        "contributing_rules": contributing_rules,
        "linked_evidence_ids": linked_evidence_ids,
    }

def calculate_website_risk(
    website_and_infra_findings: List[Dict[str, Any]],
    catalogue: Optional[Dict[str, Dict[str, Any]]] = None,
) -> Dict[str, Any]:
    return _compute_category_risk(
        website_and_infra_findings,
        catalogue or WEBSITE_RULE_CATALOGUE,
    )

def calculate_payment_risk(
    payment_findings: List[Dict[str, Any]],
    catalogue: Optional[Dict[str, Dict[str, Any]]] = None,
) -> Dict[str, Any]:
    return _compute_category_risk(
        payment_findings,
        catalogue or PAYMENT_RULE_CATALOGUE,
    )

class RiskScoringService:
    def __init__(self, db: Session):
        self.db = db
        self.audit = AuditLogRepository(db)

    def evaluate_investigation(
        self,
        investigation_id: str,
        model_confidence: Optional[float] = None,
        recalculate: bool = False,
    ) -> RiskAssessment:
        investigation = (
            self.db.query(Investigation)
            .filter(Investigation.id == investigation_id)
            .first()
        )
        if not investigation:
            raise ValueError("NOT_FOUND")

        if investigation.status != "COMPLETED":
            raise RuntimeError("CONFLICT")

        if not recalculate:
            existing = (
                self.db.query(RiskAssessment)
                .filter(RiskAssessment.investigation_id == investigation_id)
                .order_by(RiskAssessment.assessed_at.desc())
                .first()
            )
            if existing:
                return existing

        db_findings = (
            self.db.query(Finding)
            .filter(Finding.investigation_id == investigation_id)
            .all()
        )

        web_findings: List[Dict[str, Any]] = []
        pay_findings: List[Dict[str, Any]] = []

        for f in db_findings:
            parsed_item = {
                "criterion_code": f.criterion_code,
                "title": f.title,
                "status": f.status,
                "not_assessable_reason": f.not_assessable_reason,
                "evidence_ids": json.loads(f.evidence_ids_json or "[]"),
                "details": json.loads(f.details_json or "{}"),
            }
            if f.category in ("website", "infrastructure"):
                web_findings.append(parsed_item)
            elif f.category == "payment":
                pay_findings.append(parsed_item)

        web_result = calculate_website_risk(web_findings)
        pay_result = calculate_payment_risk(pay_findings)

        breakdown = {
            "website_risk": web_result,
            "payment_risk": pay_result,
            "placeholder_catalogue_notice": "Payment rules use configurable placeholder catalogue pending official 16-rule spec.",
        }

        assessment = RiskAssessment(
            id=generate_uuid(),
            investigation_id=investigation_id,
            website_score_pct=web_result["score_percentage"],
            website_coverage_pct=web_result["coverage_percentage"],
            website_risk_band=web_result["risk_band"],
            payment_score_pct=pay_result["score_percentage"],
            payment_coverage_pct=pay_result["coverage_percentage"],
            payment_risk_band=pay_result["risk_band"],
            model_confidence=model_confidence,
            breakdown_json=json.dumps(breakdown, ensure_ascii=False),
            scoring_version=SCORING_VERSION,
            assessed_at=utc_now_iso(),
        )
        self.db.add(assessment)
        self.db.commit()
        self.db.refresh(assessment)

        self.audit.log_event(
            actor_type="system",
            actor_id="risk_engine_module",
            action="RISK_SCORE_COMPUTED",
            entity_type="risk_assessments",
            entity_id=assessment.id,
            details={
                "investigation_id": investigation_id,
                "website_risk_band": web_result["risk_band"],
                "payment_risk_band": pay_result["risk_band"],
            },
        )

        return assessment
