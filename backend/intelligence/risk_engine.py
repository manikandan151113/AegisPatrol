import json
import math
from typing import List, Dict, Any, Optional, Sequence, Tuple
from sqlalchemy.orm import Session
from backend.database.models import (
    Investigation,
    Finding,
    RiskAssessment,
    generate_uuid,
    utc_now_iso,
)
from backend.database.repositories import AuditLogRepository

SCORING_VERSION = "0.1.0-unconfigured"
RISK_BAND_UNCONFIGURED = "UNCONFIGURED"
RISK_BAND_INSUFFICIENT_DATA = "INSUFFICIENT_DATA"

VALID_FINDING_STATUSES = frozenset({"PRESENT", "ABSENT", "NOT_ASSESSABLE"})


class InvalidFindingError(Exception):
    """Raised when a finding has an invalid status, malformed JSON, or invalid structure."""

    def __init__(self, message: str, field: str = "findings"):
        super().__init__(message)
        self.field = field


def _validate_finding_entry(finding: Dict[str, Any]) -> str:
    """Validates a single finding dict and returns its canonical status."""
    if not isinstance(finding, dict):
        raise InvalidFindingError(
            f"Finding entry must be a dict, got {type(finding).__name__}.",
            field="findings",
        )

    code = finding.get("criterion_code")
    if not isinstance(code, str) or not code.strip():
        raise InvalidFindingError(
            f"Finding has invalid criterion_code {code!r}; expected a non-empty string.",
            field="findings.criterion_code",
        )

    status = finding.get("status")
    if not isinstance(status, str) or status not in VALID_FINDING_STATUSES:
        raise InvalidFindingError(
            f"Finding '{code}' has invalid status {status!r}. "
            "Allowed values: PRESENT, ABSENT, NOT_ASSESSABLE.",
            field="findings.status",
        )

    raw_evidence_ids = finding.get("evidence_ids")
    if raw_evidence_ids is not None and (
        not isinstance(raw_evidence_ids, list)
        or not all(isinstance(ev_id, str) for ev_id in raw_evidence_ids)
    ):
        raise InvalidFindingError(
            f"Finding '{code}' has invalid evidence_ids; expected a list of strings.",
            field="findings.evidence_ids",
        )

    raw_details = finding.get("details")
    if raw_details is not None and not isinstance(raw_details, dict):
        raise InvalidFindingError(
            f"Finding '{code}' has invalid details type {type(raw_details).__name__}; expected dict or null.",
            field="findings.details",
        )

    return status


def _parse_json_field(raw_json: Any, expected_type: type, field_name: str, criterion_code: str, allow_null: bool = False) -> Any:
    """Parses and validates a JSON-encoded DB column, raising InvalidFindingError on corruption."""
    if not isinstance(raw_json, str):
        raise InvalidFindingError(
            f"Finding '{criterion_code}' has non-string {field_name} ({type(raw_json).__name__}).",
            field=f"findings.{field_name}",
        )
    try:
        parsed = json.loads(raw_json)
    except json.JSONDecodeError as exc:
        raise InvalidFindingError(
            f"Finding '{criterion_code}' has malformed JSON in {field_name}: {exc.msg}.",
            field=f"findings.{field_name}",
        ) from exc

    if allow_null and parsed is None:
        return None

    if not isinstance(parsed, expected_type):
        raise InvalidFindingError(
            f"Finding '{criterion_code}' has invalid JSON type in {field_name}: "
            f"expected {expected_type.__name__}, got {type(parsed).__name__}.",
            field=f"findings.{field_name}",
        )
    return parsed

# Official website/payment criteria, weights, and risk band thresholds are TBD
# (see project-context/09_RISK_SCORING_RULES.md and 10_PAYMENT_RED_FLAGS.md).
# Keep default catalogues empty and thresholds None until formally approved.
WEBSITE_RULE_CATALOGUE: Dict[str, Dict[str, Any]] = {}
PAYMENT_RULE_CATALOGUE: Dict[str, Dict[str, Any]] = {}
APPROVED_RISK_BAND_THRESHOLDS: Optional[Sequence[Tuple[float, str]]] = None


def _normalize_weight(raw_weight: Any) -> Optional[float]:
    """Returns a finite positive float weight, or None if invalid or non-convertible."""
    if isinstance(raw_weight, bool) or not isinstance(raw_weight, (int, float)):
        return None
    try:
        weight = float(raw_weight)
    except OverflowError:
        return None
    if not math.isfinite(weight) or weight <= 0:
        return None
    return weight


def _has_complete_catalogue_weights(catalogue: Dict[str, Dict[str, Any]]) -> bool:
    """Returns True only when catalogue is non-empty and every entry has a finite positive numeric weight."""
    if not catalogue:
        return False
    for rule_meta in catalogue.values():
        if not isinstance(rule_meta, dict):
            return False
        if _normalize_weight(rule_meta.get("weight")) is None:
            return False
    return True


def _determine_risk_band(
    score_pct: Optional[float],
    assessable_criteria_count: int,
    band_thresholds: Optional[Sequence[Tuple[float, str]]] = None,
) -> str:
    if not band_thresholds:
        return RISK_BAND_UNCONFIGURED
    if score_pct is None or assessable_criteria_count == 0:
        return RISK_BAND_INSUFFICIENT_DATA
    for min_score, label in sorted(band_thresholds, key=lambda pair: pair[0], reverse=True):
        if score_pct >= min_score:
            return label
    return RISK_BAND_INSUFFICIENT_DATA


def _compute_category_risk(
    findings: List[Dict[str, Any]],
    rule_catalogue: Dict[str, Dict[str, Any]],
    band_thresholds: Optional[Sequence[Tuple[float, str]]] = None,
) -> Dict[str, Any]:
    """
    Deterministic risk calculation excluding NOT_ASSESSABLE items from the denominator.
    Never treats missing data as zero-risk and never fabricates weights or thresholds.
    """
    findings_by_code: Dict[str, Dict[str, Any]] = {}
    for item in findings:
        _validate_finding_entry(item)
        code = item["criterion_code"]
        if code in findings_by_code:
            raise InvalidFindingError(
                f"Duplicate criterion_code '{code}' found in findings.",
                field="findings.criterion_code",
            )
        findings_by_code[code] = item

    not_assessable_criteria: List[str] = []
    uncatalogued_criteria: List[str] = []
    contributing_rules: List[Dict[str, Any]] = []
    linked_evidence_ids: List[str] = []

    def _collect_evidence(evidence_ids: List[str]) -> None:
        for ev_id in evidence_ids:
            if ev_id not in linked_evidence_ids:
                linked_evidence_ids.append(ev_id)

    def _present_reason(details: Any) -> str:
        reason_val = details.get("reason") if isinstance(details, dict) else None
        return (
            reason_val
            if isinstance(reason_val, str) and reason_val
            else "Risk indicator observed in passive evidence."
        )

    def _record_rule(code: str, finding: Dict[str, Any], title: str, status: str, weight: Optional[float], evidence_ids: List[str]) -> None:
        if status == "PRESENT":
            contributing_rules.append({
                "criterion_code": code,
                "title": title,
                "status": "PRESENT",
                "weight": weight,
                "reason": _present_reason(finding.get("details")),
                "evidence_ids": evidence_ids,
            })
        elif status == "ABSENT":
            contributing_rules.append({
                "criterion_code": code,
                "title": title,
                "status": "ABSENT",
                "weight": weight,
                "reason": "Criterion assessed and confirmed absent.",
                "evidence_ids": evidence_ids,
            })

    # Configuration readiness takes precedence over empty-findings handling.
    if not rule_catalogue:
        assessable_count = 0
        for code, finding in findings_by_code.items():
            uncatalogued_criteria.append(code)
            status = finding["status"]
            if status == "NOT_ASSESSABLE":
                not_assessable_criteria.append(code)
                continue
            assessable_count += 1
            evidence_ids = finding.get("evidence_ids") or []
            _collect_evidence(evidence_ids)
            _record_rule(
                code=code,
                finding=finding,
                title=finding.get("title") or code,
                status=status,
                weight=None,
                evidence_ids=evidence_ids,
            )

        total_criteria_count = len(findings_by_code)
        coverage_pct = (
            round((assessable_count / total_criteria_count) * 100.0, 2)
            if total_criteria_count > 0
            else 0.0
        )
        return {
            "score_percentage": None,
            "risk_band": RISK_BAND_UNCONFIGURED,
            "assessable_criteria_count": assessable_count,
            "total_criteria_count": total_criteria_count,
            "coverage_percentage": coverage_pct,
            "not_assessable_criteria": not_assessable_criteria,
            "uncatalogued_criteria": uncatalogued_criteria,
            "contributing_rules": contributing_rules,
            "linked_evidence_ids": linked_evidence_ids,
        }

    has_complete_weights = _has_complete_catalogue_weights(rule_catalogue)
    effective_thresholds = band_thresholds if has_complete_weights else None

    total_assessable_weight = 0.0
    weighted_assessable_risk = 0.0
    assessable_count = 0

    for code, rule_meta in rule_catalogue.items():
        finding = findings_by_code.get(code)
        if not finding:
            not_assessable_criteria.append(code)
            continue

        status = finding["status"]
        if status == "NOT_ASSESSABLE":
            not_assessable_criteria.append(code)
            continue

        raw_weight = rule_meta.get("weight") if isinstance(rule_meta, dict) else None
        weight = _normalize_weight(raw_weight)
        evidence_ids = finding.get("evidence_ids") or []
        _collect_evidence(evidence_ids)
        _record_rule(
            code=code,
            finding=finding,
            title=finding.get("title") or (rule_meta.get("title", code) if isinstance(rule_meta, dict) else code),
            status=status,
            weight=weight,
            evidence_ids=evidence_ids,
        )

        assessable_count += 1
        if has_complete_weights and weight is not None:
            total_assessable_weight += weight
            if status == "PRESENT":
                weighted_assessable_risk += weight

    # Exclude uncatalogued findings from weighted scoring; keep them visible with weight=None.
    for code, finding in findings_by_code.items():
        if code in rule_catalogue:
            continue
        uncatalogued_criteria.append(code)
        status = finding["status"]
        if status == "NOT_ASSESSABLE":
            not_assessable_criteria.append(code)
            continue
        evidence_ids = finding.get("evidence_ids") or []
        _collect_evidence(evidence_ids)
        _record_rule(
            code=code,
            finding=finding,
            title=finding.get("title") or code,
            status=status,
            weight=None,
            evidence_ids=evidence_ids,
        )

    score_pct = (
        round((weighted_assessable_risk / total_assessable_weight) * 100.0, 2)
        if has_complete_weights and effective_thresholds and total_assessable_weight > 0
        else None
    )

    total_criteria_count = len(rule_catalogue)
    coverage_pct = (
        round((assessable_count / total_criteria_count) * 100.0, 2)
        if total_criteria_count > 0
        else 0.0
    )

    risk_band = _determine_risk_band(score_pct, assessable_count, effective_thresholds)

    return {
        "score_percentage": score_pct,
        "risk_band": risk_band,
        "assessable_criteria_count": assessable_count,
        "total_criteria_count": total_criteria_count,
        "coverage_percentage": coverage_pct,
        "not_assessable_criteria": not_assessable_criteria,
        "uncatalogued_criteria": uncatalogued_criteria,
        "contributing_rules": contributing_rules,
        "linked_evidence_ids": linked_evidence_ids,
    }


def calculate_website_risk(
    website_and_infra_findings: List[Dict[str, Any]],
    catalogue: Optional[Dict[str, Dict[str, Any]]] = None,
    band_thresholds: Optional[Sequence[Tuple[float, str]]] = None,
) -> Dict[str, Any]:
    resolved_catalogue = WEBSITE_RULE_CATALOGUE if catalogue is None else catalogue
    resolved_thresholds = APPROVED_RISK_BAND_THRESHOLDS if band_thresholds is None else band_thresholds
    return _compute_category_risk(
        website_and_infra_findings,
        resolved_catalogue,
        band_thresholds=resolved_thresholds,
    )


def calculate_payment_risk(
    payment_findings: List[Dict[str, Any]],
    catalogue: Optional[Dict[str, Dict[str, Any]]] = None,
    band_thresholds: Optional[Sequence[Tuple[float, str]]] = None,
) -> Dict[str, Any]:
    resolved_catalogue = PAYMENT_RULE_CATALOGUE if catalogue is None else catalogue
    resolved_thresholds = APPROVED_RISK_BAND_THRESHOLDS if band_thresholds is None else band_thresholds
    return _compute_category_risk(
        payment_findings,
        resolved_catalogue,
        band_thresholds=resolved_thresholds,
    )


class RiskScoringService:
    def __init__(
        self,
        db: Session,
        website_catalogue: Optional[Dict[str, Dict[str, Any]]] = None,
        payment_catalogue: Optional[Dict[str, Dict[str, Any]]] = None,
        band_thresholds: Optional[Sequence[Tuple[float, str]]] = None,
        scoring_version: Optional[str] = None,
    ):
        self.db = db
        self.audit = AuditLogRepository(db)
        self.website_catalogue = WEBSITE_RULE_CATALOGUE if website_catalogue is None else website_catalogue
        self.payment_catalogue = PAYMENT_RULE_CATALOGUE if payment_catalogue is None else payment_catalogue
        self.band_thresholds = APPROVED_RISK_BAND_THRESHOLDS if band_thresholds is None else band_thresholds
        self.scoring_version = SCORING_VERSION if scoring_version is None else scoring_version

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
            evidence_ids = _parse_json_field(
                f.evidence_ids_json, list, "evidence_ids_json", f.criterion_code
            )
            if not all(isinstance(ev_id, str) for ev_id in evidence_ids):
                raise InvalidFindingError(
                    f"Finding '{f.criterion_code}' contains non-string entries in evidence_ids_json.",
                    field="findings.evidence_ids_json",
                )
            details = _parse_json_field(
                f.details_json, dict, "details_json", f.criterion_code, allow_null=True
            )
            parsed_item = {
                "criterion_code": f.criterion_code,
                "title": f.title,
                "status": f.status,
                "not_assessable_reason": f.not_assessable_reason,
                "evidence_ids": evidence_ids,
                "details": details,
            }
            _validate_finding_entry(parsed_item)
            if f.category in ("website", "infrastructure"):
                web_findings.append(parsed_item)
            elif f.category == "payment":
                pay_findings.append(parsed_item)

        is_configured = (
            _has_complete_catalogue_weights(self.website_catalogue)
            and _has_complete_catalogue_weights(self.payment_catalogue)
            and bool(self.band_thresholds)
        )
        effective_thresholds = self.band_thresholds if is_configured else None

        web_result = calculate_website_risk(
            web_findings,
            catalogue=self.website_catalogue,
            band_thresholds=effective_thresholds,
        )
        pay_result = calculate_payment_risk(
            pay_findings,
            catalogue=self.payment_catalogue,
            band_thresholds=effective_thresholds,
        )
        breakdown = {
            "website_risk": web_result,
            "payment_risk": pay_result,
            "configuration_status": "CONFIGURED" if is_configured else RISK_BAND_UNCONFIGURED,
            "configuration_notice": (
                "Official website/payment criteria, weights, and risk band thresholds are TBD "
                "and not yet approved (see project-context/09_RISK_SCORING_RULES.md and "
                "10_PAYMENT_RED_FLAGS.md). Deterministic scores and risk bands are withheld "
                "when scoring configuration is unavailable."
                if not is_configured
                else "Risk assessment computed using an explicitly supplied scoring configuration."
            ),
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
            scoring_version=self.scoring_version,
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
