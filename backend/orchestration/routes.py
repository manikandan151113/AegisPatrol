"""Person C orchestration API: case workflow, investigation detail, evidence, officer reviews.

Mounted under /api/v1 by `backend/orchestration/app.py`.
"""

from __future__ import annotations

import json
import re
from enum import Enum
from typing import Any

from fastapi import APIRouter, Depends, Query, Request
from fastapi.responses import Response
from pydantic import BaseModel, ConfigDict, Field, field_validator
from sqlalchemy.orm import Session

from backend.database.connection import get_db
from backend.database.models import (
    AuditLog,
    Complaint,
    Evidence,
    Finding,
    Indicator,
    Investigation,
    OfficerReview,
    RiskAssessment,
    generate_uuid,
    utc_now_iso,
)
from backend.database.repositories import AuditLogRepository
from backend.intelligence.correlation import current_status
from backend.evidence import EvidenceSecurityError, EvidenceSizeError
from backend.orchestration.errors import api_error, conflict, not_found, validation
from backend.orchestration.evidence import verify_evidence_row, verify_investigation_evidence
from backend.orchestration.scoring import (
    SCORABLE_INVESTIGATION_STATUSES,
    ScoringConflict,
    ScoringNotFound,
    assessment_to_dict,
    score_investigation,
)
from backend.orchestration.services import OrchestrationServices
from backend.orchestration.workflow import CaseRunInProgress, run_case, summarize

router = APIRouter()
PNG_MAGIC = b"\x89PNG\r\n\x1a\n"
REVIEWER_ID_RE = re.compile(r"^[A-Za-z0-9._@\-]{1,128}$")


def get_services(request: Request) -> OrchestrationServices:
    return request.app.state.services


def _json(text: str | None, default: Any) -> Any:
    try:
        return json.loads(text) if text else default
    except ValueError:
        return default


def _latest_assessment(db: Session, investigation_id: str) -> RiskAssessment | None:
    return (
        db.query(RiskAssessment)
        .filter(RiskAssessment.investigation_id == investigation_id)
        .order_by(RiskAssessment.assessed_at.desc())
        .first()
    )


def _review_dict(r: OfficerReview) -> dict[str, Any]:
    return {
        "review_id": r.id,
        "investigation_id": r.investigation_id,
        "risk_assessment_id": r.risk_assessment_id,
        "reviewer_id": r.reviewer_id,
        "decision": r.decision,
        "rationale": r.rationale,
        "approved_official_action": bool(r.approved_official_action),
        "reviewed_at": r.reviewed_at,
    }


# ---------------------------------------------------------------- cases


class RunCaseRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    run_investigations: bool = True
    max_targets: int | None = Field(default=None, ge=1, le=10)
    reinvestigate: bool = False


@router.post("/orchestration/cases/{complaint_id}/run", tags=["Orchestration"])
async def run_case_workflow(
    complaint_id: str,
    body: RunCaseRequest | None = None,
    services: OrchestrationServices = Depends(get_services),
):
    req = body or RunCaseRequest()
    try:
        state = await run_case(
            services,
            complaint_id,
            run_investigations=req.run_investigations,
            max_targets=req.max_targets,
            reinvestigate=req.reinvestigate,
        )
    except CaseRunInProgress:
        raise api_error(
            409,
            "CASE_RUN_IN_PROGRESS",
            "This case is already being processed. Wait for it to finish, then refresh.",
        ) from None
    if state.get("status") == "NOT_FOUND":
        raise not_found("Complaint", complaint_id)
    return summarize(state)


def _case_summaries(db: Session, complaints: list[Complaint]) -> list[dict[str, Any]]:
    """Summaries for many complaints in a fixed number of queries (no per-case N+1)."""
    if not complaints:
        return []
    indicators = db.query(Indicator).filter(Indicator.complaint_id.in_([c.id for c in complaints])).all()
    complaint_of = {i.id: i.complaint_id for i in indicators}
    invs = (
        db.query(Investigation).filter(Investigation.indicator_id.in_(list(complaint_of))).all()
        if complaint_of
        else []
    )
    inv_ids = [i.id for i in invs]
    reviews = (
        db.query(OfficerReview).filter(OfficerReview.investigation_id.in_(inv_ids)).all() if inv_ids else []
    )
    latest: dict[str, RiskAssessment] = {}
    if inv_ids:
        for a in db.query(RiskAssessment).filter(RiskAssessment.investigation_id.in_(inv_ids)).all():
            cur = latest.get(a.investigation_id)
            if cur is None or a.assessed_at > cur.assessed_at:
                latest[a.investigation_id] = a

    by_case: dict[str, dict[str, list[Any]]] = {c.id: {"ind": [], "inv": [], "rev": []} for c in complaints}
    for i in indicators:
        by_case[i.complaint_id]["ind"].append(i)
    case_of_inv: dict[str, str] = {}
    for inv in invs:
        case_of_inv[inv.id] = complaint_of[inv.indicator_id]
        by_case[case_of_inv[inv.id]]["inv"].append(inv)
    for r in reviews:
        by_case[case_of_inv[r.investigation_id]]["rev"].append(r)
    return [
        _summarize_case(c, by_case[c.id]["ind"], by_case[c.id]["inv"], by_case[c.id]["rev"], latest)
        for c in complaints
    ]


def _summarize_case(
    c: Complaint,
    indicators: list[Indicator],
    invs: list[Investigation],
    reviews: list[OfficerReview],
    latest: dict[str, RiskAssessment],
) -> dict[str, Any]:
    bands = []
    for inv in invs:
        a = latest.get(inv.id)
        if a:
            bands.append({"investigation_id": inv.id, "website": a.website_risk_band, "payment": a.payment_risk_band})
    if reviews:
        latest = max(reviews, key=lambda r: r.reviewed_at)
        review_state = latest.decision
    elif bands:
        review_state = "AWAITING_OFFICER_REVIEW"
    elif invs:
        review_state = "INVESTIGATED_NOT_SCORED"
    elif indicators:
        review_state = "EXTRACTED"
    else:
        review_state = "NEW"
    return {
        "complaint_id": c.id,
        "external_reference_id": c.external_reference_id,
        "source_type": c.source_type,
        "incident_summary": c.incident_summary,
        "reported_at": c.reported_at,
        "ingested_at": c.ingested_at,
        "indicator_count": len(indicators),
        "investigation_count": len(invs),
        "risk_bands": bands,
        "review_count": len(reviews),
        "case_status": review_state,
    }


@router.get("/orchestration/llm/status", tags=["Orchestration"])
async def llm_status(services: OrchestrationServices = Depends(get_services)):
    """Is the local model configured, running and downloaded? Shown in the dashboard header."""
    if services.llm is None:
        return {"enabled": False, "available": False, "model": None, "reason": "Local model not configured (set LLM_MODEL_NAME)."}
    return {"enabled": True, **(await services.llm.status())}


@router.get("/orchestration/cases", tags=["Orchestration"])
def list_cases(
    skip: int = Query(0, ge=0),
    limit: int = Query(50, ge=1, le=200),
    db: Session = Depends(get_db),
):
    rows = db.query(Complaint).order_by(Complaint.ingested_at.desc()).offset(skip).limit(limit).all()
    return _case_summaries(db, rows)


@router.get("/orchestration/cases/{complaint_id}", tags=["Orchestration"])
def get_case(complaint_id: str, db: Session = Depends(get_db)):
    c = db.query(Complaint).filter(Complaint.id == complaint_id).first()
    if c is None:
        raise not_found("Complaint", complaint_id)
    summary = _case_summaries(db, [c])[0]
    indicators = db.query(Indicator).filter(Indicator.complaint_id == c.id).all()
    out_inds = []
    for i in indicators:
        invs = (
            db.query(Investigation)
            .filter(Investigation.indicator_id == i.id)
            .order_by(Investigation.started_at.desc())
            .all()
        )
        out_inds.append(
            {
                "indicator_id": i.id,
                "indicator_type": i.indicator_type,
                "raw_value": i.raw_value,
                "normalized_value": i.normalized_value,
                "extraction_source": i.extraction_source,
                "extraction_confidence": i.extraction_confidence,
                "metadata": _json(i.metadata_json, {}),
                "intelligence_status": current_status(db, i),
                "investigations": [
                    {
                        "investigation_id": inv.id,
                        "target_url": inv.target_url,
                        "status": inv.status,
                        "failure_reason": inv.failure_reason,
                        "started_at": inv.started_at,
                        "completed_at": inv.completed_at,
                    }
                    for inv in invs
                ],
            }
        )
    summary["raw_payload"] = _json(c.raw_payload_json, {})
    summary["indicators"] = out_inds
    return summary


# ------------------------------------------------------- investigations


@router.get("/orchestration/investigations/{investigation_id}", tags=["Orchestration"])
def get_investigation_detail(investigation_id: str, db: Session = Depends(get_db)):
    inv = db.query(Investigation).filter(Investigation.id == investigation_id).first()
    if inv is None:
        raise not_found("Investigation", investigation_id)
    findings = db.query(Finding).filter(Finding.investigation_id == investigation_id).all()
    evidence = db.query(Evidence).filter(Evidence.investigation_id == investigation_id).all()
    assessments = (
        db.query(RiskAssessment)
        .filter(RiskAssessment.investigation_id == investigation_id)
        .order_by(RiskAssessment.assessed_at.desc())
        .all()
    )
    reviews = (
        db.query(OfficerReview)
        .filter(OfficerReview.investigation_id == investigation_id)
        .order_by(OfficerReview.reviewed_at.desc())
        .all()
    )
    ind = db.query(Indicator).filter(Indicator.id == inv.indicator_id).first()

    def _f(f: Finding) -> dict[str, Any]:
        return {
            "finding_id": f.id,
            "category": f.category,
            "criterion_code": f.criterion_code,
            "title": f.title,
            "status": f.status,
            "not_assessable_reason": f.not_assessable_reason,
            "severity_hint": f.severity_hint,
            "evidence_ids": _json(f.evidence_ids_json, []),
            "details": _json(f.details_json, {}),
        }

    return {
        "investigation_id": inv.id,
        "indicator_id": inv.indicator_id,
        "complaint_id": ind.complaint_id if ind else None,
        "target_url": inv.target_url,
        "status": inv.status,
        "failure_reason": inv.failure_reason,
        "started_at": inv.started_at,
        "completed_at": inv.completed_at,
        "findings": [_f(f) for f in findings],
        "evidence": [
            {
                "evidence_id": e.id,
                "artifact_type": e.artifact_type,
                "storage_path": e.storage_path,
                "sha256_hash": e.sha256_hash,
                "byte_size": e.byte_size,
                "collection_method": e.collection_method,
                "verification_status": e.verification_status,
                "collected_at": e.collected_at,
            }
            for e in evidence
        ],
        "risk_assessments": [assessment_to_dict(a) for a in assessments],
        "reviews": [_review_dict(r) for r in reviews],
        "scorable": inv.status in SCORABLE_INVESTIGATION_STATUSES,
    }


class ScoreRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    model_confidence: float | None = Field(default=None, ge=0.0, le=1.0)


@router.post("/orchestration/investigations/{investigation_id}/score", tags=["Orchestration"])
def score(
    investigation_id: str,
    body: ScoreRequest | None = None,
    db: Session = Depends(get_db),
    services: OrchestrationServices = Depends(get_services),
):
    try:
        a = score_investigation(
            db,
            investigation_id,
            model_confidence=(body.model_confidence if body else None),
            rules_profile=services.settings.risk_rules_profile,
            evidence_store=services.evidence_store,
        )
    except ScoringNotFound:
        raise not_found("Investigation", investigation_id)
    except ScoringConflict as exc:
        raise conflict(str(exc))
    return assessment_to_dict(a)


# -------------------------------------------------------------- evidence


@router.post("/orchestration/investigations/{investigation_id}/verify-evidence", tags=["Evidence"])
def verify_evidence(
    investigation_id: str,
    db: Session = Depends(get_db),
    services: OrchestrationServices = Depends(get_services),
):
    if db.query(Investigation).filter(Investigation.id == investigation_id).first() is None:
        raise not_found("Investigation", investigation_id)
    report = verify_investigation_evidence(db, services.evidence_store, investigation_id)
    AuditLogRepository(db).log_event(
        actor_type="api",
        actor_id="orchestration_evidence",
        action="EVIDENCE_VERIFIED",
        entity_type="investigations",
        entity_id=investigation_id,
        details={"overall_status": report["overall_status"], "counts": report["counts"]},
    )
    return report


@router.get("/orchestration/evidence/{evidence_id}/screenshot", tags=["Evidence"])
def get_screenshot(
    evidence_id: str,
    db: Session = Depends(get_db),
    services: OrchestrationServices = Depends(get_services),
):
    """Serve a screenshot only after re-verifying its SHA-256. HTML is never served."""
    row = db.query(Evidence).filter(Evidence.id == evidence_id).first()
    if row is None:
        raise not_found("Evidence", evidence_id)
    if row.artifact_type != "screenshot":
        raise api_error(415, "UNSUPPORTED_ARTIFACT", "Only screenshot artifacts can be viewed in the browser.")
    check = verify_evidence_row(services.evidence_store, row)
    if check["status"] != "VERIFIED":
        raise conflict(f"Screenshot integrity check failed: {check['status']} ({check['reason']}).")
    try:
        content = services.evidence_store.read_bytes_safe(row.storage_path)
    except (EvidenceSecurityError, EvidenceSizeError, OSError):
        raise conflict("Screenshot could not be read safely.")
    if not content.startswith(PNG_MAGIC):
        raise api_error(415, "UNSUPPORTED_ARTIFACT", "Screenshot is not a PNG image.")
    return Response(
        content=content,
        media_type="image/png",
        headers={
            "X-Content-Type-Options": "nosniff",
            "Content-Security-Policy": "default-src 'none'",
            "Cache-Control": "no-store",
            "X-Evidence-SHA256": row.sha256_hash,
        },
    )


# --------------------------------------------------------------- reviews


class ReviewDecision(str, Enum):
    APPROVE_ESCALATION = "APPROVE_ESCALATION"
    REQUEST_MORE_EVIDENCE = "REQUEST_MORE_EVIDENCE"
    DISMISS = "DISMISS"
    HOLD = "HOLD"


class ReviewCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    investigation_id: str = Field(min_length=1, max_length=64)
    risk_assessment_id: str = Field(min_length=1, max_length=64)
    reviewer_id: str = Field(min_length=1, max_length=128)
    decision: ReviewDecision
    rationale: str = Field(min_length=1, max_length=4000)
    approved_official_action: bool = False

    @field_validator("reviewer_id")
    @classmethod
    def _reviewer(cls, v: str) -> str:
        v = v.strip()
        if not REVIEWER_ID_RE.match(v):
            raise ValueError("reviewer_id may contain only letters, digits and . _ @ - (max 128).")
        return v

    @field_validator("rationale")
    @classmethod
    def _rationale(cls, v: str) -> str:
        v = v.strip()
        if not v:
            raise ValueError("rationale must not be empty.")
        return v


@router.post("/reviews", status_code=201, tags=["Officer Review"])
def create_review(
    body: ReviewCreate,
    request: Request,
    db: Session = Depends(get_db),
    services: OrchestrationServices = Depends(get_services),
):
    signed_in = getattr(request.state, "officer_id", None)
    if services.auth is not None and body.reviewer_id != signed_in:
        # reviewer_id stays in the body for the shared contract, but can't name someone else.
        raise api_error(403, "REVIEWER_MISMATCH", "Reviews are recorded under the signed-in officer only.")
    inv = db.query(Investigation).filter(Investigation.id == body.investigation_id).first()
    if inv is None:
        raise not_found("Investigation", body.investigation_id)
    ra = db.query(RiskAssessment).filter(RiskAssessment.id == body.risk_assessment_id).first()
    if ra is None:
        raise not_found("Risk assessment", body.risk_assessment_id)
    if ra.investigation_id != inv.id:
        raise conflict("Risk assessment does not belong to this investigation.")
    if inv.status not in SCORABLE_INVESTIGATION_STATUSES:
        raise conflict(f"Cannot review an investigation with status {inv.status}.")
    if body.approved_official_action and body.decision != ReviewDecision.APPROVE_ESCALATION:
        raise validation("approved_official_action", "Official action can only be approved with APPROVE_ESCALATION.")

    evidence_status = None
    if body.approved_official_action:
        report = verify_investigation_evidence(db, services.evidence_store, inv.id)
        evidence_status = report["overall_status"]
        if evidence_status != "VERIFIED":
            raise conflict(
                f"Official action requires all evidence to verify; current status is {evidence_status}."
            )

    review = OfficerReview(
        id=generate_uuid(),
        investigation_id=inv.id,
        risk_assessment_id=ra.id,
        reviewer_id=body.reviewer_id,
        decision=body.decision.value,
        rationale=body.rationale,
        approved_official_action=1 if body.approved_official_action else 0,
        reviewed_at=utc_now_iso(),
    )
    db.add(review)
    db.commit()
    db.refresh(review)
    AuditLogRepository(db).log_event(
        actor_type="officer",
        actor_id=body.reviewer_id,
        action="REVIEW_SUBMITTED",
        entity_type="officer_reviews",
        entity_id=review.id,
        details={
            "investigation_id": inv.id,
            "risk_assessment_id": ra.id,
            "decision": review.decision,
            "approved_official_action": bool(review.approved_official_action),
            "evidence_status_at_approval": evidence_status,
        },
    )
    return _review_dict(review)


@router.get("/reviews", tags=["Officer Review"])
def list_reviews(
    investigation_id: str | None = Query(None, max_length=64),
    db: Session = Depends(get_db),
):
    q = db.query(OfficerReview)
    if investigation_id:
        q = q.filter(OfficerReview.investigation_id == investigation_id)
    return [_review_dict(r) for r in q.order_by(OfficerReview.reviewed_at.desc()).limit(200).all()]


# ----------------------------------------------------------------- audit


@router.get("/orchestration/audit", tags=["Audit"])
def list_audit(
    entity_id: str | None = Query(None, max_length=64),
    limit: int = Query(100, ge=1, le=500),
    db: Session = Depends(get_db),
):
    q = db.query(AuditLog)
    if entity_id:
        q = q.filter(AuditLog.entity_id == entity_id)
    rows = q.order_by(AuditLog.created_at.desc()).limit(limit).all()
    return [
        {
            "id": r.id,
            "actor_type": r.actor_type,
            "actor_id": r.actor_id,
            "action": r.action,
            "entity_type": r.entity_type,
            "entity_id": r.entity_id,
            "details": _json(r.details_json, None),
            "created_at": r.created_at,
        }
        for r in rows
    ]
