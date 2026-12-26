import json
from typing import Optional
from fastapi import APIRouter, Depends, HTTPException, Body
from sqlalchemy.orm import Session
from backend.database.connection import get_db
from backend.database.models import RiskAssessment
from backend.intelligence.risk_engine import InvalidFindingError, RiskScoringService
from backend.schemas.risk import RiskScoreRequest, RiskAssessmentResponse, CategoryRiskDetail

router = APIRouter(tags=["Risk Engine"])

def _format_assessment(row: RiskAssessment) -> RiskAssessmentResponse:
    breakdown = json.loads(row.breakdown_json or "{}")
    web_b = breakdown.get("website_risk", {})
    pay_b = breakdown.get("payment_risk", {})

    return RiskAssessmentResponse(
        risk_assessment_id=row.id,
        investigation_id=row.investigation_id,
        website_risk=CategoryRiskDetail(
            score_percentage=row.website_score_pct,
            risk_band=row.website_risk_band,
            assessable_criteria_count=web_b.get("assessable_criteria_count", 0),
            total_criteria_count=web_b.get("total_criteria_count", 0),
            coverage_percentage=row.website_coverage_pct,
            not_assessable_criteria=web_b.get("not_assessable_criteria", []),
            contributing_rules=web_b.get("contributing_rules", []),
            model_confidence=row.model_confidence,
            linked_evidence_ids=web_b.get("linked_evidence_ids", []),
        ),
        payment_risk=CategoryRiskDetail(
            score_percentage=row.payment_score_pct,
            risk_band=row.payment_risk_band,
            assessable_criteria_count=pay_b.get("assessable_criteria_count", 0),
            total_criteria_count=pay_b.get("total_criteria_count", 0),
            coverage_percentage=row.payment_coverage_pct,
            not_assessable_criteria=pay_b.get("not_assessable_criteria", []),
            contributing_rules=pay_b.get("contributing_rules", []),
            model_confidence=row.model_confidence,
            linked_evidence_ids=pay_b.get("linked_evidence_ids", []),
        ),
        scoring_version=row.scoring_version,
        assessed_at=row.assessed_at,
    )

@router.post("/risk/score/{investigation_id}", response_model=RiskAssessmentResponse)
def compute_risk_score(
    investigation_id: str,
    payload: Optional[RiskScoreRequest] = Body(default=None),
    db: Session = Depends(get_db),
):
    service = RiskScoringService(db)
    req = payload or RiskScoreRequest()
    try:
        assessment = service.evaluate_investigation(
            investigation_id=investigation_id,
            model_confidence=req.model_confidence,
            recalculate=req.recalculate,
        )
        return _format_assessment(assessment)
    except InvalidFindingError as exc:
        raise HTTPException(
            status_code=422,
            detail={
                "code": "VALIDATION_ERROR",
                "message": str(exc),
                "details": [{"field": exc.field, "reason": str(exc)}],
            },
        )
    except ValueError:
        raise HTTPException(
            status_code=404,
            detail={"code": "NOT_FOUND", "message": f"Investigation '{investigation_id}' not found."},
        )
    except RuntimeError:
        raise HTTPException(
            status_code=409,
            detail={"code": "CONFLICT", "message": "Investigation must be COMPLETED before risk scoring."},
        )

@router.get("/risk/{investigation_id}", response_model=RiskAssessmentResponse)
def get_risk_score(investigation_id: str, db: Session = Depends(get_db)):
    row = (
        db.query(RiskAssessment)
        .filter(RiskAssessment.investigation_id == investigation_id)
        .order_by(RiskAssessment.assessed_at.desc())
        .first()
    )
    if not row:
        raise HTTPException(
            status_code=404,
            detail={"code": "NOT_FOUND", "message": f"No risk assessment found for investigation '{investigation_id}'."},
        )
    return _format_assessment(row)
