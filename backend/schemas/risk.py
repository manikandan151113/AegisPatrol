from typing import Optional, List, Dict, Any
from pydantic import BaseModel, Field

class RiskScoreRequest(BaseModel):
    recalculate: bool = False
    model_confidence: Optional[float] = Field(None, ge=0.0, le=1.0)

class CategoryRiskDetail(BaseModel):
    score_percentage: Optional[float] = None
    risk_band: str
    assessable_criteria_count: int
    total_criteria_count: int
    coverage_percentage: float
    not_assessable_criteria: List[str] = Field(default_factory=list)
    contributing_rules: List[Dict[str, Any]] = Field(default_factory=list)
    model_confidence: Optional[float] = None
    linked_evidence_ids: List[str] = Field(default_factory=list)

class RiskAssessmentResponse(BaseModel):
    risk_assessment_id: str
    investigation_id: str
    website_risk: CategoryRiskDetail
    payment_risk: CategoryRiskDetail
    scoring_version: str
    assessed_at: str
