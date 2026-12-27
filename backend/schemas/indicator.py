from typing import Optional, Dict, Any, List
from pydantic import BaseModel, Field

class ExtractRequest(BaseModel):
    complaint_id: str
    use_llm_assist: bool = False

class NormalizedIndicatorResponse(BaseModel):
    indicator_id: str
    complaint_id: str
    indicator_type: str
    raw_value: str
    normalized_value: str
    dedup_hash: str
    extraction_source: str
    extraction_confidence: Optional[float] = None
    first_seen_at: str
    metadata: Dict[str, Any] = Field(default_factory=dict)

class ExtractResponse(BaseModel):
    complaint_id: str
    extracted_count: int
    deduplicated_count: int
    indicators: List[NormalizedIndicatorResponse]

class HistoricalMatchItem(BaseModel):
    match_id: str
    matched_entity_type: str
    matched_entity_id: Optional[str] = None
    match_status: str
    source: str
    matched_at: str

class CorrelationResponse(BaseModel):
    indicator_id: str
    indicator_type: str
    normalized_value: str
    dedup_hash: str
    classification_status: str
    total_linked_complaints: int
    linked_complaint_ids: List[str]
    prior_investigation_ids: List[str]
    historical_matches: List[HistoricalMatchItem] = Field(default_factory=list)
    first_seen_at: str
    last_seen_at: str
