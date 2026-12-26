import json
from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session
from backend.database.connection import get_db
from backend.database.repositories import ComplaintRepository
from backend.intelligence.deduplication import IndicatorPipeline
from backend.intelligence.correlation import HistoricalCorrelator
from backend.schemas.indicator import (
    ExtractRequest,
    ExtractResponse,
    NormalizedIndicatorResponse,
    CorrelationResponse,
)

router = APIRouter(tags=["Intelligence"])

@router.post("/intelligence/extract", response_model=ExtractResponse)
def extract_indicators(request: ExtractRequest, db: Session = Depends(get_db)):
    comp_repo = ComplaintRepository(db)
    complaint = comp_repo.get_by_id(request.complaint_id)
    if not complaint:
        raise HTTPException(
            status_code=404,
            detail={"code": "NOT_FOUND", "message": f"Complaint '{request.complaint_id}' not found."},
        )

    pipeline = IndicatorPipeline(db)
    result = pipeline.extract_and_store_for_complaint(complaint)

    formatted_indicators = [
        NormalizedIndicatorResponse(
            indicator_id=ind.id,
            complaint_id=ind.complaint_id,
            indicator_type=ind.indicator_type,
            raw_value=ind.raw_value,
            normalized_value=ind.normalized_value,
            dedup_hash=ind.dedup_hash,
            extraction_source=ind.extraction_source,
            extraction_confidence=ind.extraction_confidence,
            first_seen_at=ind.first_seen_at,
            metadata=json.loads(ind.metadata_json or "{}"),
        )
        for ind in result["indicators"]
    ]

    return ExtractResponse(
        complaint_id=result["complaint_id"],
        extracted_count=result["extracted_count"],
        deduplicated_count=result["deduplicated_count"],
        indicators=formatted_indicators,
    )

@router.get("/intelligence/correlate/{indicator_id}", response_model=CorrelationResponse)
@router.get("/intelligence/{indicator_id}", response_model=CorrelationResponse)
def correlate_indicator(indicator_id: str, db: Session = Depends(get_db)):
    correlator = HistoricalCorrelator(db)
    result = correlator.correlate_indicator(indicator_id)
    if not result:
        raise HTTPException(
            status_code=404,
            detail={"code": "NOT_FOUND", "message": f"Indicator '{indicator_id}' not found."},
        )
    return CorrelationResponse(**result)
