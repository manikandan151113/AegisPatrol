from typing import Optional, Dict, Any, List
from pydantic import BaseModel, Field

class ComplaintUploadPayload(BaseModel):
    external_reference_id: Optional[str] = Field(None, description="NCRP Acknowledgement or Reference ID")
    incident_summary: str = Field(..., min_length=1, description="Complaint narrative / Crime Additional Information")
    reported_at: Optional[str] = Field(None, description="ISO-8601 UTC timestamp")
    raw_fields: Dict[str, Any] = Field(default_factory=dict, description="Original structured NCRP fields")

class ComplaintUploadResponse(BaseModel):
    complaint_id: str
    external_reference_id: Optional[str] = None
    ingestion_status: str  # STORED, DUPLICATE_SKIPPED, PARTIAL_BATCH
    record_count: int
    duplicate_count: int = 0
    missing_fields_warnings: List[str] = Field(default_factory=list)
    created_at: str

class ComplaintDetailResponse(BaseModel):
    complaint_id: str
    external_reference_id: Optional[str] = None
    source_type: str
    incident_summary: str
    raw_payload: Dict[str, Any]
    reported_at: Optional[str] = None
    ingested_at: str
