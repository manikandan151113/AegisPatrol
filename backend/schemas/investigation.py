from typing import Optional, Dict, Any
from pydantic import BaseModel, Field

class InvestigationOptions(BaseModel):
    capture_screenshot: bool = True
    max_redirects: int = Field(5, ge=1, le=5)
    timeout_seconds: int = Field(30, ge=5, le=60)

class InvestigationRequest(BaseModel):
    indicator_id: str
    target_url: str
    options: InvestigationOptions = Field(default_factory=InvestigationOptions)

class InvestigationResponse(BaseModel):
    investigation_id: str
    indicator_id: str
    target_url: str
    status: str
    started_at: str
    completed_at: Optional[str] = None
    details: Dict[str, Any] = Field(default_factory=dict)
