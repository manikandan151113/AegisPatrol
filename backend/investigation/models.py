"""Pydantic v2 data models for Phase B1 passive website investigation.

Aligned with project-context/05_API_CONTRACT.md.
"""

from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from typing import Any, Literal
from uuid import UUID, uuid4

from pydantic import BaseModel, ConfigDict, Field


def utc_now() -> datetime:
    """Return current timezone-aware UTC timestamp."""
    return datetime.now(timezone.utc)


class CollectionStatus(str, Enum):
    """Lifecycle and completeness status of an investigation."""

    PENDING = "PENDING"
    RUNNING = "RUNNING"
    COMPLETED = "COMPLETED"
    PARTIAL = "PARTIAL"
    FAILED = "FAILED"
    BLOCKED = "BLOCKED"


class FindingStatus(str, Enum):
    """Deterministic assessment status for an investigation criterion."""

    PRESENT = "PRESENT"
    ABSENT = "ABSENT"
    NOT_ASSESSABLE = "NOT_ASSESSABLE"


class WebsiteAccessState(str, Enum):
    """Passive classification of target website accessibility without bypass."""

    ACCESSIBLE = "ACCESSIBLE"
    EXPIRED_OR_GONE = "EXPIRED_OR_GONE"
    UNAVAILABLE = "UNAVAILABLE"
    CAPTCHA_PROTECTED = "CAPTCHA_PROTECTED"
    GEO_RESTRICTED = "GEO_RESTRICTED"
    AUTH_REQUIRED = "AUTH_REQUIRED"
    ACCESS_DENIED = "ACCESS_DENIED"
    PRIVATE_PROFILE = "PRIVATE_PROFILE"
    ACCOUNT_SUSPENDED = "ACCOUNT_SUSPENDED"
    CONNECTION_FAILED = "CONNECTION_FAILED"
    TLS_FAILED = "TLS_FAILED"
    UNSUPPORTED_CONTENT = "UNSUPPORTED_CONTENT"
    EMPTY_PAGE = "EMPTY_PAGE"
    PARTIAL_COLLECTION = "PARTIAL_COLLECTION"


class RedirectHop(BaseModel):
    """Single HTTP redirect hop observed during pre-flight or browser fetch."""

    model_config = ConfigDict(extra="forbid")

    step: int = Field(ge=1)
    from_url: str
    to_url: str
    status_code: int = Field(ge=300, le=399)


class FormSummary(BaseModel):
    """Structural summary of an HTML form (detected passively, never submitted)."""

    model_config = ConfigDict(extra="forbid")

    action: str | None = None
    method: str = "GET"
    input_types: list[str] = Field(default_factory=list)
    has_password_field: bool = False
    has_file_upload: bool = False


class WebsiteSnapshot(BaseModel):
    """Passive website observations collected during Phase B1."""

    model_config = ConfigDict(extra="forbid")

    requested_url: str
    canonical_url: str | None = None
    final_url: str | None = None
    http_status: int | None = None
    response_headers: dict[str, str] = Field(default_factory=dict)
    access_state: WebsiteAccessState = WebsiteAccessState.ACCESSIBLE
    redirect_chain: list[RedirectHop] = Field(default_factory=list)
    page_title: str | None = None
    visible_text: str | None = None
    visible_text_truncated: bool = False
    forms: list[FormSummary] = Field(default_factory=list)
    captcha_detected: bool = False
    screenshot_path: str | None = None
    screenshot_sha256: str | None = None
    html_snapshot_path: str | None = None
    html_sha256: str | None = None
    http_headers_path: str | None = None
    http_headers_sha256: str | None = None
    redirect_chain_path: str | None = None
    redirect_chain_sha256: str | None = None
    collected_at: datetime = Field(default_factory=utc_now)


class WebsiteFinding(BaseModel):
    """Structured finding aligned with 05_API_CONTRACT.md."""

    model_config = ConfigDict(extra="forbid")

    finding_id: UUID = Field(default_factory=uuid4)
    investigation_id: UUID
    category: Literal["website"] = "website"
    criterion_code: str
    title: str
    status: FindingStatus
    not_assessable_reason: str | None = None
    severity_hint: Literal["low", "medium", "high", "critical", "unknown"] = "unknown"
    evidence_ids: list[UUID] = Field(default_factory=list)
    details: dict[str, Any] = Field(default_factory=dict)


class EvidenceMetadata(BaseModel):
    """Captured artifact metadata aligned with 05_API_CONTRACT.md."""

    model_config = ConfigDict(extra="forbid")

    evidence_id: UUID = Field(default_factory=uuid4)
    investigation_id: UUID
    finding_id: UUID | None = None
    artifact_type: Literal["html_snapshot", "screenshot", "http_headers", "redirect_chain"]
    storage_path: str
    sha256_hash: str = Field(min_length=64, max_length=64)
    byte_size: int = Field(ge=0)
    collected_at: datetime = Field(default_factory=utc_now)
    collection_method: str
    verification_status: Literal["VERIFIED", "UNVERIFIED", "CORRUPTED"] = "VERIFIED"


class InvestigationError(BaseModel):
    """Structured non-fatal or fatal error recorded during investigation."""

    model_config = ConfigDict(extra="forbid")

    code: str
    message: str
    step: str


class BlockedSubrequest(BaseModel):
    """Structured record of a browser subrequest or WebSocket blocked by route guard."""

    model_config = ConfigDict(extra="forbid")

    url: str
    resource_type: str
    reason: str
    timestamp: datetime = Field(default_factory=utc_now)


class InvestigationOptions(BaseModel):
    """Bounded investigation execution options."""

    model_config = ConfigDict(extra="forbid")

    capture_screenshot: bool = True
    max_redirects: int = Field(default=5, ge=0, le=5)
    timeout_seconds: int = Field(default=30, ge=1, le=60)
    max_text_chars: int = Field(default=20000, ge=500, le=200000)
    max_html_bytes: int = Field(default=2_000_000, ge=10_000, le=20_000_000)


class InvestigationRequest(BaseModel):
    """Input request for passive website investigation."""

    model_config = ConfigDict(extra="forbid")

    indicator_id: UUID = Field(default_factory=uuid4)
    target_url: str = Field(min_length=1, max_length=2048)
    options: InvestigationOptions = Field(default_factory=InvestigationOptions)


class InvestigationResult(BaseModel):
    """Unified investigation output aligned with 05_API_CONTRACT.md."""

    model_config = ConfigDict(extra="forbid")

    investigation_id: UUID = Field(default_factory=uuid4)
    indicator_id: UUID
    requested_url: str
    collection_status: CollectionStatus
    website: WebsiteSnapshot | None = None
    infrastructure: dict[str, Any] = Field(default_factory=dict)
    payment: dict[str, Any] = Field(default_factory=dict)
    findings: list[WebsiteFinding] = Field(default_factory=list)
    evidence: list[EvidenceMetadata] = Field(default_factory=list)
    blocked_subrequests: list[BlockedSubrequest] = Field(default_factory=list)
    errors: list[InvestigationError] = Field(default_factory=list)
    limitations: list[str] = Field(default_factory=list)
    started_at: datetime = Field(default_factory=utc_now)
    completed_at: datetime = Field(default_factory=utc_now)
