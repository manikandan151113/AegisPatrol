"""Pydantic v2 models for the integrated Person B end-to-end pipeline (Phase B2.5)."""

from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from typing import Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, field_validator

from backend.evidence.models import EvidenceManifest, EvidenceRecord, VerificationReport
from backend.investigation.infra_models import InfrastructureResult
from backend.investigation.models import InvestigationResult
from backend.investigation.payment_flag_models import PaymentFlagEvaluationResult
from backend.investigation.payment_models import (
    ExtractedPaymentIndicator,
    PaymentExtractionResult,
)
from backend.investigation.visual_payment_service import VisualPaymentResult


def utc_now() -> datetime:
    """Return current timezone-aware UTC timestamp."""
    return datetime.now(timezone.utc)


class PipelineStatus(str, Enum):
    """Deterministic overall lifecycle status for PersonBPipeline."""

    NOT_RUN = "NOT_RUN"
    RUNNING = "RUNNING"
    COMPLETED = "COMPLETED"
    PARTIAL = "PARTIAL"
    FAILED = "FAILED"
    BLOCKED = "BLOCKED"


class EvidenceVerificationSummary(BaseModel):
    """Investigation-level summary of independent SHA-256 verification checks."""

    model_config = ConfigDict(extra="forbid")

    overall_status: Literal["VERIFIED", "PARTIAL", "CORRUPTED", "UNVERIFIED", "NOT_AVAILABLE"]
    total_records: int = Field(ge=0, default=0)
    verified_count: int = Field(ge=0, default=0)
    corrupted_count: int = Field(ge=0, default=0)
    unverified_count: int = Field(ge=0, default=0)
    reports: list[VerificationReport] = Field(default_factory=list)


class AuditSummary(BaseModel):
    """Summary of local audit events recorded for the investigation."""

    model_config = ConfigDict(extra="forbid")

    event_count: int = Field(ge=0, default=0)
    actions_recorded: list[str] = Field(default_factory=list)
    chain_verified: bool | None = None
    chain_issues: list[str] = Field(default_factory=list)
    tamper_proof: bool = False
    note: str = (
        "Local hash-chained JSONL audit log detects accidental corruption and casual edits; "
        "without an externally stored or signed checkpoint, a privileged local attacker can rewrite it."
    )


class PersonBPipelineResult(BaseModel):
    """Unified result produced by PersonBPipeline combining B1 through B2.5 + infrastructure."""

    model_config = ConfigDict(extra="forbid")

    investigation_id: UUID
    overall_status: PipelineStatus
    website_investigation: InvestigationResult | None = None
    infrastructure: InfrastructureResult | None = None
    payment_extraction: PaymentExtractionResult | None = None
    visual_payment_analysis: VisualPaymentResult | None = None
    payment_flag_assessments: PaymentFlagEvaluationResult | None = None
    unified_indicators: list[ExtractedPaymentIndicator] = Field(default_factory=list)
    evidence_records: list[EvidenceRecord] = Field(default_factory=list)
    manifest: EvidenceManifest | None = None
    manifest_path: str | None = None
    signature_status: str = "NOT_CONFIGURED"
    evidence_verification: EvidenceVerificationSummary
    audit_summary: AuditSummary
    errors: list[str] = Field(default_factory=list)
    limitations: list[str] = Field(default_factory=list)
    started_at: datetime = Field(default_factory=utc_now)
    completed_at: datetime = Field(default_factory=utc_now)

    @field_validator("started_at", "completed_at")
    @classmethod
    def _ensure_utc(cls, value: datetime) -> datetime:
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("Timestamps must be timezone-aware UTC.")
        return value.astimezone(timezone.utc)
