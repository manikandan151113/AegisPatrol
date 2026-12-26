"""Pydantic v2 models for Phase B2.4 configurable 16-slot payment red-flag framework.

IMPORTANT:
- PAYMENT_SLOT_01..PAYMENT_SLOT_16 are INTERNAL FRAMEWORK IDENTIFIERS ONLY,
  not official NCRP or payment-fraud criterion codes.
- Official 16 criteria, definitions, weights, and thresholds are TBD and must
  not be invented here.
- Assessment status uses canonical PRESENT | ABSENT | NOT_ASSESSABLE without
  modifying shared backend/schemas/ or FindingStatus.
"""

from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from typing import Literal
from uuid import UUID, uuid4

from pydantic import BaseModel, ConfigDict, Field, field_validator

SLOT_IDS: tuple[str, ...] = tuple(f"PAYMENT_SLOT_{i:02d}" for i in range(1, 17))
SLOT_ID_SET: frozenset[str] = frozenset(SLOT_IDS)
TOTAL_SLOT_COUNT = 16


def utc_now() -> datetime:
    """Return current timezone-aware UTC timestamp."""
    return datetime.now(timezone.utc)


class SlotConfigurationStatus(str, Enum):
    """Lifecycle state of an internal payment red-flag slot definition."""

    UNCONFIGURED = "UNCONFIGURED"
    CONFIGURED = "CONFIGURED"
    DISABLED = "DISABLED"
    INVALID_CONFIGURATION = "INVALID_CONFIGURATION"


class FlagAssessmentStatus(str, Enum):
    """Canonical finding-compatible assessment status (do not confuse with risk)."""

    PRESENT = "PRESENT"
    ABSENT = "ABSENT"
    NOT_ASSESSABLE = "NOT_ASSESSABLE"


class FlagProcessingStatus(str, Enum):
    """Internal execution state of slot evaluation."""

    NOT_RUN = "NOT_RUN"
    EVALUATED = "EVALUATED"
    EVALUATOR_UNAVAILABLE = "EVALUATOR_UNAVAILABLE"
    AWAITING_HUMAN_REVIEW = "AWAITING_HUMAN_REVIEW"
    FAILED = "FAILED"


class SlotConfigEntry(BaseModel):
    """Validated authoritative configuration for a single payment red-flag slot."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    slot_id: str = Field(min_length=15, max_length=15)
    official_criterion_id: str = Field(min_length=1, max_length=64)
    criterion_name: str = Field(min_length=1, max_length=128)
    criterion_description: str = Field(min_length=1, max_length=1024)
    category: str = Field(min_length=1, max_length=64)
    authority_reference: str = Field(min_length=1, max_length=256)
    specification_version: str = Field(min_length=1, max_length=64)
    approval_reference: str = Field(min_length=1, max_length=128)
    approved_by: str = Field(min_length=1, max_length=128)
    approved_at: datetime
    evaluator_key: str = Field(min_length=1, max_length=64)
    enabled: bool = True
    weight: float | None = Field(default=None, ge=0.0, allow_inf_nan=False)
    severity: str | None = Field(default=None, max_length=32)
    evidence_requirements: list[str] = Field(default_factory=list, max_length=16)
    related_indicator_types: list[str] = Field(default_factory=list, max_length=16)

    @field_validator(
        "official_criterion_id",
        "criterion_name",
        "criterion_description",
        "category",
        "authority_reference",
        "specification_version",
        "approval_reference",
        "approved_by",
        "evaluator_key",
    )
    @classmethod
    def _reject_blank_metadata(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("Field cannot be empty or whitespace-only.")
        return cleaned

    @field_validator("severity")
    @classmethod
    def _reject_blank_severity(cls, value: str | None) -> str | None:
        if value is None:
            return None
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("severity cannot be empty or whitespace-only.")
        return cleaned

    @field_validator("slot_id")
    @classmethod
    def _validate_slot_id(cls, value: str) -> str:
        if value not in SLOT_ID_SET:
            raise ValueError(f"Unknown internal slot_id: {value!r}")
        return value

    @field_validator("approved_at")
    @classmethod
    def _ensure_utc(cls, value: datetime) -> datetime:
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("approved_at must be timezone-aware UTC.")
        return value.astimezone(timezone.utc)


class PaymentFlagConfigBundle(BaseModel):
    """Top-level validated JSON data bundle for configuring payment red-flag slots."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    schema_version: Literal["1.0"] = "1.0"
    slots: list[SlotConfigEntry] = Field(default_factory=list, max_length=TOTAL_SLOT_COUNT)


class PaymentFlagSlot(BaseModel):
    """Runtime representation of one of the 16 stable internal payment flag slots."""

    model_config = ConfigDict(extra="forbid")

    slot_id: str
    configuration_status: SlotConfigurationStatus = SlotConfigurationStatus.UNCONFIGURED
    assessment_status: FlagAssessmentStatus = FlagAssessmentStatus.NOT_ASSESSABLE
    official_criterion_id: str | None = None
    criterion_name: str | None = None
    criterion_description: str | None = None
    category: str | None = None
    authority_reference: str | None = None
    specification_version: str | None = None
    approval_reference: str | None = None
    approved_by: str | None = None
    approved_at: datetime | None = None
    evaluator_key: str | None = None
    weight: float | None = None
    severity: str | None = None
    evidence_requirements: list[str] = Field(default_factory=list, max_length=16)
    related_indicator_types: list[str] = Field(default_factory=list, max_length=16)
    configuration_hash: str | None = Field(default=None, pattern=r"^[0-9a-f]{64}$")

    @field_validator("slot_id")
    @classmethod
    def _validate_slot_id(cls, value: str) -> str:
        if value not in SLOT_ID_SET:
            raise ValueError(f"Unknown internal slot_id: {value!r}")
        return value


class PaymentFlagAssessment(BaseModel):
    """Deterministic assessment outcome for one of the 16 payment red-flag slots."""

    model_config = ConfigDict(extra="forbid")

    assessment_id: UUID = Field(default_factory=uuid4)
    investigation_id: UUID
    slot_id: str
    configuration_status: SlotConfigurationStatus
    assessment_status: FlagAssessmentStatus
    processing_status: FlagProcessingStatus
    rule_version: str | None = Field(default=None, max_length=64)
    evaluator_key: str | None = Field(default=None, max_length=64)
    reason: str = Field(min_length=1, max_length=128)
    explanation: str = Field(default="", max_length=1024)
    related_indicator_ids: list[UUID] = Field(default_factory=list, max_length=100)
    evidence_ids: list[UUID] = Field(default_factory=list, max_length=100)
    source_types: list[str] = Field(default_factory=list, max_length=16)
    assessed_at: datetime = Field(default_factory=utc_now)
    verification_required: bool = False

    @field_validator("slot_id")
    @classmethod
    def _validate_slot_id(cls, value: str) -> str:
        if value not in SLOT_ID_SET:
            raise ValueError(f"Unknown internal slot_id: {value!r}")
        return value

    @field_validator("assessed_at")
    @classmethod
    def _ensure_utc(cls, value: datetime) -> datetime:
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("assessed_at must be timezone-aware UTC.")
        return value.astimezone(timezone.utc)


class CoverageMetrics(BaseModel):
    """Separate configuration and assessment coverage metrics (NOT fraud risk)."""

    model_config = ConfigDict(extra="forbid")

    total_slots: int = Field(default=TOTAL_SLOT_COUNT, ge=TOTAL_SLOT_COUNT, le=TOTAL_SLOT_COUNT)
    configured_slots: int = Field(ge=0, le=TOTAL_SLOT_COUNT)
    configuration_coverage: float = Field(ge=0.0, le=1.0)
    assessable_slots: int = Field(ge=0, le=TOTAL_SLOT_COUNT)
    assessment_coverage: float = Field(ge=0.0, le=1.0)
    denominator_note: str = (
        "Both configuration_coverage and assessment_coverage use denominator=16 "
        "(internal framework slots). Neither value represents fraud risk."
    )


class PaymentFlagEvaluationResult(BaseModel):
    """Aggregate 16-slot output produced by PaymentFlagEngine."""

    model_config = ConfigDict(extra="forbid")

    investigation_id: UUID
    framework_status: Literal["UNCONFIGURED_DEFAULT", "COMPLETED", "PARTIAL", "FAILED"]
    assessments: list[PaymentFlagAssessment] = Field(
        min_length=TOTAL_SLOT_COUNT, max_length=TOTAL_SLOT_COUNT
    )
    coverage: CoverageMetrics
    errors: list[str] = Field(default_factory=list, max_length=100)
    limitations: list[str] = Field(default_factory=list, max_length=32)
    evaluated_at: datetime = Field(default_factory=utc_now)

    @field_validator("evaluated_at")
    @classmethod
    def _ensure_utc(cls, value: datetime) -> datetime:
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("evaluated_at must be timezone-aware UTC.")
        return value.astimezone(timezone.utc)
