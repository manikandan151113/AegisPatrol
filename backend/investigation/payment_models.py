"""Pydantic v2 models for Phase B2.2 deterministic payment indicator extraction.

These models represent *observed* indicators only — never fraud determinations,
official red-flag scores, or proof of account validity/ownership.
"""

from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from typing import Literal
from uuid import UUID, uuid4

from pydantic import BaseModel, ConfigDict, Field, field_validator

from backend.evidence.models import VerificationReport

MAX_METADATA_KEYS = 20
MAX_METADATA_KEY_LEN = 64
MAX_METADATA_STR_LEN = 512
MAX_CONTEXT_LEN = 300
MAX_EVIDENCE_IDS = 50


def utc_now() -> datetime:
    """Return current timezone-aware UTC timestamp."""
    return datetime.now(timezone.utc)


class IndicatorType(str, Enum):
    """Supported deterministic payment indicator categories."""

    UPI_ID = "upi_id"
    UPI_URI = "upi_uri"
    IFSC_CANDIDATE = "ifsc_candidate"
    BANK_ACCOUNT_CANDIDATE = "bank_account_candidate"
    PAYMENT_URL = "payment_url"
    PAYMENT_PROVIDER_REF = "payment_provider_ref"
    CRYPTO_WALLET_CANDIDATE = "crypto_wallet_candidate"
    PAYMENT_KEYWORD = "payment_keyword"


class ExtractionStatus(str, Enum):
    """Completeness status of a payment indicator extraction run."""

    COMPLETED = "COMPLETED"
    PARTIAL = "PARTIAL"
    FAILED = "FAILED"
    NOT_RUN = "NOT_RUN"


class ExtractionMethod(str, Enum):
    """Deterministic extraction technique that produced an indicator."""

    REGEX_DETERMINISTIC = "regex_deterministic"
    URI_PARSER_DETERMINISTIC = "uri_parser_deterministic"
    HTML_ATTRIBUTE_PARSER = "html_attribute_parser"
    FORM_METADATA_PARSER = "form_metadata_parser"
    KEYWORD_CONTEXT_MATCH = "keyword_context_match"
    STRUCTURED_OCR_INPUT = "structured_ocr_input"
    QR_DECODER_DETERMINISTIC = "qr_decoder_deterministic"


class SourceType(str, Enum):
    """Source surface from which a payment indicator was extracted."""

    VISIBLE_TEXT = "visible_text"
    HTML_SNAPSHOT = "html_snapshot"
    ANCHOR_HREF = "anchor_href"
    FORM_METADATA = "form_metadata"
    OCR_TEXT_INPUT = "ocr_text_input"
    QR_CODE = "qr_code"


MetadataValue = str | int | float | bool | None


class PaymentExtractionError(BaseModel):
    """Structured non-fatal or fatal error recorded during extraction."""

    model_config = ConfigDict(extra="forbid")

    code: str = Field(min_length=1, max_length=64)
    message: str = Field(min_length=1, max_length=512)
    source: str = Field(min_length=1, max_length=64)
    evidence_id: UUID | None = None


class StructuredOcrInput(BaseModel):
    """Pre-existing structured OCR text supplied by an upstream step (no OCR run here)."""

    model_config = ConfigDict(extra="forbid")

    evidence_id: UUID
    text: str = Field(max_length=200_000)
    source_url: str | None = Field(default=None, max_length=2048)


class ExtractedPaymentIndicator(BaseModel):
    """A single normalized, provenance-linked payment indicator observation."""

    model_config = ConfigDict(extra="forbid")

    indicator_id: UUID = Field(default_factory=uuid4)
    indicator_type: IndicatorType
    original_value: str = Field(min_length=1, max_length=2048)
    normalized_value: str = Field(min_length=1, max_length=2048)
    source_type: SourceType
    source_types_seen: list[SourceType] = Field(default_factory=list, max_length=10)
    source_url: str | None = Field(default=None, max_length=2048)
    evidence_ids: list[UUID] = Field(default_factory=list, max_length=MAX_EVIDENCE_IDS)
    context: str = Field(default="", max_length=MAX_CONTEXT_LEN)
    extraction_method: ExtractionMethod
    confidence: float = Field(ge=0.0, le=1.0)
    first_observed_at: datetime = Field(default_factory=utc_now)
    metadata: dict[str, MetadataValue] = Field(default_factory=dict)

    @field_validator("first_observed_at")
    @classmethod
    def _ensure_utc(cls, value: datetime) -> datetime:
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("first_observed_at must be timezone-aware UTC.")
        return value.astimezone(timezone.utc)

    @field_validator("metadata")
    @classmethod
    def _validate_metadata(cls, value: dict[str, MetadataValue]) -> dict[str, MetadataValue]:
        if len(value) > MAX_METADATA_KEYS:
            raise ValueError(f"metadata cannot exceed {MAX_METADATA_KEYS} keys.")
        for key, item in value.items():
            if not key or len(key) > MAX_METADATA_KEY_LEN:
                raise ValueError(f"metadata key length must be 1..{MAX_METADATA_KEY_LEN}.")
            if isinstance(item, str) and len(item) > MAX_METADATA_STR_LEN:
                raise ValueError(
                    f"metadata value for {key!r} exceeds {MAX_METADATA_STR_LEN} characters."
                )
        return value

    def model_post_init(self, __context: object) -> None:
        if not self.source_types_seen:
            object.__setattr__(self, "source_types_seen", [self.source_type])


class PaymentExtractionSummary(BaseModel):
    """Aggregate summary of a deterministic payment extraction run."""

    model_config = ConfigDict(extra="forbid")

    total_indicators: int = Field(ge=0, default=0)
    counts_by_type: dict[str, int] = Field(default_factory=dict)
    sources_inspected: list[str] = Field(default_factory=list)
    sources_unavailable: list[str] = Field(default_factory=list)
    duplicates_merged: int = Field(ge=0, default=0)
    evidence_artifact_id: UUID | None = None
    evidence_artifact_path: str | None = None
    evidence_artifact_sha256: str | None = Field(default=None, pattern=r"^[0-9a-f]{64}$")
    evidence_artifact_byte_size: int | None = Field(default=None, ge=0)
    signature_status: Literal["NOT_CONFIGURED"] = "NOT_CONFIGURED"
    canonical_status_mapping: str = "COMPLETED"
    official_red_flags_status: str = "TBD_NOT_IMPLEMENTED"


class PaymentExtractionResult(BaseModel):
    """Result envelope returned by the B2.2 payment extraction engine."""

    model_config = ConfigDict(extra="forbid")

    investigation_id: UUID
    extraction_status: ExtractionStatus
    indicators: list[ExtractedPaymentIndicator] = Field(default_factory=list)
    errors: list[PaymentExtractionError] = Field(default_factory=list)
    extraction_summary: PaymentExtractionSummary = Field(default_factory=PaymentExtractionSummary)
    source_verification: VerificationReport | None = None
    limitations: list[str] = Field(default_factory=list)
    extracted_at: datetime = Field(default_factory=utc_now)

    @field_validator("extracted_at")
    @classmethod
    def _ensure_utc(cls, value: datetime) -> datetime:
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("extracted_at must be timezone-aware UTC.")
        return value.astimezone(timezone.utc)
