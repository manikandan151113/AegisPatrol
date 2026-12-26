"""Pydantic v2 models for Phase B2.3 local offline OCR extraction."""

from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from uuid import UUID, uuid4

from pydantic import BaseModel, ConfigDict, Field, field_validator

from backend.investigation.qr_models import BoundingBox

MAX_OCR_TEXT_LEN = 50_000
MAX_OCR_SEGMENTS = 500
MAX_OCR_SEGMENT_TEXT_LEN = 512
MAX_OCR_METADATA_KEYS = 16
MAX_OCR_METADATA_STR_LEN = 256


def utc_now() -> datetime:
    """Return current timezone-aware UTC timestamp."""
    return datetime.now(timezone.utc)


class OcrStatus(str, Enum):
    """Status of a local offline OCR extraction run."""

    COMPLETED = "COMPLETED"
    NO_TEXT = "NO_TEXT"
    OCR_ENGINE_UNAVAILABLE = "OCR_ENGINE_UNAVAILABLE"
    OCR_WRAPPER_UNAVAILABLE = "OCR_WRAPPER_UNAVAILABLE"
    TIMEOUT = "TIMEOUT"
    FAILED = "FAILED"
    REJECTED = "REJECTED"


class OcrSegment(BaseModel):
    """Single recognized text token/segment with OCR estimate confidence."""

    model_config = ConfigDict(extra="forbid")

    text: str = Field(min_length=1, max_length=MAX_OCR_SEGMENT_TEXT_LEN)
    confidence: float = Field(ge=0.0, le=100.0)
    bounding_box: BoundingBox


class OcrError(BaseModel):
    """Structured error recorded during OCR processing."""

    model_config = ConfigDict(extra="forbid")

    code: str = Field(min_length=1, max_length=64)
    message: str = Field(min_length=1, max_length=512)


MetadataValue = str | int | float | bool | None


class OcrExtractionResult(BaseModel):
    """Structured result of local offline OCR over a single image artifact."""

    model_config = ConfigDict(extra="forbid")

    ocr_id: UUID = Field(default_factory=uuid4)
    investigation_id: UUID
    source_evidence_id: UUID | None = None
    source_url: str | None = Field(default=None, max_length=2048)
    extraction_status: OcrStatus
    extracted_text: str = Field(default="", max_length=MAX_OCR_TEXT_LEN)
    text_segments: list[OcrSegment] = Field(default_factory=list, max_length=MAX_OCR_SEGMENTS)
    average_confidence: float | None = Field(default=None, ge=0.0, le=100.0)
    language: str = Field(default="eng", min_length=1, max_length=32)
    engine_name: str = Field(default="tesseract", min_length=1, max_length=64)
    engine_version: str | None = Field(default=None, max_length=64)
    processing_metadata: dict[str, MetadataValue] = Field(default_factory=dict)
    extracted_at: datetime = Field(default_factory=utc_now)
    errors: list[OcrError] = Field(default_factory=list)

    @field_validator("extracted_at")
    @classmethod
    def _ensure_utc(cls, value: datetime) -> datetime:
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("extracted_at must be timezone-aware UTC.")
        return value.astimezone(timezone.utc)

    @field_validator("processing_metadata")
    @classmethod
    def _bound_metadata(cls, value: dict[str, MetadataValue]) -> dict[str, MetadataValue]:
        if len(value) > MAX_OCR_METADATA_KEYS:
            raise ValueError(f"processing_metadata cannot exceed {MAX_OCR_METADATA_KEYS} keys.")
        for key, item in value.items():
            if isinstance(item, str) and len(item) > MAX_OCR_METADATA_STR_LEN:
                raise ValueError(
                    f"processing_metadata value for {key!r} exceeds {MAX_OCR_METADATA_STR_LEN}."
                )
        return value
