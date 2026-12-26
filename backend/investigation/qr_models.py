"""Pydantic v2 models for Phase B2.3 local QR-code decoding."""

from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from uuid import UUID, uuid4

from pydantic import BaseModel, ConfigDict, Field, field_validator

MAX_QR_PAYLOAD_LEN = 2048
MAX_QR_METADATA_KEYS = 16
MAX_QR_METADATA_STR_LEN = 256


def utc_now() -> datetime:
    """Return current timezone-aware UTC timestamp."""
    return datetime.now(timezone.utc)


class QrPayloadType(str, Enum):
    """Neutral classification of a decoded QR payload."""

    UPI_URI = "UPI_URI"
    HTTP_URL = "HTTP_URL"
    HTTPS_URL = "HTTPS_URL"
    TEXT = "TEXT"
    OTHER_URI = "OTHER_URI"
    UNKNOWN = "UNKNOWN"


class QrDecodeStatus(str, Enum):
    """Status of QR-code decoding for an image or individual result."""

    DECODED = "DECODED"
    NO_QR_FOUND = "NO_QR_FOUND"
    FAILED = "FAILED"
    REJECTED = "REJECTED"


class BoundingBox(BaseModel):
    """Axis-aligned pixel bounding box inside the source image."""

    model_config = ConfigDict(extra="forbid")

    x: int = Field(ge=0)
    y: int = Field(ge=0)
    width: int = Field(ge=0)
    height: int = Field(ge=0)


class QrDecodeError(BaseModel):
    """Structured error recorded during QR detection/decoding."""

    model_config = ConfigDict(extra="forbid")

    code: str = Field(min_length=1, max_length=64)
    message: str = Field(min_length=1, max_length=512)


MetadataValue = str | int | float | bool | None


class QrDecodeResult(BaseModel):
    """A single decoded QR code observation (no raw screenshot embedded)."""

    model_config = ConfigDict(extra="forbid")

    qr_id: UUID = Field(default_factory=uuid4)
    investigation_id: UUID
    source_evidence_id: UUID | None = None
    payload: str = Field(max_length=MAX_QR_PAYLOAD_LEN)
    payload_type: QrPayloadType
    decode_status: QrDecodeStatus = QrDecodeStatus.DECODED
    bounding_box: BoundingBox | None = None
    decoder_name: str = Field(default="opencv_qr_detector", min_length=1, max_length=64)
    decoder_version: str = Field(min_length=1, max_length=64)
    decoded_at: datetime = Field(default_factory=utc_now)
    metadata: dict[str, MetadataValue] = Field(default_factory=dict)
    errors: list[QrDecodeError] = Field(default_factory=list)

    @field_validator("decoded_at")
    @classmethod
    def _ensure_utc(cls, value: datetime) -> datetime:
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("decoded_at must be timezone-aware UTC.")
        return value.astimezone(timezone.utc)

    @field_validator("metadata")
    @classmethod
    def _bound_metadata(cls, value: dict[str, MetadataValue]) -> dict[str, MetadataValue]:
        if len(value) > MAX_QR_METADATA_KEYS:
            raise ValueError(f"metadata cannot exceed {MAX_QR_METADATA_KEYS} keys.")
        for key, item in value.items():
            if isinstance(item, str) and len(item) > MAX_QR_METADATA_STR_LEN:
                raise ValueError(f"metadata value for {key!r} exceeds {MAX_QR_METADATA_STR_LEN}.")
        return value


class QrBatchResult(BaseModel):
    """Aggregated QR decoding outcome for a single source image."""

    model_config = ConfigDict(extra="forbid")

    investigation_id: UUID
    source_evidence_id: UUID | None = None
    decode_status: QrDecodeStatus
    results: list[QrDecodeResult] = Field(default_factory=list)
    errors: list[QrDecodeError] = Field(default_factory=list)
    decoder_name: str = "opencv_qr_detector"
    decoder_version: str
    decoded_at: datetime = Field(default_factory=utc_now)

    @field_validator("decoded_at")
    @classmethod
    def _ensure_utc(cls, value: datetime) -> datetime:
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("decoded_at must be timezone-aware UTC.")
        return value.astimezone(timezone.utc)
