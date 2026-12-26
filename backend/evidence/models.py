"""Pydantic v2 models for Phase B2.1 digital evidence management."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Literal
from uuid import UUID, uuid4

from pydantic import BaseModel, ConfigDict, Field, field_validator

MAX_AUDIT_DETAIL_KEYS = 20
MAX_AUDIT_DETAIL_KEY_LEN = 64
MAX_AUDIT_DETAIL_JSON_BYTES = 8192


def utc_now() -> datetime:
    """Return current timezone-aware UTC timestamp."""
    return datetime.now(timezone.utc)


def _ensure_utc(value: datetime) -> datetime:
    """Reject naive datetimes and normalize timezone-aware values to UTC."""
    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError("Timestamp must be timezone-aware UTC.")
    return value.astimezone(timezone.utc)


class ArtifactType(str, Enum):
    """Evidence artifact types aligned with 05_API_CONTRACT.md plus additive internal types."""

    HTML_SNAPSHOT = "html_snapshot"
    HTTP_HEADERS = "http_headers"
    TLS_CERTIFICATE = "tls_certificate"
    DNS_RECORD = "dns_record"
    WHOIS_RECORD = "whois_record"
    SCREENSHOT = "screenshot"
    PAYMENT_PAGE_DOM = "payment_page_dom"
    REDIRECT_CHAIN = "redirect_chain"
    # Additive internal type for derived B2.2/B2.3 JSON output (not raw DOM capture;
    # coordinate with Person A/C before adding to shared 05_API_CONTRACT.md).
    PAYMENT_ANALYSIS_JSON = "payment_analysis_json"


class VerificationStatus(str, Enum):
    """Integrity verification states aligned with 08_EVIDENCE_REQUIREMENTS.md."""

    VERIFIED = "VERIFIED"
    CORRUPTED = "CORRUPTED"
    UNVERIFIED = "UNVERIFIED"


class AuditAction(str, Enum):
    """Auditable evidence lifecycle operations."""

    EVIDENCE_CREATED = "EVIDENCE_CREATED"
    EVIDENCE_VERIFIED = "EVIDENCE_VERIFIED"
    EVIDENCE_CORRUPTED = "EVIDENCE_CORRUPTED"
    MANIFEST_CREATED = "MANIFEST_CREATED"
    EVIDENCE_ACCESS_FAILED = "EVIDENCE_ACCESS_FAILED"


class EvidenceProvenance(BaseModel):
    """Source and collection provenance for an evidence artifact."""

    model_config = ConfigDict(extra="forbid")

    collection_method: str = Field(min_length=1, max_length=128)
    source_url: str | None = Field(default=None, max_length=2048)
    collector: str = Field(default="aegispatrol.evidence", min_length=1, max_length=128)
    notes: str | None = Field(default=None, max_length=512)


class EvidenceRecord(BaseModel):
    """Immutable metadata record for a stored digital evidence artifact."""

    model_config = ConfigDict(extra="forbid")

    evidence_id: UUID = Field(default_factory=uuid4)
    investigation_id: UUID
    artifact_type: ArtifactType
    storage_path: str = Field(min_length=1, max_length=512)
    original_filename: str | None = Field(default=None, max_length=255)
    mime_type: str = Field(min_length=1, max_length=128)
    byte_size: int = Field(ge=0)
    sha256_hash: str = Field(pattern=r"^[0-9a-f]{64}$")
    created_at: datetime = Field(default_factory=utc_now)
    provenance: EvidenceProvenance
    verification_status: VerificationStatus = VerificationStatus.VERIFIED

    @field_validator("created_at")
    @classmethod
    def _validate_created_at(cls, value: datetime) -> datetime:
        return _ensure_utc(value)


class VerificationReport(BaseModel):
    """Result of an independent read-only SHA-256 verification check."""

    model_config = ConfigDict(extra="forbid")

    evidence_id: UUID
    investigation_id: UUID
    storage_path: str
    expected_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    actual_sha256: str | None = Field(default=None, pattern=r"^[0-9a-f]{64}$")
    status: VerificationStatus
    reason: str | None = None
    verified_at: datetime = Field(default_factory=utc_now)

    @field_validator("verified_at")
    @classmethod
    def _validate_verified_at(cls, value: datetime) -> datetime:
        return _ensure_utc(value)


class AuditEvent(BaseModel):
    """Structured local audit log entry for evidence operations."""

    model_config = ConfigDict(extra="forbid")

    event_id: UUID = Field(default_factory=uuid4)
    investigation_id: UUID
    evidence_id: UUID | None = None
    action: AuditAction
    actor: str = Field(default="evidence_system", min_length=1, max_length=128)
    details: dict[str, Any] = Field(default_factory=dict)
    timestamp: datetime = Field(default_factory=utc_now)
    # Optional backward-compatible hash-chain fields for tamper-evident sequencing.
    sequence: int | None = Field(default=None, ge=1)
    previous_hash: str | None = Field(default=None, pattern=r"^[0-9a-f]{64}$")
    entry_hash: str | None = Field(default=None, pattern=r"^[0-9a-f]{64}$")

    @field_validator("timestamp")
    @classmethod
    def _validate_timestamp(cls, value: datetime) -> datetime:
        return _ensure_utc(value)

    @field_validator("details")
    @classmethod
    def _validate_details(cls, value: dict[str, Any]) -> dict[str, Any]:
        if len(value) > MAX_AUDIT_DETAIL_KEYS:
            raise ValueError(f"Audit event details cannot exceed {MAX_AUDIT_DETAIL_KEYS} keys.")
        for key in value:
            if not key or len(key) > MAX_AUDIT_DETAIL_KEY_LEN:
                raise ValueError(
                    f"Audit event detail key length must be 1..{MAX_AUDIT_DETAIL_KEY_LEN}."
                )
        try:
            encoded = json.dumps(value, separators=(",", ":"), allow_nan=False).encode("utf-8")
        except (TypeError, ValueError) as exc:
            raise ValueError(f"Audit event details must be finite JSON-serializable: {exc}") from exc
        if len(encoded) > MAX_AUDIT_DETAIL_JSON_BYTES:
            raise ValueError(
                f"Audit event details exceed {MAX_AUDIT_DETAIL_JSON_BYTES} bytes."
            )
        return value


class EvidenceManifest(BaseModel):
    """Deterministic manifest summarizing all artifacts for an investigation.

    hash_scope="manifest_v2" binds top-level immutable metadata (manifest_id,
    investigation_id, created_at, entry_count, hash_scope) and sorted entries.
    Older manifests missing hash_scope load explicitly as "entries_v1" so
    verify_manifest() never silently misverifies or downgrades them.
    """

    model_config = ConfigDict(extra="forbid")

    manifest_id: UUID = Field(default_factory=uuid4)
    investigation_id: UUID
    created_at: datetime = Field(default_factory=utc_now)
    entry_count: int = Field(ge=0)
    entries: list[EvidenceRecord] = Field(default_factory=list)
    hash_scope: Literal["entries_v1", "manifest_v2"] = "entries_v1"
    manifest_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    signature_status: Literal["NOT_CONFIGURED", "SIGNED"] = "NOT_CONFIGURED"
    signature: str | None = None
    signature_algorithm: str | None = None
    signature_key_id: str | None = None
    signature_key_version: str | None = None
    public_key_fingerprint: str | None = Field(default=None, pattern=r"^[0-9a-f]{64}$")

    @field_validator("created_at")
    @classmethod
    def _validate_created_at(cls, value: datetime) -> datetime:
        return _ensure_utc(value)
