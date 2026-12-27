"""Pydantic v2 models for passive infrastructure intelligence (Phase B2)."""

from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from typing import Any, Literal
from uuid import UUID, uuid4

from pydantic import BaseModel, ConfigDict, Field, field_validator

from backend.investigation.models import FindingStatus


def utc_now() -> datetime:
    """Return current timezone-aware UTC timestamp."""
    return datetime.now(timezone.utc)


def _ensure_utc(value: datetime) -> datetime:
    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError("Timestamp must be timezone-aware UTC.")
    return value.astimezone(timezone.utc)


class CollectorStatus(str, Enum):
    """Execution status of an individual passive infrastructure collector."""

    COMPLETED = "COMPLETED"
    PARTIAL = "PARTIAL"
    UNAVAILABLE = "UNAVAILABLE"
    FAILED = "FAILED"
    NOT_RUN = "NOT_RUN"
    NOT_ASSESSABLE = "NOT_ASSESSABLE"


class TlsValidationStatus(str, Enum):
    """Explicit classification of passive TLS certificate validation outcome."""

    VALID = "VALID"
    EXPIRED = "EXPIRED"
    NOT_YET_VALID = "NOT_YET_VALID"
    HOSTNAME_MISMATCH = "HOSTNAME_MISMATCH"
    VERIFICATION_FAILED = "VERIFICATION_FAILED"
    UNAVAILABLE = "UNAVAILABLE"
    NOT_APPLICABLE = "NOT_APPLICABLE"


class HostingClassification(str, Enum):
    """Neutral infrastructure hosting/delivery classification (never a fraud label)."""

    DIRECT_HOSTING = "DIRECT_HOSTING"
    CLOUD_INFRASTRUCTURE = "CLOUD_INFRASTRUCTURE"
    CDN = "CDN"
    REVERSE_PROXY = "REVERSE_PROXY"
    SHARED_HOSTING = "SHARED_HOSTING"
    UNKNOWN = "UNKNOWN"
    INSUFFICIENT_EVIDENCE = "INSUFFICIENT_EVIDENCE"


class DnsRecordItem(BaseModel):
    """Normalized passive DNS record set for a single (domain, record_type) query."""

    model_config = ConfigDict(extra="forbid")

    domain: str = Field(min_length=1, max_length=255)
    record_type: Literal["A", "AAAA", "CNAME", "MX", "NS", "TXT", "CAA", "PTR"]
    values: list[str] = Field(default_factory=list, max_length=100)
    ttl: int | None = Field(default=None, ge=0)
    queried_at: datetime = Field(default_factory=utc_now)
    source: str = Field(default="dnspython_passive", min_length=1, max_length=128)
    status: CollectorStatus = CollectorStatus.COMPLETED
    error: str | None = Field(default=None, max_length=512)

    @field_validator("queried_at")
    @classmethod
    def _val_ts(cls, v: datetime) -> datetime:
        return _ensure_utc(v)


class IpIntelligenceRecord(BaseModel):
    """Passive metadata for an observed public IP address."""

    model_config = ConfigDict(extra="forbid")

    ip_address: str = Field(min_length=1, max_length=64)
    ip_version: Literal[4, 6]
    classification: str = Field(min_length=1, max_length=32)
    reverse_dns: str | None = Field(default=None, max_length=255)
    geo_metadata: dict[str, Any] = Field(default_factory=dict)
    network_allocation: str | None = Field(default=None, max_length=128)
    registry: str | None = Field(default=None, max_length=64)
    asn: str | None = Field(default=None, max_length=32)
    source: str = Field(default="passive_ip_classifier", min_length=1, max_length=128)
    retrieved_at: datetime = Field(default_factory=utc_now)
    note: str = (
        "IP geolocation and allocation metadata are approximate infrastructure leads, "
        "not proof of a person's physical location."
    )

    @field_validator("retrieved_at")
    @classmethod
    def _val_ts(cls, v: datetime) -> datetime:
        return _ensure_utc(v)


class AsnRecord(BaseModel):
    """Normalized ASN metadata obtained from public passive registration records."""

    model_config = ConfigDict(extra="forbid")

    asn: str = Field(min_length=1, max_length=32)
    organization: str | None = Field(default=None, max_length=256)
    announced_prefixes: list[str] = Field(default_factory=list, max_length=64)
    registry: str | None = Field(default=None, max_length=64)
    country: str | None = Field(default=None, max_length=16)
    source: str = Field(default="rdap_passive", min_length=1, max_length=128)
    retrieved_at: datetime = Field(default_factory=utc_now)

    @field_validator("retrieved_at")
    @classmethod
    def _val_ts(cls, v: datetime) -> datetime:
        return _ensure_utc(v)


class RdapRecord(BaseModel):
    """Normalized privacy-respecting RDAP domain or IP registration record."""

    model_config = ConfigDict(extra="forbid")

    target: str = Field(min_length=1, max_length=255)
    target_type: Literal["domain", "ip"]
    registrar: str | None = Field(default=None, max_length=256)
    registered_at: str | None = Field(default=None, max_length=64)
    expires_at: str | None = Field(default=None, max_length=64)
    updated_at: str | None = Field(default=None, max_length=64)
    nameservers: list[str] = Field(default_factory=list, max_length=32)
    statuses: list[str] = Field(default_factory=list, max_length=32)
    registrant_summary: str | None = Field(default=None, max_length=256)
    # Role mailboxes published for abuse reports. Never a registrant's personal address.
    abuse_contacts: list[str] = Field(default_factory=list, max_length=5)
    registry: str | None = Field(default=None, max_length=128)
    rdap_source_url: str | None = Field(default=None, max_length=512)
    queried_at: datetime = Field(default_factory=utc_now)
    status: CollectorStatus = CollectorStatus.COMPLETED
    error: str | None = Field(default=None, max_length=512)
    note: str = (
        "Privacy redactions are respected; shared infrastructure or anonymous registration "
        "does not identify ownership or prove malicious intent."
    )

    @field_validator("queried_at")
    @classmethod
    def _val_ts(cls, v: datetime) -> datetime:
        return _ensure_utc(v)


class TlsCertificateRecord(BaseModel):
    """Passive TLS peer certificate metadata and validation status."""

    model_config = ConfigDict(extra="forbid")

    hostname: str = Field(min_length=1, max_length=255)
    port: int = Field(default=443, ge=1, le=65535)
    subject: str | None = Field(default=None, max_length=512)
    issuer: str | None = Field(default=None, max_length=512)
    san_list: list[str] = Field(default_factory=list, max_length=200)
    valid_from: datetime | None = None
    valid_until: datetime | None = None
    serial_number: str | None = Field(default=None, max_length=128)
    sha256_fingerprint: str | None = Field(default=None, pattern=r"^[0-9a-f]{64}$")
    signature_algorithm: str | None = Field(default=None, max_length=128)
    tls_version: str | None = Field(default=None, max_length=32)
    validation_status: TlsValidationStatus = TlsValidationStatus.UNAVAILABLE
    validation_detail: str | None = Field(default=None, max_length=512)
    collected_at: datetime = Field(default_factory=utc_now)
    note: str = (
        "A valid TLS certificate is NOT proof of website trustworthiness, and a shared "
        "certificate across domains is NOT proof of common ownership."
    )

    @field_validator("collected_at")
    @classmethod
    def _val_ts(cls, v: datetime) -> datetime:
        return _ensure_utc(v)

    @field_validator("valid_from", "valid_until")
    @classmethod
    def _val_opt_ts(cls, v: datetime | None) -> datetime | None:
        return None if v is None else _ensure_utc(v)


class HostingAssessment(BaseModel):
    """Heuristic hosting/CDN classification backed by transparent observations."""

    model_config = ConfigDict(extra="forbid")

    classification: HostingClassification
    supporting_observations: list[str] = Field(default_factory=list, max_length=32)
    source: str = Field(default="heuristic_passive_classifier", min_length=1, max_length=128)
    confidence_note: str = Field(default="heuristic_indicator_only", max_length=64)
    reasoning: str = Field(min_length=1, max_length=1024)
    assessed_at: datetime = Field(default_factory=utc_now)
    note: str = (
        "Using a cloud provider, CDN, or shared hosting service does NOT indicate malicious intent."
    )

    @field_validator("assessed_at")
    @classmethod
    def _val_ts(cls, v: datetime) -> datetime:
        return _ensure_utc(v)


class InfrastructureFinding(BaseModel):
    """Structured finding aligned with 05_API_CONTRACT.md (category='infrastructure')."""

    model_config = ConfigDict(extra="forbid")

    finding_id: UUID = Field(default_factory=uuid4)
    investigation_id: UUID
    category: Literal["infrastructure"] = "infrastructure"
    criterion_code: str = Field(min_length=1, max_length=64)
    title: str = Field(min_length=1, max_length=256)
    status: FindingStatus
    not_assessable_reason: str | None = Field(default=None, max_length=128)
    severity_hint: Literal["low", "medium", "high", "critical", "unknown"] = "unknown"
    evidence_ids: list[UUID] = Field(default_factory=list)
    details: dict[str, Any] = Field(default_factory=dict)


class InfrastructureCoverage(BaseModel):
    """Coverage summary across passive infrastructure collectors."""

    model_config = ConfigDict(extra="forbid")

    collectors_run: int = Field(ge=0, default=0)
    collectors_succeeded: int = Field(ge=0, default=0)
    collectors_failed: int = Field(ge=0, default=0)
    collectors_unavailable: int = Field(ge=0, default=0)
    coverage_percentage: float = Field(ge=0.0, le=100.0, default=0.0)
    unavailable_collectors: list[str] = Field(default_factory=list)


class InfrastructureResult(BaseModel):
    """Unified output produced by InfrastructureInvestigationService."""

    model_config = ConfigDict(extra="forbid")

    investigation_id: UUID
    target_hostname: str
    target_url: str | None = None
    overall_status: CollectorStatus
    dns_records: list[DnsRecordItem] = Field(default_factory=list)
    ip_records: list[IpIntelligenceRecord] = Field(default_factory=list)
    asn_records: list[AsnRecord] = Field(default_factory=list)
    rdap_records: list[RdapRecord] = Field(default_factory=list)
    tls_certificate: TlsCertificateRecord | None = None
    hosting_assessment: HostingAssessment | None = None
    findings: list[InfrastructureFinding] = Field(default_factory=list)
    evidence_ids: list[UUID] = Field(default_factory=list)
    coverage: InfrastructureCoverage = Field(default_factory=InfrastructureCoverage)
    errors: list[str] = Field(default_factory=list)
    limitations: list[str] = Field(default_factory=list)
    collected_at: datetime = Field(default_factory=utc_now)

    @field_validator("collected_at")
    @classmethod
    def _val_ts(cls, v: datetime) -> datetime:
        return _ensure_utc(v)
