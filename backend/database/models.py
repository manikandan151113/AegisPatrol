import uuid
from datetime import datetime, timezone
from sqlalchemy import (
    Column,
    String,
    Text,
    Float,
    Integer,
    ForeignKey,
    Index,
    UniqueConstraint,
)
from sqlalchemy.orm import relationship
from backend.database.connection import Base


def generate_uuid() -> str:
    return str(uuid.uuid4())


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


class Complaint(Base):
    __tablename__ = "complaints"

    id = Column(String(36), primary_key=True, default=generate_uuid)
    external_reference_id = Column(Text, unique=True, nullable=True)
    source_type = Column(Text, nullable=False)  # synthetic, manual_upload, ncrp_export_tbd
    incident_summary = Column(Text, nullable=False)
    raw_payload_json = Column(Text, nullable=False)
    reported_at = Column(Text, nullable=True)
    ingested_at = Column(Text, nullable=False, default=utc_now_iso)

    indicators = relationship("Indicator", back_populates="complaint", cascade="all, delete-orphan")

    __table_args__ = (
        Index("idx_complaints_external_ref", "external_reference_id"),
        Index("idx_complaints_ingested_at", "ingested_at"),
    )


class Indicator(Base):
    __tablename__ = "indicators"

    id = Column(String(36), primary_key=True, default=generate_uuid)
    complaint_id = Column(String(36), ForeignKey("complaints.id", ondelete="CASCADE"), nullable=False)
    indicator_type = Column(Text, nullable=False)
    raw_value = Column(Text, nullable=False)
    normalized_value = Column(Text, nullable=False)
    dedup_hash = Column(Text, nullable=False)
    extraction_source = Column(Text, nullable=False)  # deterministic_parser or llm_assisted
    extraction_confidence = Column(Float, nullable=True)
    metadata_json = Column(Text, nullable=True)
    first_seen_at = Column(Text, nullable=False, default=utc_now_iso)

    complaint = relationship("Complaint", back_populates="indicators")
    investigations = relationship("Investigation", back_populates="indicator")
    historical_matches = relationship("HistoricalMatch", back_populates="indicator")

    __table_args__ = (
        UniqueConstraint("complaint_id", "dedup_hash", name="uq_indicators_complaint_dedup"),
        Index("idx_indicators_dedup_hash", "dedup_hash"),
        Index("idx_indicators_type_norm", "indicator_type", "normalized_value"),
    )


class Investigation(Base):
    __tablename__ = "investigations"

    id = Column(String(36), primary_key=True, default=generate_uuid)
    indicator_id = Column(String(36), ForeignKey("indicators.id", ondelete="CASCADE"), nullable=False)
    target_url = Column(Text, nullable=False)
    status = Column(Text, nullable=False, default="PENDING")  # PENDING, IN_PROGRESS, COMPLETED, FAILED, BLOCKED
    failure_reason = Column(Text, nullable=True)
    started_at = Column(Text, nullable=False, default=utc_now_iso)
    completed_at = Column(Text, nullable=True)

    indicator = relationship("Indicator", back_populates="investigations")
    findings = relationship("Finding", back_populates="investigation", cascade="all, delete-orphan")
    evidence_items = relationship("Evidence", back_populates="investigation", cascade="all, delete-orphan")
    risk_assessments = relationship("RiskAssessment", back_populates="investigation", cascade="all, delete-orphan")

    __table_args__ = (
        Index("idx_investigations_indicator", "indicator_id"),
        Index("idx_investigations_status", "status"),
    )


class Finding(Base):
    __tablename__ = "findings"

    id = Column(String(36), primary_key=True, default=generate_uuid)
    investigation_id = Column(String(36), ForeignKey("investigations.id", ondelete="CASCADE"), nullable=False)
    category = Column(Text, nullable=False)  # website, infrastructure, payment
    criterion_code = Column(Text, nullable=False)
    title = Column(Text, nullable=False)
    status = Column(Text, nullable=False)  # PRESENT, ABSENT, NOT_ASSESSABLE
    not_assessable_reason = Column(Text, nullable=True)
    severity_hint = Column(Text, nullable=True)  # low, medium, high, critical, unknown
    evidence_ids_json = Column(Text, nullable=False, default="[]")
    details_json = Column(Text, nullable=False, default="{}")
    created_at = Column(Text, nullable=False, default=utc_now_iso)

    investigation = relationship("Investigation", back_populates="findings")

    __table_args__ = (
        UniqueConstraint("investigation_id", "category", "criterion_code", name="uq_findings_inv_criterion"),
        Index("idx_findings_investigation", "investigation_id"),
        Index("idx_findings_category", "category"),
    )


class Evidence(Base):
    __tablename__ = "evidence"

    id = Column(String(36), primary_key=True, default=generate_uuid)
    investigation_id = Column(String(36), ForeignKey("investigations.id", ondelete="CASCADE"), nullable=False)
    artifact_type = Column(Text, nullable=False)
    storage_path = Column(Text, unique=True, nullable=False)
    sha256_hash = Column(Text, nullable=False)
    byte_size = Column(Integer, nullable=False)
    collection_method = Column(Text, nullable=False)
    verification_status = Column(Text, nullable=False, default="UNVERIFIED")
    collected_at = Column(Text, nullable=False, default=utc_now_iso)

    investigation = relationship("Investigation", back_populates="evidence_items")

    __table_args__ = (
        Index("idx_evidence_investigation", "investigation_id"),
        Index("idx_evidence_sha256", "sha256_hash"),
    )


class RiskAssessment(Base):
    __tablename__ = "risk_assessments"

    id = Column(String(36), primary_key=True, default=generate_uuid)
    investigation_id = Column(String(36), ForeignKey("investigations.id", ondelete="CASCADE"), nullable=False)
    website_score_pct = Column(Float, nullable=True)
    website_coverage_pct = Column(Float, nullable=False)
    website_risk_band = Column(Text, nullable=False)
    payment_score_pct = Column(Float, nullable=True)
    payment_coverage_pct = Column(Float, nullable=False)
    payment_risk_band = Column(Text, nullable=False)
    model_confidence = Column(Float, nullable=True)
    breakdown_json = Column(Text, nullable=False)
    scoring_version = Column(Text, nullable=False)
    assessed_at = Column(Text, nullable=False, default=utc_now_iso)

    investigation = relationship("Investigation", back_populates="risk_assessments")

    __table_args__ = (
        Index("idx_risk_investigation", "investigation_id"),
    )


class OfficerReview(Base):
    __tablename__ = "officer_reviews"

    id = Column(String(36), primary_key=True, default=generate_uuid)
    investigation_id = Column(String(36), ForeignKey("investigations.id", ondelete="CASCADE"), nullable=False)
    risk_assessment_id = Column(String(36), ForeignKey("risk_assessments.id", ondelete="CASCADE"), nullable=False)
    reviewer_id = Column(Text, nullable=False)
    decision = Column(Text, nullable=False)
    rationale = Column(Text, nullable=False)
    approved_official_action = Column(Integer, nullable=False, default=0)
    reviewed_at = Column(Text, nullable=False, default=utc_now_iso)

    __table_args__ = (
        Index("idx_reviews_investigation", "investigation_id"),
        Index("idx_reviews_reviewer", "reviewer_id"),
    )


class AuditLog(Base):
    __tablename__ = "audit_logs"

    id = Column(String(36), primary_key=True, default=generate_uuid)
    actor_type = Column(Text, nullable=False)  # system, officer, api
    actor_id = Column(Text, nullable=False)
    action = Column(Text, nullable=False)
    entity_type = Column(Text, nullable=True)
    entity_id = Column(Text, nullable=True)
    details_json = Column(Text, nullable=True)
    created_at = Column(Text, nullable=False, default=utc_now_iso)

    __table_args__ = (
        Index("idx_audit_entity", "entity_type", "entity_id"),
        Index("idx_audit_created_at", "created_at"),
    )


# Additional tables required by Person A Module D specification
class DomainRecord(Base):
    __tablename__ = "domains"

    id = Column(String(36), primary_key=True, default=generate_uuid)
    domain_name = Column(Text, unique=True, nullable=False)
    root_domain = Column(Text, nullable=False)
    status = Column(Text, nullable=False, default="UNKNOWN_NEW")  # BLACKLISTED, WHITELISTED, UNDER_MONITORING, PREVIOUSLY_ACTIONED, UNKNOWN_NEW
    source = Column(Text, nullable=True)
    first_seen_at = Column(Text, nullable=False, default=utc_now_iso)
    last_seen_at = Column(Text, nullable=False, default=utc_now_iso)


class RelationshipRecord(Base):
    __tablename__ = "relationships"

    id = Column(String(36), primary_key=True, default=generate_uuid)
    source_indicator_id = Column(String(36), ForeignKey("indicators.id", ondelete="CASCADE"), nullable=False)
    target_indicator_id = Column(String(36), ForeignKey("indicators.id", ondelete="CASCADE"), nullable=False)
    relationship_type = Column(Text, nullable=False)  # e.g., same_complaint, similarity_lead, shared_infrastructure
    confidence = Column(Float, nullable=True)
    notes = Column(Text, nullable=True)
    created_at = Column(Text, nullable=False, default=utc_now_iso)


class HistoricalMatch(Base):
    __tablename__ = "historical_matches"

    id = Column(String(36), primary_key=True, default=generate_uuid)
    indicator_id = Column(String(36), ForeignKey("indicators.id", ondelete="CASCADE"), nullable=False)
    matched_entity_type = Column(Text, nullable=False)  # complaint, blacklist, whitelist, watchlist
    matched_entity_id = Column(Text, nullable=True)
    match_status = Column(Text, nullable=False)  # BLACKLISTED, WHITELISTED, UNDER_MONITORING, PREVIOUSLY_ACTIONED, UNKNOWN_NEW
    source = Column(Text, nullable=False)
    matched_at = Column(Text, nullable=False, default=utc_now_iso)

    indicator = relationship("Indicator", back_populates="historical_matches")


class Report(Base):
    __tablename__ = "reports"

    id = Column(String(36), primary_key=True, default=generate_uuid)
    investigation_id = Column(String(36), ForeignKey("investigations.id", ondelete="CASCADE"), nullable=False)
    report_type = Column(Text, nullable=False)
    storage_path = Column(Text, nullable=False)
    generated_by = Column(Text, nullable=False)
    generated_at = Column(Text, nullable=False, default=utc_now_iso)
