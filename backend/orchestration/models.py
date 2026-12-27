"""Extra tables for officer classification, intelligence lists, monitoring and infrastructure.

They only add to Person A's schema: no existing table changes, so existing databases keep working.
"""

from sqlalchemy import Column, ForeignKey, Index, Integer, String, Text, UniqueConstraint

from backend.database.connection import Base
from backend.database.models import generate_uuid, utc_now_iso


class ClassificationReview(Base):
    """An officer's verdict on the suggested website type. Append-only; the newest one counts."""

    __tablename__ = "classification_reviews"

    id = Column(String(36), primary_key=True, default=generate_uuid)
    investigation_id = Column(String(36), ForeignKey("investigations.id", ondelete="CASCADE"), nullable=False)
    reviewer_id = Column(Text, nullable=False)
    action = Column(Text, nullable=False)  # ACCEPT, REJECT, MODIFY, FURTHER_EXAMINATION, BENIGN
    ai_category = Column(Text, nullable=True)
    final_category = Column(Text, nullable=True)
    remarks = Column(Text, nullable=False)
    evidence_ids_json = Column(Text, nullable=False, default="[]")
    flag_verdicts_json = Column(Text, nullable=False, default="{}")  # criterion code -> CONFIRMED or REJECTED
    reviewed_at = Column(Text, nullable=False, default=utc_now_iso)

    __table_args__ = (Index("idx_class_reviews_inv", "investigation_id"),)


class IntelEntry(Base):
    """One domain in one authorised intelligence source."""

    __tablename__ = "intel_entries"

    id = Column(String(36), primary_key=True, default=generate_uuid)
    domain = Column(Text, nullable=False)
    list_type = Column(Text, nullable=False)  # BLACKLISTED, SUSPECTED, UNDER_MONITORING, PREVIOUSLY_ACTIONED, WHITELISTED
    source = Column(Text, nullable=False)
    reason = Column(Text, nullable=True)
    reliability = Column(Text, nullable=False, default="UNKNOWN")  # HIGH, MEDIUM, LOW, UNKNOWN
    listed_at = Column(Text, nullable=True)
    imported_at = Column(Text, nullable=False, default=utc_now_iso)
    imported_by = Column(Text, nullable=False)

    __table_args__ = (
        UniqueConstraint("domain", "source", "list_type", name="uq_intel_domain_source_type"),
        Index("idx_intel_domain", "domain"),
    )


class SiteObservation(Base):
    """What one check saw, kept small so checks can be compared with each other."""

    __tablename__ = "site_observations"

    investigation_id = Column(
        String(36), ForeignKey("investigations.id", ondelete="CASCADE"), primary_key=True
    )
    domain = Column(Text, nullable=False)
    observed_at = Column(Text, nullable=False)
    data_json = Column(Text, nullable=False)

    __table_args__ = (Index("idx_observation_domain", "domain"),)


class MonitoredSite(Base):
    __tablename__ = "monitored_sites"

    id = Column(String(36), primary_key=True, default=generate_uuid)
    indicator_id = Column(String(36), ForeignKey("indicators.id", ondelete="CASCADE"), nullable=False)
    target_url = Column(Text, nullable=False, unique=True)
    interval_hours = Column(Integer, nullable=False, default=24)
    active = Column(Integer, nullable=False, default=1)
    added_by = Column(Text, nullable=False)
    added_at = Column(Text, nullable=False, default=utc_now_iso)
    last_investigation_id = Column(String(36), nullable=True)
    last_checked_at = Column(Text, nullable=True)
    last_error = Column(Text, nullable=True)
    next_check_at = Column(Text, nullable=False, default=utc_now_iso)


class MonitorAlert(Base):
    __tablename__ = "monitor_alerts"

    id = Column(String(36), primary_key=True, default=generate_uuid)
    site_id = Column(String(36), ForeignKey("monitored_sites.id", ondelete="CASCADE"), nullable=False)
    investigation_id = Column(String(36), nullable=True)
    change_type = Column(Text, nullable=False)
    old_value = Column(Text, nullable=True)
    new_value = Column(Text, nullable=True)
    created_at = Column(Text, nullable=False, default=utc_now_iso)
    acknowledged_by = Column(Text, nullable=True)
    acknowledged_at = Column(Text, nullable=True)

    __table_args__ = (Index("idx_alert_site", "site_id"),)
