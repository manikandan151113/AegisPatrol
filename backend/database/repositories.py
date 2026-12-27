import json
from typing import Optional, List, Dict, Any
from sqlalchemy.orm import Session
from backend.database.models import Complaint, AuditLog, generate_uuid, utc_now_iso

class ComplaintRepository:
    def __init__(self, db: Session):
        self.db = db

    def get_by_external_ref(self, external_reference_id: str) -> Optional[Complaint]:
        if not external_reference_id:
            return None
        return (
            self.db.query(Complaint)
            .filter(Complaint.external_reference_id == external_reference_id)
            .first()
        )

    def get_by_id(self, complaint_id: str) -> Optional[Complaint]:
        return self.db.query(Complaint).filter(Complaint.id == complaint_id).first()

    def list_complaints(self, skip: int = 0, limit: int = 100) -> List[Complaint]:
        return (
            self.db.query(Complaint)
            .order_by(Complaint.ingested_at.desc())
            .offset(skip)
            .limit(limit)
            .all()
        )

    def create_complaint(
        self,
        external_reference_id: Optional[str],
        source_type: str,
        incident_summary: str,
        raw_payload: Dict[str, Any],
        reported_at: Optional[str] = None,
    ) -> Complaint:
        complaint = Complaint(
            id=generate_uuid(),
            external_reference_id=external_reference_id,
            source_type=source_type,
            incident_summary=incident_summary,
            raw_payload_json=json.dumps(raw_payload, ensure_ascii=False, default=str),
            reported_at=reported_at,
            ingested_at=utc_now_iso(),
        )
        self.db.add(complaint)
        self.db.commit()
        self.db.refresh(complaint)
        return complaint

class AuditLogRepository:
    def __init__(self, db: Session):
        self.db = db

    def log_event(
        self,
        actor_type: str,
        actor_id: str,
        action: str,
        entity_type: Optional[str] = None,
        entity_id: Optional[str] = None,
        details: Optional[Dict[str, Any]] = None,
    ) -> AuditLog:
        entry = AuditLog(
            id=generate_uuid(),
            actor_type=actor_type,
            actor_id=actor_id,
            action=action,
            entity_type=entity_type,
            entity_id=entity_id,
            details_json=json.dumps(details, ensure_ascii=False, default=str) if details else None,
            created_at=utc_now_iso(),
        )
        self.db.add(entry)
        self.db.commit()
        return entry
