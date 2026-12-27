import json
from typing import List, Dict, Any, Sequence
from sqlalchemy.orm import Session
from backend.database.models import Indicator, Complaint, DomainRecord, generate_uuid, utc_now_iso
from backend.database.repositories import AuditLogRepository
from backend.intelligence.extraction import DeterministicExtractor
from backend.intelligence.normalization import detect_lookalike_domains, domain_variation_type

class IndicatorPipeline:
    def __init__(self, db: Session):
        self.db = db
        self.extractor = DeterministicExtractor()
        self.audit = AuditLogRepository(db)

    def deduplicate_in_memory(self, raw_indicators: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        seen_hashes = set()
        unique_items: List[Dict[str, Any]] = []
        for item in raw_indicators:
            h = item["dedup_hash"]
            if h not in seen_hashes:
                seen_hashes.add(h)
                unique_items.append(item)
        return unique_items

    def extract_and_store_for_complaint(
        self, complaint: Complaint, suggested: Sequence[Dict[str, Any]] = ()
    ) -> Dict[str, Any]:
        """`suggested` items (from the local model) are added last, so a rule-based match always wins."""
        raw_extracted: List[Dict[str, Any]] = []

        # Extract from incident_summary
        raw_extracted.extend(
            self.extractor.extract_from_text(
                complaint.incident_summary, complaint.id, source_field="incident_summary"
            )
        )

        # Also scan structured raw_payload_json fields for any extra indicators
        try:
            payload = json.loads(complaint.raw_payload_json or "{}")
            if isinstance(payload, dict):
                for field_name, field_val in payload.items():
                    if field_val and isinstance(field_val, str):
                        raw_extracted.extend(
                            self.extractor.extract_from_text(
                                field_val, complaint.id, source_field=field_name
                            )
                        )
        except json.JSONDecodeError:
            pass

        raw_extracted.extend(suggested)
        unique_items = self.deduplicate_in_memory(raw_extracted)

        existing_domains = [
            d.domain_name for d in self.db.query(DomainRecord).all()
        ]

        stored_records: List[Indicator] = []
        for item in unique_items:
            # Skip if already stored for this complaint
            already_exists = (
                self.db.query(Indicator)
                .filter(
                    Indicator.complaint_id == complaint.id,
                    Indicator.dedup_hash == item["dedup_hash"],
                )
                .first()
            )
            if already_exists:
                stored_records.append(already_exists)
                continue

            metadata = dict(item.get("metadata", {}))

            # Check for look-alike domains and record similarity leads safely
            if item["indicator_type"] in ("domain", "subdomain"):
                leads = detect_lookalike_domains(item["normalized_value"], existing_domains)
                if leads:
                    metadata["similarity_leads"] = [
                        {"domain": dom, "similarity": score, "match_type": "similarity_lead",
                         "variation": domain_variation_type(item["normalized_value"], dom)}
                        for dom, score in leads
                    ]

                # Register domain in domains table if new
                dom_row = (
                    self.db.query(DomainRecord)
                    .filter(DomainRecord.domain_name == item["normalized_value"])
                    .first()
                )
                if not dom_row:
                    parts = item["normalized_value"].split(".")
                    root_dom = ".".join(parts[-2:]) if len(parts) >= 2 else item["normalized_value"]
                    self.db.add(
                        DomainRecord(
                            id=generate_uuid(),
                            domain_name=item["normalized_value"],
                            root_domain=root_dom,
                            status="UNKNOWN_NEW",
                            source="complaint_extraction",
                            first_seen_at=utc_now_iso(),
                            last_seen_at=utc_now_iso(),
                        )
                    )
                    existing_domains.append(item["normalized_value"])

            ind_row = Indicator(
                id=generate_uuid(),
                complaint_id=complaint.id,
                indicator_type=item["indicator_type"],
                raw_value=item["raw_value"],
                normalized_value=item["normalized_value"],
                dedup_hash=item["dedup_hash"],
                extraction_source=item["extraction_source"],
                extraction_confidence=item["extraction_confidence"],
                metadata_json=json.dumps(metadata, ensure_ascii=False),
                first_seen_at=utc_now_iso(),
            )
            self.db.add(ind_row)
            stored_records.append(ind_row)

        self.db.commit()
        for r in stored_records:
            self.db.refresh(r)

        self.audit.log_event(
            actor_type="system",
            actor_id="extraction_module",
            action="INDICATORS_EXTRACTED",
            entity_type="complaints",
            entity_id=complaint.id,
            details={
                "raw_count": len(raw_extracted),
                "deduplicated_count": len(stored_records),
            },
        )

        return {
            "complaint_id": complaint.id,
            "extracted_count": len(raw_extracted),
            "deduplicated_count": len(stored_records),
            "indicators": stored_records,
        }
