import io
import json
from typing import Dict, Any, List, Optional, Tuple
import pandas as pd
from sqlalchemy.orm import Session
from backend.database.repositories import ComplaintRepository, AuditLogRepository
from backend.database.models import utc_now_iso

# Configurable mapping for varying NCRP CSV/XLSX column headers
DEFAULT_COLUMN_MAPPING: Dict[str, List[str]] = {
    "external_reference_id": [
        "complaint_id", "acknowledgement_no", "ack_no", "reference_id",
        "ncrp_id", "external_reference_id", "complaint number", "acknowledgement number"
    ],
    "incident_summary": [
        "crime_additional_information", "additional_information", "incident_summary",
        "description", "complaint_details", "narrative", "remarks", "crime additional info"
    ],
    "suspect_details": [
        "suspect_details", "suspect_detail", "suspect_info", "accused_details",
        "suspect mobile", "suspect bank", "suspect upi", "suspect url"
    ],
    "reported_at": [
        "reported_at", "incident_date", "complaint_date", "date_of_reporting", "created_date"
    ],
}

class IngestionError(Exception):
    def __init__(self, code: str, message: str, details: Optional[List[Dict[str, str]]] = None):
        self.code = code
        self.message = message
        self.details = details or []
        super().__init__(message)

class ComplaintIngestor:
    def __init__(self, db: Session, column_mapping: Optional[Dict[str, List[str]]] = None):
        self.db = db
        self.repo = ComplaintRepository(db)
        self.audit = AuditLogRepository(db)
        self.column_mapping = column_mapping or DEFAULT_COLUMN_MAPPING

    def _resolve_columns(self, df_columns: List[str]) -> Tuple[Dict[str, str], List[str]]:
        """Maps actual file columns to standard internal keys and reports missing required fields."""
        normalized_headers = {col.strip().lower(): col for col in df_columns}
        resolved: Dict[str, str] = {}
        missing_warnings: List[str] = []

        for standard_key, aliases in self.column_mapping.items():
            matched_col = None
            for alias in aliases:
                if alias.lower() in normalized_headers:
                    matched_col = normalized_headers[alias.lower()]
                    break
            if matched_col:
                resolved[standard_key] = matched_col
            else:
                if standard_key in ("external_reference_id", "incident_summary"):
                    missing_warnings.append(f"Missing expected column for '{standard_key}'")

        return resolved, missing_warnings

    def ingest_file(self, filename: str, file_bytes: bytes) -> Dict[str, Any]:
        if not file_bytes:
            raise IngestionError("INVALID_FILE_FORMAT", "Uploaded file is empty.")

        lower_name = filename.lower()
        try:
            if lower_name.endswith(".csv"):
                df = pd.read_csv(io.BytesIO(file_bytes), dtype=str).fillna("")
            elif lower_name.endswith((".xlsx", ".xls")):
                df = pd.read_excel(io.BytesIO(file_bytes), dtype=str).fillna("")
            else:
                raise IngestionError(
                    "INVALID_FILE_FORMAT",
                    f"Unsupported file format for '{filename}'. Only CSV and XLSX are supported.",
                )
        except IngestionError:
            raise
        except Exception as exc:
            raise IngestionError("INVALID_FILE_FORMAT", f"Failed to parse file: {str(exc)}")

        if df.empty:
            raise IngestionError("INVALID_FILE_FORMAT", "Uploaded file contains no rows.")

        col_map, missing_warnings = self._resolve_columns(list(df.columns))

        if "incident_summary" not in col_map and "suspect_details" not in col_map:
            raise IngestionError(
                "VALIDATION_ERROR",
                "File lacks any recognizable complaint narrative or suspect detail columns.",
                details=[{"field": "columns", "reason": ", ".join(missing_warnings)}],
            )

        stored_ids: List[str] = []
        duplicate_count = 0
        last_ext_ref: Optional[str] = None

        for _, row in df.iterrows():
            raw_row = {str(k): str(v).strip() for k, v in row.to_dict().items()}
            ext_ref = raw_row.get(col_map.get("external_reference_id", ""), "").strip() or None
            summary_part = raw_row.get(col_map.get("incident_summary", ""), "").strip()
            suspect_part = raw_row.get(col_map.get("suspect_details", ""), "").strip()
            reported_at = raw_row.get(col_map.get("reported_at", ""), "").strip() or None

            combined_summary = summary_part
            if suspect_part:
                combined_summary = f"{summary_part}\nSuspect Details: {suspect_part}".strip()
            if not combined_summary:
                combined_summary = "No narrative text provided."

            if ext_ref:
                existing = self.repo.get_by_external_ref(ext_ref)
                if existing:
                    duplicate_count += 1
                    continue

            record = self.repo.create_complaint(
                external_reference_id=ext_ref,
                source_type="manual_upload",
                incident_summary=combined_summary,
                raw_payload=raw_row,
                reported_at=reported_at,
            )
            stored_ids.append(record.id)
            last_ext_ref = ext_ref

        self.audit.log_event(
            actor_type="system",
            actor_id="ingestion_module",
            action="COMPLAINT_FILE_UPLOADED",
            entity_type="complaints",
            entity_id=stored_ids[0] if stored_ids else None,
            details={
                "source_filename": filename,
                "stored_count": len(stored_ids),
                "duplicate_count": duplicate_count,
            },
        )

        status = "STORED" if stored_ids else "DUPLICATE_SKIPPED"
        return {
            "complaint_id": stored_ids[0] if stored_ids else "",
            "external_reference_id": last_ext_ref,
            "ingestion_status": status,
            "record_count": len(stored_ids),
            "duplicate_count": duplicate_count,
            "missing_fields_warnings": missing_warnings,
            "created_at": utc_now_iso(),
        }

    def ingest_json_payload(
        self,
        external_reference_id: Optional[str],
        incident_summary: str,
        reported_at: Optional[str],
        raw_fields: Dict[str, Any],
    ) -> Dict[str, Any]:
        if external_reference_id:
            existing = self.repo.get_by_external_ref(external_reference_id)
            if existing:
                return {
                    "complaint_id": existing.id,
                    "external_reference_id": existing.external_reference_id,
                    "ingestion_status": "DUPLICATE_SKIPPED",
                    "record_count": 0,
                    "duplicate_count": 1,
                    "missing_fields_warnings": [],
                    "created_at": existing.ingested_at,
                }

        record = self.repo.create_complaint(
            external_reference_id=external_reference_id,
            source_type="manual_upload",
            incident_summary=incident_summary,
            raw_payload=raw_fields,
            reported_at=reported_at,
        )

        self.audit.log_event(
            actor_type="system",
            actor_id="ingestion_module",
            action="COMPLAINT_JSON_UPLOADED",
            entity_type="complaints",
            entity_id=record.id,
            details={"stored_count": 1},
        )

        return {
            "complaint_id": record.id,
            "external_reference_id": record.external_reference_id,
            "ingestion_status": "STORED",
            "record_count": 1,
            "duplicate_count": 0,
            "missing_fields_warnings": [],
            "created_at": record.ingested_at,
        }
