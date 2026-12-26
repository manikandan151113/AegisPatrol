import json
from typing import Optional, List
from fastapi import APIRouter, Depends, UploadFile, File, Form, HTTPException
from sqlalchemy.orm import Session
from backend.database.connection import get_db
from backend.database.repositories import ComplaintRepository
from backend.intelligence.ingestion import ComplaintIngestor, IngestionError
from backend.schemas.complaint import ComplaintUploadResponse, ComplaintDetailResponse

router = APIRouter(tags=["Complaints"])

@router.post("/complaints/upload", response_model=ComplaintUploadResponse, status_code=201)
async def upload_complaint(
    file: Optional[UploadFile] = File(None),
    external_reference_id: Optional[str] = Form(None),
    incident_summary: Optional[str] = Form(None),
    reported_at: Optional[str] = Form(None),
    db: Session = Depends(get_db),
):
    ingestor = ComplaintIngestor(db)
    try:
        if file is not None:
            content = await file.read()
            result = ingestor.ingest_file(file.filename or "upload.csv", content)
            return ComplaintUploadResponse(**result)
        elif incident_summary:
            result = ingestor.ingest_json_payload(
                external_reference_id=external_reference_id,
                incident_summary=incident_summary,
                reported_at=reported_at,
                raw_fields={"incident_summary": incident_summary},
            )
            return ComplaintUploadResponse(**result)
        else:
            raise HTTPException(
                status_code=400,
                detail={"code": "INVALID_FILE_FORMAT", "message": "Provide either a CSV/XLSX file or incident_summary."},
            )
    except IngestionError as exc:
        status_code = 400 if exc.code == "INVALID_FILE_FORMAT" else 422
        raise HTTPException(
            status_code=status_code,
            detail={"code": exc.code, "message": exc.message, "details": exc.details},
        )

@router.get("/complaints", response_model=List[ComplaintDetailResponse])
def list_complaints(skip: int = 0, limit: int = 50, db: Session = Depends(get_db)):
    repo = ComplaintRepository(db)
    rows = repo.list_complaints(skip=skip, limit=limit)
    return [
        ComplaintDetailResponse(
            complaint_id=r.id,
            external_reference_id=r.external_reference_id,
            source_type=r.source_type,
            incident_summary=r.incident_summary,
            raw_payload=json.loads(r.raw_payload_json or "{}"),
            reported_at=r.reported_at,
            ingested_at=r.ingested_at,
        )
        for r in rows
    ]

@router.get("/complaints/{complaint_id}", response_model=ComplaintDetailResponse)
def get_complaint(complaint_id: str, db: Session = Depends(get_db)):
    repo = ComplaintRepository(db)
    row = repo.get_by_id(complaint_id)
    if not row:
        raise HTTPException(
            status_code=404,
            detail={"code": "NOT_FOUND", "message": f"Complaint '{complaint_id}' not found."},
        )
    return ComplaintDetailResponse(
        complaint_id=row.id,
        external_reference_id=row.external_reference_id,
        source_type=row.source_type,
        incident_summary=row.incident_summary,
        raw_payload=json.loads(row.raw_payload_json or "{}"),
        reported_at=row.reported_at,
        ingested_at=row.ingested_at,
    )
