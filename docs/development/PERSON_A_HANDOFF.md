# AegisPatrol — Person A (Core Intelligence Engine) Final Handoff

## 1. Files Created and Modified
- **Database Layer (`backend/database/`):**
  - `backend/database/__init__.py`
  - `backend/database/connection.py`: SQLite engine setup (`PRAGMA foreign_keys=ON`), session management, and schema initialization.
  - `backend/database/models.py`: SQLAlchemy ORM models (`complaints`, `indicators`, `investigations`, `findings`, `evidence`, `risk_assessments`, `officer_reviews`, `audit_logs`, `domains`, `relationships`, `historical_matches`, `reports`) adhering to UUIDv4 primary keys and ISO-8601 UTC timestamps.
  - `backend/database/repositories.py`: Persistence helpers (`ComplaintRepository`) and PII-safe append-only `AuditLogRepository`.
- **Core Intelligence Engine (`backend/intelligence/`):**
  - `backend/intelligence/__init__.py`
  - `backend/intelligence/ingestion.py` (Module A): CSV, XLSX, and JSON complaint ingestion with configurable NCRP column mapping, missing-column reporting, and duplicate complaint detection.
  - `backend/intelligence/extraction.py` (Module B): Deterministic regex extraction for URLs, domains, subdomains, IPv4 addresses, emails, Indian UPI handles, phone numbers, Instagram, Facebook, Telegram, and WhatsApp identifiers with full provenance metadata.
  - `backend/intelligence/normalization.py` (Module C): Defanging, URL canonicalization, domain/phone/UPI normalization preserving raw values, SHA-256 deduplication hashing, and look-alike domain similarity leads (`SequenceMatcher`).
  - `backend/intelligence/deduplication.py` (Module C): In-memory and database-level deduplication pipeline.
  - `backend/intelligence/correlation.py` (Module D): Exact historical indicator matching across complaints/investigations, domain status lookup, and optional NetworkX relationship graph builder.
  - `backend/intelligence/classification.py` (Module D): Priority-based status classifier (`BLACKLISTED`, `PREVIOUSLY_ACTIONED`, `UNDER_MONITORING`, `WHITELISTED`, `UNKNOWN_NEW`).
  - `backend/intelligence/risk_engine.py` (Module E): Deterministic `calculate_website_risk()` and `calculate_payment_risk()` excluding `NOT_ASSESSABLE` criteria from denominators and separating `model_confidence`.
- **Pydantic Schemas (`backend/schemas/`):**
  - `backend/schemas/__init__.py`, `complaint.py`, `indicator.py`, `risk.py`, `investigation.py`
- **FastAPI Routers & Application (`backend/api/`, `backend/main.py`):**
  - `backend/api/__init__.py`, `complaints.py`, `intelligence.py`, `risk.py`
  - `backend/main.py`: FastAPI application with standard error response envelope (`05_API_CONTRACT.md`).
- **Automated Tests (`tests/`):**
  - `tests/test_intelligence_engine.py`: End-to-end unit and API tests using synthetic datasets.

## 2. API Endpoints Implemented
Mounted under both `/api/v1` (Contract) and `/api`:
- `POST /api/v1/complaints/upload` (201 Created) — Upload CSV/XLSX batch or complaint payload.
- `GET /api/v1/complaints` (200 OK) — List ingested complaints.
- `GET /api/v1/complaints/{complaint_id}` (200 OK) — Retrieve complaint details and raw payload.
- `POST /api/v1/intelligence/extract` (200 OK) — Extract, normalize, and deduplicate indicators from a complaint.
- `GET /api/v1/intelligence/correlate/{indicator_id}` & `GET /api/intelligence/{indicator_id}` (200 OK) — Retrieve historical matches, linked complaints, classification status, and provenance.
- `POST /api/v1/risk/score/{investigation_id}` & `GET /api/risk/{investigation_id}` (200 OK) — Compute and retrieve website and payment risk assessments.
- `GET /api/v1/health` (200 OK) — Service health check.

## 3. Request & Response Schemas
- **Ingestion:** `ComplaintUploadPayload`, `ComplaintUploadResponse`, `ComplaintDetailResponse` (`backend/schemas/complaint.py`)
- **Intelligence & Correlation:** `ExtractRequest`, `NormalizedIndicatorResponse`, `ExtractResponse`, `CorrelationResponse` (`backend/schemas/indicator.py`)
- **Risk Scoring:** `RiskScoreRequest`, `CategoryRiskDetail`, `RiskAssessmentResponse` (`backend/schemas/risk.py`)
- **Investigation Contract:** `InvestigationRequest`, `InvestigationOptions`, `InvestigationResponse` (`backend/schemas/investigation.py`)

## 4. Database Schema
- SQLite database (`data/aegispatrol.db`, gitignored) initialized via `init_db()`.
- 12 tables with UUIDv4 `TEXT` PKs/FKs and ISO-8601 UTC timestamps: `complaints`, `indicators` (unique `(complaint_id, dedup_hash)`), `investigations`, `findings` (unique `(investigation_id, category, criterion_code)`), `evidence`, `risk_assessments`, `officer_reviews`, `audit_logs`, `domains`, `relationships`, `historical_matches`, and `reports`.

## 5. Dependency List
- `fastapi`
- `uvicorn`
- `sqlalchemy`
- `pandas`
- `openpyxl`
- `pydantic`
- `python-multipart`
- `pytest`
- `httpx`
- `networkx`

## 6. Startup & Verification Instructions
1. Install dependencies:
   ```bash
   pip install fastapi uvicorn sqlalchemy pandas openpyxl pydantic python-multipart pytest httpx networkx
   ```
2. Start the FastAPI server:
   ```bash
   uvicorn backend.main:app --reload
   ```
3. Access interactive API documentation: `http://127.0.0`
4. Run automated test suite:
   ```bash
   python -m pytest -v
   ```

## 7. Test Results (Execution Evidence)
- Command: `python -m pytest -v`
- Environment: Windows (`win32`), Python `3.8.0`, `pytest-8.3.5`
- Result: **8 passed in 5.89s (100% pass rate)**
  - `test_health_check` — PASSED
  - `test_csv_upload_and_duplicate_detection` — PASSED
  - `test_xlsx_upload` — PASSED
  - `test_invalid_file_and_missing_columns` — PASSED
  - `test_extraction_deduplication_and_historical_correlation` — PASSED
  - `test_domain_normalization_and_lookalikes` — PASSED
  - `test_risk_engine_excludes_not_assessable` — PASSED
  - `test_risk_scoring_api_endpoint` — PASSED

## 8. Known Limitations
- **Payment Red-Flag Definitions:** Official 16 payment red-flag rules were marked `TBD` in `project-context/`; a configurable placeholder catalogue (`TBD_PAY_01` through `TBD_PAY_16`) is implemented in `backend/intelligence/risk_engine.py` and clearly flagged in assessment breakdowns.
- **Local LLM Hook:** Deterministic regex extraction is enabled by default; contextual LLM extraction is architecturally supported via `extraction_source` without permitting ungrounded identifier creation.

## 9. Git Branch and Commit Hash
- **Branch:** `feature/intelligence-engine`
- **Commit Hash:** `00565a6`

## 10. Instructions for Person C (Integration) & Person B (Investigation)
1. **Router Integration:** Mount `complaints.router`, `intelligence.router`, and `risk.router` from `backend/api/` into the main orchestration app, or extend `backend/main.py`.
2. **Shared Database & ORM:** Use `get_db` from `backend.database.connection` and ORM models from `backend.database.models` so Person B's `Investigation`, `Finding`, and `Evidence` rows write directly to `data/aegispatrol.db`.
3. **Workflow Handshake:**
   - Person C/UI uploads complaint via `POST /api/v1/complaints/upload` -> receives `complaint_id`.
   - Person C triggers `POST /api/v1/intelligence/extract` -> receives `indicator_id` and `normalized_value`.
   - Person B executes passive investigation for `indicator_id`, stores `Finding` rows (`PRESENT` / `ABSENT` / `NOT_ASSESSABLE`), and marks `Investigation.status = "COMPLETED"`.
   - Person C calls `POST /api/v1/risk/score/{investigation_id}` to generate deterministic website and payment risk scores.
