# 03 — System Architecture

## High-Level Layers
1. **Intelligence & Persistence (Person A)**
   - `backend/intelligence/` — complaint parsing, entity extraction, risk scoring
   - `backend/database/` — local SQLite storage and data access layer
   - `backend/api/complaints.py`, `backend/api/intelligence.py`, `backend/api/risk.py`
2. **Investigation & Evidence (Person B)**
   - `backend/investigation/` — safe website inspection and payment indicator extraction
   - `backend/evidence/` — artifact capture, integrity hashing, and local evidence storage
3. **Orchestration, Frontend & QA (Person C)**
   - `backend/orchestration/` — end-to-end pipeline coordination across modules
   - `frontend/` — analyst UI (React/TypeScript)
   - `tests/integration/`, `docs/`, `scripts/`

## Data Flow (High-Level)
Complaint Input → Intelligence Analysis → Safe Website Investigation → Evidence Capture & Hashing → Risk Scoring → Orchestrated API Response → Analyst Dashboard

## Status
Initialized specification placeholder — add sequence diagrams, module boundaries, and runtime configuration details in `docs/architecture/` and update this spec once finalized.
