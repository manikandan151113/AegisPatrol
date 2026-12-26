# 02 — Common Engineering Context

## Purpose
Shared engineering standards for Person A, Person B, and Person C across AegisPatrol.

## Planned Stack
- **Backend:** Python 3.11+, FastAPI, Pydantic v2
- **Database:** SQLite (local-first; schema in `06_DATABASE_SCHEMA.md`)
- **Frontend:** React, TypeScript, Vite
- **Testing:** `pytest` (backend), Node/Vite typecheck & build (frontend)

## Shared Conventions
- **UUIDs everywhere:** All primary keys and API resource IDs use UUIDv4 strings.
- **Timestamps:** Store and return ISO-8601 UTC timestamps.
- **Config:** Load all settings from `.env` (documented in `.env.example`); never hardcode secrets or machine-specific paths.
- **No silent assumptions:** Mark missing official NCRP or payment-red-flag definitions as `TBD` rather than fabricating values.
- **Schema coordination:** Any change to `backend/schemas/` requires agreement between Person A and Person B (and notification to Person C if API/UI payloads change).
