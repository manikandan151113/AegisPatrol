# 05 — API Contract

## Purpose
Defines the shared HTTP API contract between backend modules (Person A, Person B), orchestration (Person C), and the frontend client.

## Ownership
- `backend/api/complaints.py` — Person A
- `backend/api/intelligence.py` — Person A
- `backend/api/risk.py` — Person A
- Investigation/evidence endpoints — coordinate with Person B and Person C
- `backend/schemas/` — shared request/response models (Person A + Person B)

## Contract Documentation Template
For each endpoint, document:
- HTTP method and path
- Request schema and validation rules
- Success response schema (2xx)
- Error response schema (4xx / 5xx)
- Owning module and linked evidence fields

## Status
Initialized specification placeholder — no endpoints are implemented yet. Agree on contracts before coding.
