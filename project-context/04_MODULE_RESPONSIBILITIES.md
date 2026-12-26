# 04 — Module Responsibilities

## Team Ownership Matrix

| Team Member | Role | Branch | Owned Paths |
| --- | --- | --- | --- |
| **Person A** | Core Intelligence Backend Developer | `feature/intelligence-engine` | `backend/intelligence/`, `backend/database/`, `backend/api/complaints.py`, `backend/api/intelligence.py`, `backend/api/risk.py`, `backend/schemas/` (shared, agreed with Person B), relevant backend tests |
| **Person B** | Website Investigation & Evidence Developer | `feature/investigation-engine` | `backend/investigation/`, `backend/evidence/`, investigation-specific tests, investigation-related fixtures |
| **Person C** | Integration Architect, Frontend & QA Developer | `integration/mainline` | `frontend/`, `backend/orchestration/`, `tests/integration/`, `docs/`, `scripts/` |

## Coordination Rules
- `backend/schemas/` is co-owned by Person A and Person B; coordinate contract changes before merging.
- Shared repository files (`project-context/`, `.github/`, `.gitignore`, `.env.example`, `README.md`, `CONTRIBUTING.md`) require team alignment before modification.
- Do not duplicate logic or create placeholder implementations inside another developer's owned directory.

## Status
Canonical ownership record initialized during repository setup.
