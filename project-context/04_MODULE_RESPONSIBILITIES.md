# 04 — Module Responsibilities

## Team Ownership Matrix

| Team Member | Role | Branch | Owned Paths |
| --- | --- | --- | --- |
| **Person A** | Core Intelligence Backend Developer | `feature/intelligence-engine` | `backend/intelligence/`, `backend/database/`, `backend/api/complaints.py`, `backend/api/intelligence.py`, `backend/api/risk.py`, canonical `backend/schemas/` (in agreement with Person B), relevant backend unit tests |
| **Person B** | Website Investigation & Evidence Developer | `feature/investigation-engine` | `backend/investigation/`, `backend/evidence/`, investigation-specific tests, investigation-related fixtures |
| **Person C** | Integration Architect, Frontend & QA Developer | `integration/mainline` | `frontend/`, `backend/orchestration/`, `tests/integration/`, `docs/`, `scripts/` |

## Coordination Rules
- **Canonical Schemas (`backend/schemas/`):** Person A maintains canonical Pydantic definitions; Person B coordinates on investigation, finding, and evidence models; Person C consumes them in orchestration and frontend types.
- **Shared Docs & CI:** `project-context/`, `.github/`, `.gitignore`, `.env.example`, `README.md`, and `CONTRIBUTING.md` must not be modified unilaterally without team coordination.
- **No Cross-Module Duplication:** Orchestration (`backend/orchestration/`) calls module interfaces rather than re-implementing intelligence or investigation logic.
