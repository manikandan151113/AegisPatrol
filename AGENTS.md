# AGENTS.md — AegisPatrol Engineering Instructions

## 1. Project Architecture
**AegisPatrol** is an evidence-linked, local-first agentic AI cyber patrolling platform for NCRP-driven workflows.
Canonical specifications live in `project-context/` (`01` through `13`). Always inspect `project-context/05_API_CONTRACT.md` and `project-context/06_DATABASE_SCHEMA.md` before designing or changing data models.

## 2. Module Ownership & Boundaries
- **Person A (`feature/intelligence-engine`):** `backend/intelligence/`, `backend/database/`, `backend/api/complaints.py`, `backend/api/intelligence.py`, `backend/api/risk.py`, canonical `backend/schemas/` (with Person B).
- **Person B (`feature/investigation-engine`):** `backend/investigation/`, `backend/evidence/`, investigation-specific tests (`tests/unit/`, `tests/security/`), and synthetic investigation fixtures (`tests/fixtures/`, `data/fixtures/`).
- **Person C (`integration/mainline`):** `frontend/`, `backend/orchestration/`, `tests/integration/`, `docs/`, `scripts/`.

Do **not** modify Person A or Person C modules, shared `backend/schemas/`, or `project-context/` contracts without explicit coordination and approval.

## 3. Coding Standards
- **Python 3.11+**, modular single-responsibility files, shallow nesting, early returns.
- **Type Hints:** Mandatory on all public functions, methods, and Pydantic models.
- **Data Validation:** Use Pydantic v2 models aligned with `05_API_CONTRACT.md`. Use UUIDv4 identifiers and ISO-8601 UTC timestamps.
- **Error Handling:** Use explicit, structured domain exceptions; never swallow exceptions silently or return fake success responses.
- **Logging:** Use structured logging (`logging` / JSON-friendly fields). Never log secrets, `.env` values, raw PII, or NCRP victim details.

## 4. Security-First Development
- Follow `.agents/rules/person-b-security.md` and `project-context/07_SECURITY_REQUIREMENTS.md` at all times.
- Passive-only inspection; enforce SSRF, private-IP, loopback, link-local, metadata-endpoint, scheme, redirect, and timeout guardrails.
- Never fabricate technical observations, DNS/TLS/WHOIS values, or evidence hashes. Unknown or blocked items must be reported as `NOT_ASSESSABLE` with an explicit reason.

## 5. Testing & Quality Requirements
- Write `pytest` unit, security, and local-mock-server tests for all new modules.
- Use **only** synthetic data and local controlled test servers — never test against live suspicious websites or real NCRP complaints.
- Distinguish clearly between `Implemented`, `Tested`, `Verified`, `Not tested`, `Blocked`, and `Deferred`.

## 6. Git & Documentation Discipline
- Work strictly on `feature/investigation-engine`; never commit directly to `main`.
- Never force-push, rewrite history, or push/merge without explicit user approval.
- Keep `docs/development/` and `docs/reports/` updated at each phase boundary.
