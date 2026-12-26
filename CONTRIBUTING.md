# Contributing to AegisPatrol

Thank you for contributing to AegisPatrol. This document defines our team ownership model, Git workflow, and quality expectations for safe parallel development.

## Team Ownership

| Developer | Branch | Owned Paths |
| --- | --- | --- |
| **Person A** (Core Intelligence Backend) | `feature/intelligence-engine` | `backend/intelligence/`, `backend/database/`, `backend/api/complaints.py`, `backend/api/intelligence.py`, `backend/api/risk.py`, `backend/schemas/` (in agreement with Person B), relevant backend tests |
| **Person B** (Website Investigation & Evidence) | `feature/investigation-engine` | `backend/investigation/`, `backend/evidence/`, investigation-specific tests, investigation-related fixtures |
| **Person C** (Integration Architect, Frontend & QA) | `integration/mainline` | `frontend/`, `backend/orchestration/`, `tests/integration/`, `docs/`, `scripts/` |

### Shared Files Rule

Shared files (including `backend/schemas/`, `project-context/`, `.github/`, `.gitignore`, `.env.example`, `README.md`, and `CONTRIBUTING.md`) **must not** be independently modified without team coordination. Propose changes via PR and obtain review from affected owners.

## Branching & Merge Rules

- **Never commit features directly to `main`.**
- Work only on your assigned branch (`feature/intelligence-engine`, `feature/investigation-engine`, or `integration/mainline`).
- Integrate completed feature work into `integration/mainline` via Pull Request for cross-module QA and verification.
- Promote verified releases from `integration/mainline` to `main` via Pull Request.
- **Do not force-push** or rewrite shared Git history.
- Do not create unnecessary long-lived branches.

## Commit Message Convention

Use clear, scoped conventional commit prefixes:

- `feat(<scope>):` new feature
- `fix(<scope>):` bug fix
- `docs(<scope>):` documentation updates
- `test(<scope>):` adding or updating tests
- `chore(<scope>):` maintenance, config, or repo housekeeping
- `refactor(<scope>):` internal restructuring without behavior change

## Security & Data Hygiene

- **Never commit real NCRP complaints, PII, credentials, or `.env` files.**
- **Never commit real evidence artifacts, SQLite databases, or local model weights.**
- Use only anonymized/synthetic data in `data/synthetic/`, `data/fixtures/`, and `tests/fixtures/`.
- Document any new environment variable in `.env.example` with a safe placeholder value.

## Pull Request Checklist

Before requesting review:

1. Verify you only modified files within your owned modules (or coordinated shared files).
2. Run relevant automated tests locally and record results in the PR template.
3. Update relevant `project-context/` or `docs/` files if APIs, schemas, or behaviors changed.
4. Fill out every section of `.github/pull_request_template.md`.
5. Confirm `git status` shows no unintended files, secrets, or generated artifacts.

## GitHub Branch Protection (Recommended)

Repository administrators should configure branch protection on `main`:

- Require pull requests before merging.
- Require at least one approving review.
- Require CI status checks (`tests.yml`) to pass.
- Restrict direct pushes and disallow force-pushes.
