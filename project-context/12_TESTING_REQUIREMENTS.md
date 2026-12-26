# 12 — Testing Requirements

## Test Directory Structure
- `tests/unit/` — isolated module unit tests (owned by respective module developer)
- `tests/integration/` — cross-module and end-to-end integration tests (Person C)
- `tests/security/` — SSRF, validation, privacy, and secret-hygiene checks
- `tests/fixtures/` — shared synthetic test fixtures (safe to commit)

## CI Behavior
`.github/workflows/tests.yml` runs on pushes and pull requests:
- Sets up Python 3.11 and installs dependencies if a requirements file exists.
- Runs `pytest` only when test files exist (clearly reporting when none are implemented yet rather than failing).
- Sets up Node.js 20 and runs type checks/build when `frontend/package.json` exists.

## Rules
- Use only synthetic data in tests.
- Never let tests depend on live malicious websites or external unmocked services.
- Record executed tests and results in every Pull Request.

## Status
Initialized specification placeholder — expand with coverage targets and acceptance criteria.
