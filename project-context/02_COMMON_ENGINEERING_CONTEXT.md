# 02 — Common Engineering Context

## Purpose
Shared engineering conventions followed by Person A, Person B, and Person C across AegisPatrol.

## Planned Stack
- **Backend**: Python 3.11+, FastAPI, Pydantic
- **Database**: SQLite (local-first)
- **Frontend**: React, TypeScript, Vite
- **Testing**: `pytest` (backend), frontend typecheck/build checks

## General Conventions
- Keep functions modular, typed, and easy to test.
- Load runtime configuration strictly from environment variables (documented in `.env.example`).
- Never hardcode secrets, real credentials, or absolute local machine paths.
- Use synthetic/anonymized data for all development, fixtures, and automated tests.
- Avoid modifying files outside your assigned module without coordinating with the owner.

## Status
Initialized specification placeholder — finalize formatting, linting, and dependency management rules before implementation begins.
