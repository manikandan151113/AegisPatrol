# AegisPatrol

**Evidence-Linked, Local-First Agentic AI for NCRP-Driven Cyber Patrolling**

## Overview

AegisPatrol is a local-first cyber patrolling system designed to ingest and analyze NCRP-style complaint records, investigate suspicious websites and payment indicators safely, collect verifiable evidence artifacts, compute transparent risk scores, and present actionable intelligence in a unified analyst interface.

The three modules now run together as one working prototype on `main`: complaint intake, passive website checks, hashed evidence, risk scoring and an officer review dashboard. The official fraud criteria are not approved yet, so risk scores are off by default and any provisional scores are labelled as such.

## Objectives

- **Local-First & Privacy-Preserving**: Run analysis and data storage locally so sensitive records never leave controlled infrastructure.
- **Evidence-Linked Intelligence**: Tie every finding, red flag, and risk score to traceable, tamper-evident artifacts.
- **NCRP-Driven Triage**: Structure complaint intake, clustering, and prioritization for cyber patrolling workflows.
- **Safe Parallel Development**: Maintain strict module ownership across a three-person AI-assisted engineering team.

## Technology Stack

| Layer | Technology |
| --- | --- |
| Backend API & Orchestration | Python, FastAPI, Pydantic, LangGraph |
| Database | SQLite (local-first; schema documented in `project-context/06_DATABASE_SCHEMA.md`) |
| Local AI / Intelligence | Ollama (optional, advisory only) + deterministic rule engines |
| Web Investigation & Evidence | Playwright, Tesseract OCR, DNS/TLS/RDAP checks, with SSRF protections |
| Frontend | React, TypeScript, Vite |
| Testing & CI | pytest, Node/Vite build & type checks, GitHub Actions |

## Team Ownership

| Member | Role | Branch | Primary Ownership |
| --- | --- | --- | --- |
| **Person A** | Core Intelligence Backend Developer | `feature/intelligence-engine` | `backend/intelligence/`, `backend/database/`, `backend/api/complaints.py`, `backend/api/intelligence.py`, `backend/api/risk.py`, shared `backend/schemas/` (with Person B), relevant backend tests |
| **Person B** | Website Investigation & Evidence Developer | `feature/investigation-engine` | `backend/investigation/`, `backend/evidence/`, investigation-specific tests, investigation-related fixtures |
| **Person C** | Integration Architect, Frontend & QA Developer | `integration/mainline` | `frontend/`, `backend/orchestration/`, integration tests, `docs/`, integration scripts |

See [CONTRIBUTING.md](./CONTRIBUTING.md) and `project-context/04_MODULE_RESPONSIBILITIES.md` for full collaboration rules.

## Branch Architecture

- `main` — Stable, verified application baseline (protected; no direct feature commits).
- `feature/intelligence-engine` — Owned by Person A.
- `feature/investigation-engine` — Owned by Person B.
- `integration/mainline` — Owned by Person C for integration, QA, and release readiness.

All working branches originate from the initial `main` commit.

## Repository Structure

```text
AegisPatrol/
├── project-context/          # Canonical engineering, architecture, API, security & workflow specs
├── backend/
│   ├── api/                  # REST API route modules
│   ├── intelligence/         # Complaint analysis, NLP & risk scoring (Person A)
│   ├── investigation/        # Website & payment indicator investigation (Person B)
│   ├── evidence/             # Evidence capture, hashing & storage (Person B)
│   ├── database/             # Persistence layer & migrations (Person A)
│   ├── orchestration/        # End-to-end workflow coordination (Person C)
│   ├── schemas/              # Shared Pydantic/data contracts (A & B coordinated)
│   ├── services/             # Shared backend utilities/services
│   └── config/               # Runtime settings & environment loading
├── frontend/
│   ├── src/                  # React/TypeScript application source (Person C)
│   └── public/               # Static public assets
├── data/
│   ├── synthetic/            # Safe synthetic complaint & test datasets
│   └── fixtures/             # Reusable data fixtures
├── evidence/                 # Local evidence artifacts (gitignored except .gitkeep)
├── tests/
│   ├── unit/                 # Unit tests
│   ├── integration/          # End-to-end & cross-module integration tests
│   ├── security/             # Security & SSRF/safety tests
│   └── fixtures/             # Shared test fixtures
├── docs/
│   ├── architecture/         # Architecture diagrams & notes
│   ├── development/          # Developer guides
│   ├── testing/              # Test plans & QA notes
│   └── reports/              # Generated reports (gitignored except .gitkeep)
├── scripts/                  # Setup, integration & maintenance scripts
└── .github/
    ├── workflows/tests.yml   # GitHub Actions CI pipeline
    ├── pull_request_template.md
    └── ISSUE_TEMPLATE/
```

## Development Status

- [x] Backend intelligence and database (Person A)
- [x] Website investigation and evidence collection (Person B)
- [x] Orchestration, officer review and dashboard (Person C)
- [x] End-to-end integration tests, run by CI on Linux and Windows
- [ ] Official website criteria, weights, risk bands and the 16 payment flags (awaiting approval)
- [ ] `PARTIAL` status and extra evidence types agreed in `project-context/`
- [ ] LLM-assisted indicator extraction

## Getting Started

These steps are for Windows, with Python and Node.js 22+ installed.

```powershell
python -m venv .venv
.venv\Scripts\pip install -r requirements.txt -r backend\investigation\requirements.txt -r backend\orchestration\requirements.txt
.venv\Scripts\python -m playwright install chromium
winget install tesseract-ocr.tesseract
cd frontend; npm ci; cd ..
powershell -ExecutionPolicy Bypass -File scripts\run-dev.ps1
```

Open <http://127.0.0.1:5173> and upload `data/synthetic/demo_complaints.csv` to try it with synthetic data.

- Without Tesseract, website checks finish as "Partial".
- Local settings go in a `.env` file in the project folder. Never commit it.
- `RISK_RULES_PROFILE=provisional` in `.env` turns on provisional scores. They are not officially approved.
- The app is for local use only: sign-in is off by default and there is no HTTPS.

The optional AI model, sign-in, backups and all settings are covered in
[PERSON_C_INTEGRATION.md](./docs/development/PERSON_C_INTEGRATION.md).

## Contributing

1. Create a branch from the latest `main`.
2. Read the relevant files in `project-context/` before writing code.
3. Open a pull request using the repository template.
