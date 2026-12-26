# AegisPatrol

**Evidence-Linked, Local-First Agentic AI for NCRP-Driven Cyber Patrolling**

## Overview

AegisPatrol is a local-first cyber patrolling system designed to ingest and analyze NCRP-style complaint records, investigate suspicious websites and payment indicators safely, collect verifiable evidence artifacts, compute transparent risk scores, and present actionable intelligence in a unified analyst interface.

This repository is currently in the **repository initialization phase** — collaboration foundation, branch architecture, documentation structure, and CI scaffolding are set up before application implementation begins.

## Objectives

- **Local-First & Privacy-Preserving**: Run analysis and data storage locally so sensitive records never leave controlled infrastructure.
- **Evidence-Linked Intelligence**: Tie every finding, red flag, and risk score to traceable, tamper-evident artifacts.
- **NCRP-Driven Triage**: Structure complaint intake, clustering, and prioritization for cyber patrolling workflows.
- **Safe Parallel Development**: Maintain strict module ownership across a three-person AI-assisted engineering team.

## Planned Technology Stack

| Layer | Technology (Planned) |
| --- | --- |
| Backend API & Orchestration | Python, FastAPI, Pydantic |
| Database | SQLite (local-first; schema documented in `project-context/06_DATABASE_SCHEMA.md`) |
| Local AI / Intelligence | Local LLM runtime + deterministic rule engines |
| Web Investigation & Evidence | Headless browser / HTTP inspection with SSRF protections |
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

- [x] Repository structure and `.gitignore` initialized
- [x] Branch architecture created (`main`, `feature/intelligence-engine`, `feature/investigation-engine`, `integration/mainline`)
- [x] Project context specification placeholders created
- [x] CI workflow and PR template configured
- [ ] Backend intelligence & database implementation
- [ ] Website investigation & evidence collection implementation
- [ ] Orchestration & frontend implementation
- [ ] End-to-end integration & QA verification

## Getting Started

1. Clone the repository and check out your assigned branch.
2. Copy `.env.example` to `.env` and configure local values (never commit `.env`).
3. Review the relevant specification files in `project-context/` before writing code.
4. Open a pull request using the repository PR template when integrating changes.
