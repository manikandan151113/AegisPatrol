# AegisPatrol

[![CI](https://github.com/manikandan151113/AegisPatrol/actions/workflows/tests.yml/badge.svg?branch=main)](https://github.com/manikandan151113/AegisPatrol/actions/workflows/tests.yml)
![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-3776AB?logo=python&logoColor=white)
![FastAPI](https://img.shields.io/badge/API-FastAPI-009688?logo=fastapi&logoColor=white)
![React and TypeScript](https://img.shields.io/badge/dashboard-React%20%2B%20TypeScript-3178C6?logo=typescript&logoColor=white)

**Evidence-linked, local-first agentic AI for cyber patrolling.**

AegisPatrol turns cybercrime complaints into reviewable cases. It reads NCRP-style complaint records, finds the
websites and payment details in them, checks those sites passively, keeps hashed evidence, and shows an officer
which red flags were found and why. The officer makes every decision.

> **Status: working prototype**, built for the TN Police Hackathon 2026. The scoring rules are the team's own and
> not officially approved. Use synthetic data only.

![A case with its extracted indicators](docs/images/case.png)

## Contents

- [Features](#features)
- [How it works](#how-it-works)
- [Getting started](#getting-started)
- [Configuration](#configuration)
- [Testing](#testing)
- [Safety and privacy](#safety-and-privacy)
- [Limitations](#limitations)
- [Repository layout](#repository-layout)
- [Documentation](#documentation)
- [Team and contributing](#team-and-contributing)

## Features

| Area | What it does |
| --- | --- |
| **Complaint intake** | Imports CSV and Excel files, or a single complaint typed into the dashboard |
| **Indicator extraction** | Finds URLs, domains, IP addresses, emails, phone numbers, UPI IDs and social media handles, and links repeats across complaints |
| **Passive website checks** | Captures the page, a screenshot, redirects, and DNS, TLS, registration and hosting details |
| **Payment analysis** | Reads payment details from page text, images (OCR) and QR codes |
| **Risk scoring** | Applies 18 website and 20 payment rules from an editable file, and shows how many could be checked |
| **Evidence** | Records a SHA-256 hash for each file and checks it again before official action is approved |
| **Officer review** | Records website type, confirmed red flags, decision and reasons, with an activity log |
| **Watchlists** | Imports named lists of known domains and shows links between checked sites |
| **Records and notices** | Exports records to CSV and Excel, and drafts Section 79(3)(b) IT Act notices in Word or PDF |
| **Monitoring** | Rechecks sites an officer chose and raises an alert when something changes |
| **Local AI (optional)** | Uses Ollama to suggest indicators, website type and fraud type, and to pick follow-up checks from a fixed list |

<details>
<summary><strong>More screenshots</strong> (synthetic data)</summary>

**Risk panel.** An unreadable page is reported as "Not enough data", never as low risk.

![Risk panel showing not enough data](docs/images/risk.png)

**Records.** One row per website check, with defanged addresses.

![Records page](docs/images/records.png)

</details>

## How it works

```mermaid
flowchart LR
    A[Complaint] --> B[Extract indicators]
    B --> C[Match past cases<br/>and watchlists]
    C --> D[Passive website<br/>and payment checks]
    D --> E[(Hashed evidence)]
    D --> F[Rule-based scoring]
    F --> G{Officer review}
    E --> G
    G --> H[Records and exports]
    G --> I[Draft notice]
    G --> J[Monitoring]
    M[Local AI<br/>optional, advisory] -.-> B
    M -.-> D
    M -.-> G
```

The automated workflow always stops at officer review. The AI model never sets the risk percentage or escalates a case.

| Layer | Technology |
| --- | --- |
| API and workflow | Python, FastAPI, Pydantic, LangGraph |
| Storage | SQLite and local evidence files |
| Website checks | Playwright (Chromium), Tesseract OCR, OpenCV, DNS, TLS and RDAP |
| Dashboard | React, TypeScript, Vite |
| Local AI | Ollama (`qwen2.5:7b` recommended) |
| Testing | pytest, Vitest, GitHub Actions |

## Getting started

These steps are for Windows.

**You need:** Python 3.11 or later, Node.js 22 or later, and Git.

```powershell
git clone https://github.com/manikandan151113/AegisPatrol.git
cd AegisPatrol

# Backend
python -m venv .venv
.venv\Scripts\pip install -r requirements.txt -r backend\investigation\requirements.txt -r backend\orchestration\requirements.txt
.venv\Scripts\python -m playwright install chromium

# OCR. Without it, website checks finish as "Partial".
winget install tesseract-ocr.tesseract

# Dashboard
cd frontend; npm ci; cd ..

# Start both servers
powershell -ExecutionPolicy Bypass -File scripts\run-dev.ps1
```

| Service | Address |
| --- | --- |
| Dashboard | <http://127.0.0.1:5173> |
| API documentation | <http://127.0.0.1:8000/docs> |

### Try the demo

1. Open the dashboard and select **Add a complaint**.
2. Upload [`data/synthetic/demo_complaints.csv`](data/synthetic/demo_complaints.csv).
3. Open a case and select **Process case**.
4. Open the website check to see its findings and evidence.

To see provisional risk scores, first set `RISK_RULES_PROFILE=provisional` as described below.

## Configuration

Settings are optional. Put them in a `.env` file in the project folder, which Git ignores, then restart the app.

| Variable | Default | Purpose |
| --- | --- | --- |
| `RISK_RULES_PROFILE` | `official` | `provisional` turns on scores, labelled as not approved. `official` gives no score until rules are approved |
| `LLM_MODEL_NAME` | none | Local Ollama model, such as `qwen2.5:7b`. Leave unset to run without AI |
| `AUTH_REQUIRED` | `false` | Requires officers to sign in. Also needs `AUTH_SECRET` and an officer account |
| `MONITORING_ENABLED` | `true` | Runs scheduled rechecks of monitored sites |
| `MAX_TARGETS_PER_CASE` | `3` | Most websites checked in one run |

Rules, weights and bands are in [`config/risk_rules.json`](config/risk_rules.json), and notice wording is in
[`config/notice_templates.json`](config/notice_templates.json). The
[integration guide](docs/development/PERSON_C_INTEGRATION.md) covers every setting, AI setup, sign-in and backups.

## Testing

```powershell
.venv\Scripts\python -m pytest

cd frontend
npm test
npm run build
```

CI runs the backend tests on Linux and Windows, plus the dashboard type check and build. Dashboard unit tests
(`npm test`) currently run locally only.

## Safety and privacy

- **Passive checks only.** The app doesn't submit forms, log in or make payments on the sites it checks.
- **Network guardrails.** Private, loopback and internal addresses are blocked, including after a redirect.
- **Local by default.** Complaints, evidence and AI processing stay on the machine. Website checks do contact the
  target site and public DNS and registration services.
- **Untrusted content stays contained.** Suspicious links are defanged, and page text is treated as data, not
  instructions to the AI model.
- **People decide.** Notices are always marked DRAFT, need an officer's confirmed website type, and are never sent by the app.

Never commit real complaints, personal data, evidence or credentials. See [SECURITY.md](SECURITY.md) to report a vulnerability.

## Limitations

- Scoring weights, risk bands and notice wording still need official approval.
- The app is for local use. Sign-in is off by default and there is no built-in HTTPS.
- Watchlists are imported by hand. There are no live blacklist feeds, WHOIS history or passive DNS.
- Text rules read English page text only.
- A watchlist match or red flag is a lead to check, not proof of fraud.

The [requirements coverage](docs/development/HACKATHON_REQUIREMENTS.md) page lists what is built and what isn't.

## Repository layout

```text
AegisPatrol/
├── backend/
│   ├── api/              Complaint, intelligence and risk endpoints
│   ├── database/         SQLite models and persistence
│   ├── evidence/         Evidence storage, hashing, signing and verification
│   ├── intelligence/     Extraction, matching and the core risk engine
│   ├── investigation/    Passive website, infrastructure and payment checks
│   ├── orchestration/    Main app, workflow, scoring, review, notices and monitoring
│   └── schemas/          Shared data contracts
├── config/               Scoring rules and notice templates
├── data/synthetic/       Safe demo complaints
├── docs/                 Guides and design notes
├── frontend/             React dashboard
├── project-context/      Architecture, API, database and security specifications
├── scripts/              Development launcher and AI benchmark
└── tests/                Unit, integration and security tests
```

## Documentation

The [documentation index](docs/README.md) lists everything. Good starting points:

- [System architecture](project-context/03_SYSTEM_ARCHITECTURE.md)
- [API contract](project-context/05_API_CONTRACT.md)
- [Integration guide](docs/development/PERSON_C_INTEGRATION.md)
- [Security requirements](project-context/07_SECURITY_REQUIREMENTS.md)

## Team and contributing

| Role | Area |
| --- | --- |
| **Person A**, core intelligence | `backend/intelligence/`, `backend/database/`, `backend/api/` |
| **Person B**, investigation and evidence | `backend/investigation/`, `backend/evidence/` |
| **Person C**, integration, dashboard and QA | `backend/orchestration/`, `frontend/`, `docs/`, `scripts/` |

Read [CONTRIBUTING.md](CONTRIBUTING.md) before opening a pull request. It covers branches, ownership and commit messages.

## License

No license has been chosen yet, so all rights are reserved by the authors.
