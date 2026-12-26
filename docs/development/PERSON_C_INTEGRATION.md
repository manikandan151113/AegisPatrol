# Person C — Integration, Orchestration and Dashboard

Branch: `feature/person-c-platform` (local, not pushed). Built on `origin/main` with
`origin/feature/intelligence-engine` (Person A, `da2ebe0`) and
`origin/feature/investigation-engine` (Person B, `62048fc`) merged in for integration.

No Person A or Person B file, shared contract (`project-context/`), CI workflow,
`.gitignore`, `.env.example` or root `requirements.txt` was changed.

## Run it locally

```powershell
python -m venv .venv
.venv\Scripts\pip install -r requirements.txt -r backend\investigation\requirements.txt -r backend\orchestration\requirements.txt
.venv\Scripts\python -m playwright install chromium
cd frontend; npm ci; cd ..
powershell -ExecutionPolicy Bypass -File scripts\run-dev.ps1
```

- Dashboard: <http://127.0.0.1:5173>
- API docs: <http://127.0.0.1:8000/docs>
- Synthetic demo data: upload `data/synthetic/demo_complaints.csv` from the dashboard.

Both servers bind to `127.0.0.1` only. The dev server proxies `/api` to the backend, so the
browser talks to one origin.

## What was built

| Area | Files |
| --- | --- |
| Composition root: one FastAPI app with A + B + C routers, A's error envelope, CORS, request size limit, 500 handler that never leaks stack traces | `backend/orchestration/app.py` |
| Case workflow (LangGraph): extract → correlate → select targets → investigate → score → hand to officer | `backend/orchestration/workflow.py` |
| Risk scoring over approved criteria only (see A1 below) | `backend/orchestration/scoring.py` |
| Officer review `POST/GET /api/v1/reviews` (contract §2.7), evidence re-verification, hash-checked screenshot viewer, audit log | `backend/orchestration/routes.py`, `evidence.py` |
| React + TypeScript + Vite dashboard: case queue, upload, case view, check view with coverage-aware risk meters, evidence, officer decisions, activity log | `frontend/` |
| End-to-end tests (synthetic data, no live sites) | `tests/integration/test_person_c_end_to_end.py` |

### Workflow rules

- The graph always stops at `AWAITING_OFFICER_REVIEW`. It never escalates or acts on a target.
- Up to `MAX_TARGETS_PER_CASE` (default 3) sites are checked per run. A bare domain is skipped
  when a full URL on the same host is already being checked.
- Already-checked indicators are reused (and their score reused) unless "check again" is chosen.
- LangGraph only sequences deterministic steps. No language model makes any decision.
- If LangGraph isn't installed, a built-in runner with identical routing is used, and the
  result says `"engine": "sequential"`. A test checks both engines route the same way.

### Officer review rules (server-side)

- `decision` must be one of the four contract values; `rationale` must be non-empty.
- `approved_official_action = true` is only accepted with `APPROVE_ESCALATION`.
- Approving official action first re-hashes **every** evidence file for the investigation;
  any changed or unreadable file blocks it with `409`. Non-enforcing decisions (e.g. `HOLD`)
  are still allowed so the officer can record the problem.
- The risk assessment must belong to the investigation. Reviews are append-only.

### Dashboard safety

- All untrusted text is rendered as React text. No `dangerouslySetInnerHTML` anywhere.
- Target URLs are shown defanged (`hxxps://example[.]com/...`) and are never clickable.
- HTML snapshots are never served to the browser. Screenshots are served only as PNG, only after
  the server re-checks their SHA-256, with `nosniff` and `default-src 'none'`.
- No external fonts, scripts or CDNs, so the dashboard works fully offline.

## Test results (local, Windows, Python 3.12)

- Full suite: **311 passed, 6 skipped** (the skips are Person B's OCR and Windows-symlink tests).
- Dashboard: `npm test` runs **22 Vitest tests** (review form, defanging, sign-in session).
- Same Person C tests with LangGraph blocked (simulating current CI): all pass.
- Frontend: `npm run typecheck` and `npm run build` pass.
- Manually exercised in a browser: upload → process → passive check of `example.com` → score →
  view screenshot → approve escalation with official action → activity log; phone width layout.

## Hardening (branch `feature/person-c-hardening`)

- **Double clicks are safe.** A second "Process case" for the same complaint gets `409
  CASE_RUN_IN_PROGRESS`, and duplicate inserts return `409 DUPLICATE_RECORD` instead of `500`.
- **Case list** uses a fixed number of queries, however many cases there are.
- **Backups** keep evidence provable:

  ```powershell
  .venv\Scripts\python -m backend.orchestration.backup create          # to ..\AegisPatrol-backups
  .venv\Scripts\python -m backend.orchestration.backup verify <folder>
  .venv\Scripts\python -m backend.orchestration.backup restore <folder> --replace   # stop the app first
  ```

  `verify` checks every evidence file against the hash recorded at capture, not just the backup's
  own manifest. Restore never deletes: current data is renamed `*.pre-restore-<time>`. Backups
  inside the repository are refused. Person B's log files have no capture hash in the database,
  so they are protected by the backup manifest only.
- **Officer sign-in** (off by default). To turn it on:

  ```powershell
  .venv\Scripts\python -m backend.orchestration.auth add-officer officer-01   # prompts for a password
  # then set AUTH_REQUIRED=true and AUTH_SECRET=<32+ random characters> in your local .env
  ```

  With it on, every API call needs a sign-in, and reviews are recorded under the signed-in officer
  only. It is not HTTPS: for use beyond this machine, put it behind TLS too.
- **Findings-to-criteria mapping:** proposal in `PROPOSAL_FINDINGS_TO_CRITERIA.md`, awaiting the team.
- **Dashboard tests need Node 22+** (Vitest 5, jsdom 31). CI uses Node 20 and does not run
  `npm test` yet. Suggest switching CI to Node 22 and adding `npm test`.

## Issues found — Person A

**A1. Unknown criterion codes are scored as risk (high).** `_compute_category_risk()` gives any
code it doesn't know weight 2.0, and Person B stores observational findings. Proven by
`test_valid_tls_no_longer_inflates_risk`: a valid TLS certificate plus a page title scores
**100% CRITICAL** through `POST /api/v1/risk/score/{id}`. The orchestration layer works around
it by scoring approved catalogue codes only, but Person A's endpoint is still live and its
result becomes the "latest" assessment if called. Suggested fix: ignore codes not in the
catalogue (list them as excluded) instead of defaulting to 2.0.

**A2. `PARTIAL` investigations get `409`.** Person B returns `PARTIAL` whenever OCR is missing,
which is the normal case on Windows. Orchestration scores `PARTIAL` and flags it.

**A3. Upload size is unbounded** in `backend/api/complaints.py`. The composed app now rejects
bodies over `MAX_UPLOAD_BYTES` (10 MB), but the endpoint itself still reads everything.

**A4. Small:** `backend/database/_init_.py` should be `__init__.py`; `requirements.txt` is not
pinned; `@app.on_event` is deprecated in the installed FastAPI.

## Issues found — Person B

**B1. Valid HTTPS sites are reported as "TLS Certificate Validation Issue" on Windows (high).**
Live check of `https://example.com/` gave `VERIFICATION_FAILED: unable to get local issuer
certificate`. Python's `ssl` doesn't fetch missing intermediate certificates the way Windows
does. Once TLS is mapped to a fraud criterion this becomes a false positive on every Windows
machine. Suggested fix: use the OS trust store (e.g. `truststore`) or `certifi`, and record
`NOT_ASSESSABLE` rather than a failure when the chain can't be built locally.

**B2. Every check is `PARTIAL` without Tesseract.** Correct and honest, but worth noting for the
demo: install Tesseract or the demo will show "Partial" everywhere.

**B3. `POST /api/v1/investigations` with an unknown `indicator_id`** fails on the foreign key
after evidence is already written to disk, returning `500` and leaving orphan files. The
orchestration path always uses real indicators, but the direct endpoint should check first.

## Decisions the team needs to make

1. **Map Person B observations to Person A criteria.** Right now no stored finding matches an
   approved criterion, so every score is honestly `INSUFFICIENT_DATA` (0% coverage). Example:
   should `WEB_01_NO_TLS` be derived from `INFRA_TLS_CERTIFICATE`? That needs B1 fixed first.
2. **Approve `PARTIAL`** in `05_API_CONTRACT.md` / `06_DATABASE_SCHEMA.md`.
3. **Approve the extra artifact types** (`payment_analysis_json`, `http_headers`, `redirect_chain`).
4. **Shared CI:** add `backend/orchestration/requirements.txt` to the install step so CI runs
   with LangGraph (works without it today via the fallback).
5. **`.env.example`:** `VITE_API_BASE_URL` says `/api`, but the integrated app serves `/api/v1`.
   The dashboard ignores it by default (it uses the dev proxy). Suggest updating it.
6. **Officer identity:** `reviewer_id` is typed in by the officer and not authenticated. Fine for
   a local demo; real use needs login before the review endpoint is exposed beyond loopback.

## New environment variables (all optional)

| Variable | Default | Purpose |
| --- | --- | --- |
| `MAX_TARGETS_PER_CASE` | `3` | Sites checked per workflow run (1–10) |
| `MAX_UPLOAD_BYTES` | `10485760` | Largest accepted request body |
| `AUTH_REQUIRED` | `false` | Require officer sign-in |
| `AUTH_SECRET` | none | Signs sessions; 32+ characters; required when sign-in is on. Never commit it |
| `OFFICERS_FILE` | `data/private/officers.json` | Officer accounts (git-ignored folder) |
| `AUTH_SESSION_HOURS` | `8` | Session length (1–24) |

Existing ones used: `EVIDENCE_STORAGE_DIR`, `INVESTIGATION_TIMEOUT_SECONDS`, `MAX_REDIRECTS`,
`ALLOWED_ORIGINS`, `DATABASE_URL`. These should be added to `.env.example` after team review.
