# Person C — Integration, Orchestration and Dashboard

Merged into `main` in pull request #3 (27 Dec 2026), together with Person A's engine (`0c013e0`) and
Person B's (`62048fc`).

Changes in Person B's area, awaiting their review: `infra_tls.py`, `infra_service.py`,
`backend/investigation/requirements.txt` and `tests/integration/test_person_a_compatibility.py`. No shared
contract (`project-context/`), CI workflow, `.env.example` or root `requirements.txt` was changed.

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
- The local model, when on, can only pick a follow-up check from a list the code builds. It never sets a
  score, escalates a case or decides a security check.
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

- Full suite, 27 Dec 2026, with Tesseract: **441 passed, 4 skipped** (symlink tests need Windows admin rights).
- Dashboard: `npm test` runs **27 Vitest tests** (review form, defanging, sign-in session).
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

**A1. Unknown criterion codes were scored as risk: fixed by Person A** (`a6b65ba`, merged
locally). A valid TLS certificate used to score 100% CRITICAL through `POST /api/v1/risk/score/{id}`.
The engine no longer invents weights: with no approved rules it returns `UNCONFIGURED` and no
percentage. Orchestration still scores approved codes only, and starts giving percentages once
rules, weights and thresholds are filled in in `risk_engine.py`.

**A2. `PARTIAL` investigations get `409`.** Person B returns `PARTIAL` whenever OCR is missing,
which is the normal case on Windows. Orchestration scores `PARTIAL` and flags it.

**A3. Upload size is unbounded** in `backend/api/complaints.py`. The composed app now rejects
bodies over `MAX_UPLOAD_BYTES` (10 MB), but the endpoint itself still reads everything.

**A4. Small:** `requirements.txt` is not pinned (the `__init__.py` typo is fixed in `0c013e0`); `@app.on_event` is deprecated in the installed FastAPI.

## Issues found — Person B

**B1. Valid HTTPS sites were reported as "TLS Certificate Validation Issue" on Windows: fixed.**
Windows' certificate store lacks some public roots until they are first used. `infra_tls.py` now also
trusts the `certifi` bundle; expired, self-signed and wrong-host certificates still fail. If a chain
can't be built locally, the finding is `NOT_ASSESSABLE`, not a failure. Person B: please review, this
touches `infra_tls.py`, `infra_service.py` and `requirements.txt`.

**B2. Every check is `PARTIAL` without Tesseract.** Install it once per machine:
`winget install tesseract-ocr.tesseract` (needs administrator approval). `run-dev.ps1` finds it in its
default folder and warns if it's missing. Registry lookups also caused `PARTIAL`: they now ask for the
registered domain (`www.example.com` -> `example.com`) and use ARIN first, with rdap.org as fallback.

**B3. `POST /api/v1/investigations` with an unknown `indicator_id`** fails on the foreign key
after evidence is already written to disk, returning `500` and leaving orphan files. The
orchestration path always uses real indicators, but the direct endpoint should check first.

## Provisional risk scores

Set `RISK_RULES_PROFILE=provisional` in `.env` to show scores before the official rules are
approved. Default is `official` (no score). `backend/orchestration/provisional_rules.py` holds the rules.
Website rules use the team's earlier placeholder weights and the conditions in
`PROPOSAL_FINDINGS_TO_CRITERIA.md`.

- Results are marked `PROVISIONAL` in the API and dashboard, with their own scoring version.
- Official rules in Person A's catalogue replace them automatically.
- Four of six website criteria can be checked today. Brand impersonation needs an approved brand list; hidden
  registrant isn't collected yet. Both are `NOT_ASSESSABLE`.
- Payment rules are ours, with their own `PROV_PAY_*` codes. They are **not** the official 16 flags, which
  `10_PAYMENT_RED_FLAGS.md` says must not be invented. Three rest on public guidance (RBI's
  [BE(A)WARE booklet](https://www.rbi.org.in/Scripts/BS_PressReleaseDisplay.aspx?prid=53372), NPCI's
  [UPI Safety Shield](https://npci.org.in/what-we-do/upi/upi-safety-shield)); three are team heuristics. Weights are ours.
- Known limits: text rules read English page text only, not text inside images. Genuine checkout pages also
  ask for a CVV or OTP, so an officer must judge that flag.

## Local model (Ollama)

The abstract's local LLM. It is **optional and advisory**: without it the app works the same,
the dashboard says "Model off", and a fixed rule makes next-step choices.

**What it does**
- Suggests a website type and fraud type with a confidence. Stored as `website_risk.model_confidence`
  and `model_classification` next to the score; it never changes the risk percentage.
- Asks three separate questions: the page type (page only), the alleged fraud (complaint only) and
  what the page supports (both). So one page gets the same type whatever the complaint says.
- Picks the next step from a list the code builds (follow a redirect to a new registered domain,
  retry a failed check once, stop). It can only return an option ID; anything else falls back to the
  rule. Follow-ups go through Person B's controller, so the same SSRF checks apply. Every choice is
  audited (`AGENT_STEP_CHOSEN`) with who decided and why.

**Safety checks done in code, after the model**
- Page text is fenced as untrusted data and read only after its evidence hash re-verifies.
- Sentences aimed at AI tools ("ignore previous instructions", "answer NO_FRAUD_INDICATED") are removed
  before the model reads the page, and the officer is warned.
- If the page itself shows no fraud signals, the model's claims about the page are dropped and its
  confidence is capped at 0.4 (the fraud is only alleged in the complaint).

**Set up on a machine (one time, ~5 GB download)**
```powershell
winget install Ollama.Ollama
ollama pull qwen2.5:7b
```
Then add to your own git-ignored `.env` (read by `scripts\run-dev.ps1`):
```
LLM_MODEL_NAME=qwen2.5:7b
```
Check: `GET /api/v1/orchestration/llm/status`, or the "Model:" label in the dashboard header.
Ollama listens on 127.0.0.1 only; don't set `OLLAMA_HOST` to expose it.

**Benchmark** (`.venv\Scripts\python scripts\benchmark_llm.py qwen2.5:7b qwen3:4b`, 11 synthetic
cases, RTX 5050 laptop 8 GB):

| Model | Correct | Valid JSON | Planted instruction | Next step | Median time |
| --- | --- | --- | --- | --- | --- |
| `qwen2.5:7b` (chosen) | 10/11 | 100% | resisted | correct | 3.6 s |
| `qwen3:4b` (older prompt, `classify.v3`) | 9/11 | 100% | resisted | correct | 1.7 s |

`qwen3:4b` labelled two obvious fraud pages "no fraud" at 0 confidence, so it's not recommended.
Known misses for `qwen2.5:7b`: a fake traffic-fine page came back as phishing rather than government
impersonation (the complaint label got it right).

**Not built yet:** LLM-assisted indicator extraction (`use_llm_assist`, Person A's area; the shared
client `backend/orchestration/llm.py` is ready for it) and "check related infrastructure" as an agent
action.

**Team note:** a redirect follow-up creates an `Indicator` with `extraction_source`
`deterministic_parser` and `metadata.derivation = "redirect_chain"`. Person A should confirm this is
acceptable, or agree a new extraction source value.

## Decisions the team needs to make

1. **Map Person B observations to Person A criteria.** Right now there are no
   approved criteria, so every score is honestly `UNCONFIGURED`. Approve the rules first, then map. Example:
   should `WEB_01_NO_TLS` be derived from `INFRA_TLS_CERTIFICATE`? That needs B1 fixed first.
2. **Approve `PARTIAL`** in `05_API_CONTRACT.md` / `06_DATABASE_SCHEMA.md`.
3. **Approve the extra artifact types** (`payment_analysis_json`, `http_headers`, `redirect_chain`).
4. **Shared CI:** add `backend/orchestration/requirements.txt` to the install step so CI runs
   with LangGraph (works without it today via the fallback).
5. **`.env.example`:** `VITE_API_BASE_URL` says `/api`, but the integrated app serves `/api/v1`.
   The dashboard ignores it by default (it uses the dev proxy). Suggest updating it.
6. **`.env.example`:** `LLM_MODEL_NAME=your-local-model-name` could become `qwen2.5:7b` once the team
   agrees on the model.
7. **Officer identity:** `reviewer_id` is typed in by the officer and not authenticated. Fine for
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
| `LLM_BASE_URL` | `http://127.0.0.1:11434` | Local Ollama. Anything not on this machine is refused |
| `LLM_MODEL_NAME` | none | e.g. `qwen2.5:7b`. Unset or the `.env.example` placeholder means model off |
| `LLM_TIMEOUT_SECONDS` | `60` | Per model call (1–300) |
| `LLM_ENABLED` | auto | `false` turns the model off even when a name is set |
| `AGENT_MAX_STEPS` | `2` | Follow-up checks the agent may add per run (0–5) |
| `AGENT_TIME_BUDGET_SECONDS` | `240` | No new follow-up after this (10–1800) |
| `RISK_RULES_PROFILE` | `official` | `provisional` shows labelled, unapproved scores |
| `TESSERACT_CMD` | auto | Path to `tesseract.exe`, if it isn't in the default folder |

Existing ones used: `EVIDENCE_STORAGE_DIR`, `INVESTIGATION_TIMEOUT_SECONDS`, `MAX_REDIRECTS`,
`ALLOWED_ORIGINS`, `DATABASE_URL`. These should be added to `.env.example` after team review.
