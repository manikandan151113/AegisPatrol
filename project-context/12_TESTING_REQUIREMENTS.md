# 12 — Testing Requirements

## Test Directory Structure
- `tests/unit/` — Isolated module unit tests (Person A & Person B)
- `tests/integration/` — Cross-module pipeline tests (Person C)
- `tests/security/` — SSRF, private-IP/redirect blocking, passive-only, and secret-hygiene tests
- `tests/fixtures/` — Shared synthetic test fixtures (safe to commit)

## Mandatory Test Coverage Areas
1. **Intelligence & Normalization (Person A):** Indicator extraction, canonical normalization, `dedup_hash` stability, historical correlation.
2. **Risk Scoring (Person A):** Separate website & payment scores, `NOT_ASSESSABLE` excluded from denominator, coverage calculation, `INSUFFICIENT_DATA` edge case, `model_confidence` separation.
3. **SSRF & Passive Guardrails (Person B & Security):** Blocking `localhost`, `127.0.0.1`, RFC1918, `169.254.169.254`, `file://`, redirect-to-private-IP hops, and CAPTCHA `NOT_ASSESSABLE` handling.
4. **Evidence Integrity (Person B):** SHA-256 generation and `VERIFIED` / `CORRUPTED` detection.
5. **Orchestration & Officer Review (Person C):** End-to-end synthetic pipeline and `approved_official_action` enforcement.

## CI Behavior
`.github/workflows/tests.yml` runs Python `pytest` (when test files exist) and Node.js typecheck/build (when `frontend/package.json` exists).
