# Person B — Deterministic Payment Indicator Extraction (Phase B2.2)

## 1. Objective
Provide a local-first, passive, deterministic payment indicator extraction engine under `backend/investigation/` that inspects already-collected website content, extracts candidate payment indicators, normalizes and deduplicates them, preserves full evidence provenance, and integrates with the Phase B2.1 `EvidenceStore`.

## 2. Architecture & Module Responsibilities

| Module | Responsibility |
| --- | --- |
| `payment_models.py` | Pydantic v2 models (`ExtractedPaymentIndicator`, `PaymentExtractionResult`, `PaymentExtractionSummary`, `PaymentExtractionError`, `StructuredOcrInput`) and enums (`IndicatorType`, `ExtractionStatus`, `ExtractionMethod`, `SourceType`) |
| `payment_patterns.py` | Centralised, bounded, pre-compiled regexes and configurable provider/keyword definitions |
| `payment_normalizer.py` | Deterministic trimming, UPI ID/URI parsing, IFSC/bank normalization, payment URL resolution (IDN/punycode safe), crypto case handling, bounded context snippets, and provenance-preserving deduplication |
| `payment_extractor.py` | Core offline extractor using stdlib `HTMLParser` over visible text, HTML snapshots, anchor `href` attributes, read-only form metadata, and optional pre-existing `StructuredOcrInput` |
| `payment_service.py` | `PaymentExtractionService` orchestrating extraction over B1 `InvestigationResult`, single-read source SHA-256 verification via `verify_and_read_evidence()`, and optional `PAYMENT_ANALYSIS_JSON` artifact persistence via `EvidenceStore` |

## 3. Supported Indicator Types
All results represent **observed candidate strings only** — never fraud determinations, active account verification, or ownership claims:

- `upi_id` — UPI/VPA candidates (e.g., `demo@upi`, `merchant123@okaxis`; synthetic `examplebank` and duplicate `ibl` removed from `KNOWN_UPI_HANDLES`; ordinary emails like `help@example.com` are excluded).
- `upi_uri` — `upi://pay?...` URIs parsed strictly passively (`pa`, `pn`, `am`, `cu`, `tn`, `tr`, `mc`, `mode`, `orgid`) with strict UTF-8 percent-decoding (`INVALID_UTF8_PERCENT_ENCODING` warning emitted on invalid byte sequences like `%FF`). Never opened or launched.
- `ifsc_candidate` — RBI-formatted 11-character IFSC-like strings (e.g., `TEST0001234`).
- `bank_account_candidate` — 9–18 digit numbers extracted **only** when bank-account context supports the match and phone/order/invoice/tracking context is absent.
- `payment_url` — `http`/`https` URLs containing token-bounded payment terms (relative URLs resolved against `source_url`; `javascript:`, `data:`, `vbscript:`, `file:` rejected).
- `payment_provider_ref` — Configurable provider keyword references (neutral observation, separate from risk assessment).
- `crypto_wallet_candidate` — Explicit bounded formats (`btc_bech32`, `evm`, context-gated `btc_base58` and `tron_trc20`). No blockchain lookups or ownership claims.
- `payment_keyword` — Contextual payment terminology observations.

## 4. Synthetic Example
```python
from uuid import uuid4
from backend.investigation.payment_extractor import extract_payment_indicators

res = extract_payment_indicators(
    investigation_id=uuid4(),
    source_url="https://shop.example.test/pay",
    visible_text="Pay via UPI: demo@upi",
    html_content='<a href="upi://pay?pa=sample.store@paytm&pn=Sample%20Store">Pay</a>',
)
```

## 5. Normalization & Deduplication
- Trims whitespace and surrounding punctuation; preserves `original_value` separately from `normalized_value`.
- Lowercases UPI IDs and `http`/`https` schemes/hosts (IDNA/punycode safe); uppercases IFSC candidates; keeps digits only for bank account candidates; preserves case for Base58/TRC20 crypto candidates.
- Deduplicates by `(indicator_type, normalized_value)`, merging `evidence_ids`, `source_types_seen`, keeping earliest UTC `first_observed_at` and highest `confidence`.

## 6. Evidence Provenance & Status Handling
- Links extracted indicators to their originating `evidence_id` UUIDs, `source_url`, `source_type`, `extraction_method`, and bounded `context` (max 300 chars).
- Optional `persist_artifact=True` stores structured JSON under `evidence/investigations/{investigation_id}/payment/{evidence_id}.json` using additive internal `ArtifactType.PAYMENT_ANALYSIS_JSON` (`"payment_analysis_json"`, not raw `PAYMENT_PAGE_DOM`; coordinate before adding to shared `05_API_CONTRACT.md`) with real SHA-256 hashing and `evidence_artifact_byte_size` (`signature_status = "NOT_CONFIGURED"`).
- Optional `verify_source_evidence=True` runs single-read `verify_and_read_evidence()` before reading HTML snapshots; corrupted/missing snapshots are **not** ingested and produce `PARTIAL` status with explicit `evidence_id`-scoped errors.
- Status mapping to `05_API_CONTRACT.md`:
  - `COMPLETED` → `COMPLETED`
  - `PARTIAL` → `COMPLETED_PARTIAL` (preserving `errors[]` and `sources_unavailable[]`)
  - `FAILED` → `FAILED`
  - `NOT_RUN` → `PENDING`

## 7. Security Boundaries & Deferred Features
- Zero network calls, zero JS execution, zero form submissions, zero URI launching, zero `eval`/`exec`/`subprocess`, zero cloud/LLM API calls.
- `<script>`, `<style>`, `<noscript>` bodies and `type="password"` input values are skipped.
- **Deferred (Not Implemented in B2.2):** The official 16 payment red-flag definitions/weights (`TBD` in `project-context/10_PAYMENT_RED_FLAGS.md`), fraud scoring, and blockchain/gateway account verification. *(Note: Local QR decoding and offline OCR adapter integration were added in Phase B2.3 — see `PERSON_B_VISUAL_EVIDENCE.md`.)*

## 8. Running Tests
```powershell
$env:PYTHONPATH = "E:\tnp"
.\.venv\Scripts\python.exe -m pytest tests/unit/test_payment_*.py -v
```
