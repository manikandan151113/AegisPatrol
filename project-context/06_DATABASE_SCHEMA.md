# 06 — Database Schema

> **Status:** Proposed Specification — Owned by **Person A** (`backend/database/`), coordinated with **Person B** and **Person C**.  
> **Engine:** SQLite (local-first; `.db`/`.sqlite` files are gitignored).  
> **Identifiers:** All primary keys and foreign keys use UUIDv4 stored as `TEXT` (36 chars). Timestamps use ISO-8601 UTC `TEXT`. JSON payloads use `TEXT` (JSON-serialized).

---

## 1. Entity Relationship Diagram

```mermaid
erDiagram
    complaints ||--o{ indicators : "yields"
    indicators ||--o{ investigations : "triggers"
    investigations ||--o{ findings : "produces"
    investigations ||--o{ evidence : "captures"
    findings }o--o{ evidence : "linked_via_evidence_ids"
    investigations ||--o{ risk_assessments : "evaluated_by"
    investigations ||--o{ officer_reviews : "reviewed_in"
    risk_assessments ||--o{ officer_reviews : "referenced_by"
    audit_logs }o--|| complaints : "audits_optional"
```

---

## 2. Table Definitions

### 2.1 `complaints`

| Column | Data Type | Key / Constraint | Nullable | Notes |
| --- | --- | --- | --- | --- |
| `id` | `TEXT` | `PRIMARY KEY` | `NO` | UUIDv4 |
| `external_reference_id` | `TEXT` | `UNIQUE` | `YES` | `TBD` official NCRP acknowledgement/reference ID |
| `source_type` | `TEXT` | — | `NO` | `synthetic`, `manual_upload`, `ncrp_export_tbd` |
| `incident_summary` | `TEXT` | — | `NO` | Complaint narrative |
| `raw_payload_json` | `TEXT` | — | `NO` | Original structured fields (`TBD` official NCRP columns) |
| `reported_at` | `TEXT` | — | `YES` | ISO-8601 UTC |
| `ingested_at` | `TEXT` | — | `NO` | ISO-8601 UTC |

- **Indexes:** `idx_complaints_external_ref` on `(external_reference_id)`, `idx_complaints_ingested_at` on `(ingested_at)`.

---

### 2.2 `indicators`

| Column | Data Type | Key / Constraint | Nullable | Notes |
| --- | --- | --- | --- | --- |
| `id` | `TEXT` | `PRIMARY KEY` | `NO` | UUIDv4 |
| `complaint_id` | `TEXT` | `FOREIGN KEY -> complaints(id)` | `NO` | Source complaint |
| `indicator_type` | `TEXT` | — | `NO` | `url`, `domain`, `ip`, `upi_id`, `bank_account`, `phone`, `email`, `crypto_wallet`, `tbd_other` |
| `raw_value` | `TEXT` | — | `NO` | As extracted |
| `normalized_value` | `TEXT` | — | `NO` | Canonicalized value |
| `dedup_hash` | `TEXT` | — | `NO` | SHA-256 of `(indicator_type, normalized_value)` |
| `extraction_source` | `TEXT` | — | `NO` | `deterministic_parser` or `llm_assisted` |
| `extraction_confidence` | `REAL` | — | `YES` | `0.0`–`1.0` |
| `metadata_json` | `TEXT` | — | `YES` | Extra attributes |
| `first_seen_at` | `TEXT` | — | `NO` | ISO-8601 UTC |

- **Unique Constraints:** `uq_indicators_complaint_dedup` on `(complaint_id, dedup_hash)`.
- **Indexes:** `idx_indicators_dedup_hash` on `(dedup_hash)`, `idx_indicators_type_norm` on `(indicator_type, normalized_value)`.

---

### 2.3 `investigations`

| Column | Data Type | Key / Constraint | Nullable | Notes |
| --- | --- | --- | --- | --- |
| `id` | `TEXT` | `PRIMARY KEY` | `NO` | UUIDv4 |
| `indicator_id` | `TEXT` | `FOREIGN KEY -> indicators(id)` | `NO` | Investigated indicator |
| `target_url` | `TEXT` | — | `NO` | Validated `http`/`https` target |
| `status` | `TEXT` | — | `NO` | `PENDING`, `IN_PROGRESS`, `COMPLETED`, `FAILED`, `BLOCKED` |
| `failure_reason` | `TEXT` | — | `YES` | Populated on `FAILED` or `BLOCKED` (e.g. SSRF) |
| `started_at` | `TEXT` | — | `NO` | ISO-8601 UTC |
| `completed_at` | `TEXT` | — | `YES` | ISO-8601 UTC |

- **Indexes:** `idx_investigations_indicator` on `(indicator_id)`, `idx_investigations_status` on `(status)`.

---

### 2.4 `findings`

| Column | Data Type | Key / Constraint | Nullable | Notes |
| --- | --- | --- | --- | --- |
| `id` | `TEXT` | `PRIMARY KEY` | `NO` | UUIDv4 |
| `investigation_id` | `TEXT` | `FOREIGN KEY -> investigations(id)` | `NO` | Parent investigation |
| `category` | `TEXT` | — | `NO` | `website`, `infrastructure`, `payment` |
| `criterion_code` | `TEXT` | — | `NO` | Rule / `TBD` official criterion ID |
| `title` | `TEXT` | — | `NO` | Short summary |
| `status` | `TEXT` | — | `NO` | `PRESENT`, `ABSENT`, `NOT_ASSESSABLE` |
| `not_assessable_reason` | `TEXT` | — | `YES` | Required when `status = 'NOT_ASSESSABLE'` |
| `severity_hint` | `TEXT` | — | `YES` | `low`, `medium`, `high`, `critical`, `unknown` |
| `evidence_ids_json` | `TEXT` | — | `NO` | JSON array of linked `evidence.id` UUIDs |
| `details_json` | `TEXT` | — | `NO` | Structured finding details |
| `created_at` | `TEXT` | — | `NO` | ISO-8601 UTC |

- **Unique Constraints:** `uq_findings_inv_criterion` on `(investigation_id, category, criterion_code)`.
- **Indexes:** `idx_findings_investigation` on `(investigation_id)`, `idx_findings_category` on `(category)`.

---

### 2.5 `evidence`

| Column | Data Type | Key / Constraint | Nullable | Notes |
| --- | --- | --- | --- | --- |
| `id` | `TEXT` | `PRIMARY KEY` | `NO` | UUIDv4 |
| `investigation_id` | `TEXT` | `FOREIGN KEY -> investigations(id)` | `NO` | Parent investigation |
| `artifact_type` | `TEXT` | — | `NO` | `html_snapshot`, `http_headers`, `tls_certificate`, `dns_record`, `whois_record`, `screenshot`, `payment_page_dom`, `redirect_chain` |
| `storage_path` | `TEXT` | `UNIQUE` | `NO` | Relative path under `evidence/` |
| `sha256_hash` | `TEXT` | — | `NO` | 64-char hex digest for integrity verification |
| `byte_size` | `INTEGER` | — | `NO` | Artifact size in bytes |
| `collection_method` | `TEXT` | — | `NO` | Passive collection method used |
| `verification_status` | `TEXT` | — | `NO` | `VERIFIED`, `UNVERIFIED`, `CORRUPTED` |
| `collected_at` | `TEXT` | — | `NO` | ISO-8601 UTC |

- **Indexes:** `idx_evidence_investigation` on `(investigation_id)`, `idx_evidence_sha256` on `(sha256_hash)`.

---

### 2.6 `risk_assessments`

| Column | Data Type | Key / Constraint | Nullable | Notes |
| --- | --- | --- | --- | --- |
| `id` | `TEXT` | `PRIMARY KEY` | `NO` | UUIDv4 |
| `investigation_id` | `TEXT` | `FOREIGN KEY -> investigations(id)` | `NO` | Assessed investigation |
| `website_score_pct` | `REAL` | — | `YES` | Deterministic website risk % (`0`–`100`) |
| `website_coverage_pct` | `REAL` | — | `NO` | % of website criteria that were assessable |
| `website_risk_band` | `TEXT` | — | `NO` | `LOW`, `MEDIUM`, `HIGH`, `CRITICAL`, `INSUFFICIENT_DATA` |
| `payment_score_pct` | `REAL` | — | `YES` | Deterministic payment risk % (`0`–`100`) |
| `payment_coverage_pct` | `REAL` | — | `NO` | % of payment criteria that were assessable |
| `payment_risk_band` | `TEXT` | — | `NO` | `LOW`, `MEDIUM`, `HIGH`, `CRITICAL`, `INSUFFICIENT_DATA` |
| `model_confidence` | `REAL` | — | `YES` | Optional LLM confidence, strictly separate from risk % |
| `breakdown_json` | `TEXT` | — | `NO` | Per-criterion weights, statuses, and `not_assessable` list |
| `scoring_version` | `TEXT` | — | `NO` | Version tag of scoring rules |
| `assessed_at` | `TEXT` | — | `NO` | ISO-8601 UTC |

- **Indexes:** `idx_risk_investigation` on `(investigation_id)`.

---

### 2.7 `officer_reviews`

| Column | Data Type | Key / Constraint | Nullable | Notes |
| --- | --- | --- | --- | --- |
| `id` | `TEXT` | `PRIMARY KEY` | `NO` | UUIDv4 |
| `investigation_id` | `TEXT` | `FOREIGN KEY -> investigations(id)` | `NO` | Reviewed investigation |
| `risk_assessment_id` | `TEXT` | `FOREIGN KEY -> risk_assessments(id)` | `NO` | Reviewed risk snapshot |
| `reviewer_id` | `TEXT` | — | `NO` | Human officer identifier |
| `decision` | `TEXT` | — | `NO` | `APPROVE_ESCALATION`, `REQUEST_MORE_EVIDENCE`, `DISMISS`, `HOLD` |
| `rationale` | `TEXT` | — | `NO` | Officer's written justification |
| `approved_official_action` | `INTEGER` | — | `NO` | Boolean (`0` or `1`); must be `1` for any external action |
| `reviewed_at` | `TEXT` | — | `NO` | ISO-8601 UTC |

- **Indexes:** `idx_reviews_investigation` on `(investigation_id)`, `idx_reviews_reviewer` on `(reviewer_id)`.

---

### 2.8 `audit_logs`

| Column | Data Type | Key / Constraint | Nullable | Notes |
| --- | --- | --- | --- | --- |
| `id` | `TEXT` | `PRIMARY KEY` | `NO` | UUIDv4 |
| `actor_type` | `TEXT` | — | `NO` | `system`, `officer`, `api` |
| `actor_id` | `TEXT` | — | `NO` | Module name or officer ID |
| `action` | `TEXT` | — | `NO` | e.g., `COMPLAINT_UPLOADED`, `SSRF_BLOCKED`, `REVIEW_SUBMITTED` |
| `entity_type` | `TEXT` | — | `YES` | Target table name |
| `entity_id` | `TEXT` | — | `YES` | Target UUID |
| `details_json` | `TEXT` | — | `YES` | Non-PII event metadata |
| `created_at` | `TEXT` | — | `NO` | ISO-8601 UTC |

- **Indexes:** `idx_audit_entity` on `(entity_type, entity_id)`, `idx_audit_created_at` on `(created_at)`.

---

## 3. Retention & Hygiene Considerations

- **Local-First Storage:** SQLite database files remain strictly local and are excluded by `.gitignore`.
- **Evidence Integrity:** Deleting an `evidence` row must follow an explicit retention policy (`TBD` official retention period); never orphan raw files without audit logging.
- **PII Minimization:** Do not log raw complaint PII in `audit_logs.details_json`.
- **Append-Only Audit Trail:** `audit_logs` and `officer_reviews` should be treated as append-only records.
