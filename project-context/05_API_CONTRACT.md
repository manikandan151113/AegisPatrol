# 05 — API Contract

> **Status:** Proposed Specification — Requires team approval before implementation.  
> **Conventions:** All IDs are UUIDv4 strings (`UUID`). Timestamps are ISO-8601 UTC (`datetime`). All schemas are Pydantic v2-compatible. Fields dependent on official NCRP or payment-red-flag specifications are explicitly marked `TBD`.

---

## 1. Common Schemas & Error Contract

### 1.1 Standard Error Response

Returned on all `4xx` and `5xx` responses.

```json
{
  "error": {
    "code": "VALIDATION_ERROR",
    "message": "Human-readable summary of the error.",
    "details": [
      {
        "field": "target_url",
        "reason": "Private or loopback IP targets are blocked by SSRF policy."
      }
    ],
    "request_id": "550e8400-e29b-41d4-a716-446655440000",
    "timestamp": "2026-12-26T06:51:04Z"
  }
}
```

| Error Code | HTTP Status | Description |
| --- | --- | --- |
| `VALIDATION_ERROR` | `422` | Request payload or query parameter failed Pydantic validation. |
| `INVALID_FILE_FORMAT` | `400` | Uploaded file is empty, malformed, or unsupported. |
| `NOT_FOUND` | `404` | Requested UUID resource does not exist. |
| `SSRF_BLOCKED` | `403` | Target URL resolves to localhost, private IP, link-local, or blocked scheme. |
| `INVESTIGATION_TIMEOUT` | `504` | Passive target fetch exceeded configured timeout. |
| `CONFLICT` | `409` | Duplicate or invalid state transition (e.g., review on incomplete investigation). |
| `INTERNAL_ERROR` | `500` | Unexpected server error (stack traces never exposed). |

---

### 1.2 Shared Core Models

#### Normalized Indicator (`NormalizedIndicator`)

Owned by **Person A** (in coordination with **Person B** via `backend/schemas/`).

```json
{
  "indicator_id": "UUID",
  "complaint_id": "UUID",
  "indicator_type": "url | domain | ip | upi_id | bank_account | phone | email | crypto_wallet | tbd_other",
  "raw_value": "https://example-fraud.tld/pay?ref=123",
  "normalized_value": "example-fraud.tld",
  "dedup_hash": "sha256-hex-string",
  "extraction_source": "deterministic_parser | llm_assisted",
  "extraction_confidence": 0.95,
  "first_seen_at": "datetime",
  "metadata": {
    "tbd_ncrp_field_mapping": "TBD (requires official NCRP schema)"
  }
}
```

#### Evidence Metadata (`EvidenceMetadata`)

Owned by **Person B** (`backend/evidence/`, shared via `backend/schemas/`).

```json
{
  "evidence_id": "UUID",
  "investigation_id": "UUID",
  "finding_id": "UUID | null",
  "artifact_type": "html_snapshot | http_headers | tls_certificate | dns_record | whois_record | screenshot | payment_page_dom | redirect_chain",
  "storage_path": "evidence/<investigation_id>/<evidence_id>.json",
  "sha256_hash": "64-char-hex-string",
  "byte_size": 14820,
  "collected_at": "datetime",
  "collection_method": "passive_http | passive_dns | passive_tls | headless_render_readonly",
  "verification_status": "VERIFIED | UNVERIFIED | CORRUPTED"
}
```

#### Finding Sub-Models (`WebsiteFinding`, `InfrastructureFinding`, `PaymentFinding`)

Owned by **Person B** (`backend/investigation/`, shared via `backend/schemas/`).

- **Assessment Status Enum**: `PRESENT | ABSENT | NOT_ASSESSABLE`
  - `NOT_ASSESSABLE` must **never** be treated as `ABSENT` or proof of safety.

```json
{
  "finding_id": "UUID",
  "investigation_id": "UUID",
  "category": "website | infrastructure | payment",
  "criterion_code": "TBD_OR_LOCAL_RULE_ID",
  "title": "Human-readable finding title",
  "status": "PRESENT | ABSENT | NOT_ASSESSABLE",
  "not_assessable_reason": "string | null",
  "severity_hint": "low | medium | high | critical | unknown",
  "evidence_ids": ["UUID"],
  "details": {}
}
```

- **Website Findings (`category = "website"`)**: `details` includes passive page title, meta tags, redirect chain, form presence (read-only), brand impersonation cues, and `TBD` official NCRP website indicators.
- **Infrastructure Findings (`category = "infrastructure"`)**: `details` includes DNS A/AAAA/MX/TXT records, TLS certificate issuer/validity, ASN/hosting provider, domain age (`WHOIS`), and `TBD` infrastructure criteria.
- **Payment Findings (`category = "payment"`)**: `details` includes detected payment gateways, UPI handles/QR indicators, bank/wallet strings, and `TBD` official payment red-flag attributes (`project-context/10_PAYMENT_RED_FLAGS.md`).

#### Risk Score & Coverage Models (`WebsiteRiskScore`, `PaymentRiskScore`)

Owned by **Person A** (`backend/intelligence/`, `backend/api/risk.py`).

```json
{
  "website_risk": {
    "score_percentage": 72.5,
    "risk_band": "HIGH",
    "assessable_criteria_count": 8,
    "total_criteria_count": 12,
    "coverage_percentage": 66.7,
    "not_assessable_criteria": ["CRIT_WHOIS_AGE"],
    "model_confidence": null,
    "linked_evidence_ids": ["UUID"]
  },
  "payment_risk": {
    "score_percentage": 80.0,
    "risk_band": "HIGH",
    "assessable_criteria_count": 4,
    "total_criteria_count": 6,
    "coverage_percentage": 66.7,
    "not_assessable_criteria": ["TBD_PAY_05", "TBD_PAY_06"],
    "model_confidence": null,
    "linked_evidence_ids": ["UUID"]
  }
}
```

---

## 2. Endpoints

### Endpoint Summary Table

| Method | URL | Summary | Owner |
| --- | --- | --- | --- |
| `POST` | `/api/v1/complaints/upload` | Upload NCRP-style complaint batch/record | Person A |
| `POST` | `/api/v1/intelligence/extract` | Extract & normalize indicators from complaint | Person A |
| `GET` | `/api/v1/intelligence/correlate/{indicator_id}` | Historical correlation for normalized indicator | Person A |
| `POST` | `/api/v1/investigations` | Trigger passive investigation for an indicator/URL | Person B (via Person C orchestration) |
| `GET` | `/api/v1/investigations/{investigation_id}` | Retrieve investigation result, findings & evidence | Person B / Person C |
| `POST` | `/api/v1/risk/score/{investigation_id}` | Compute/retrieve website & payment risk scores | Person A |
| `POST` | `/api/v1/reviews` | Submit human officer review & approval decision | Person C (UI/orchestration) + Person A (persistence) |
| `GET` | `/api/v1/health` | Service health check | Person C |

---

### 2.1 Upload Complaint

- **Method & URL:** `POST /api/v1/complaints/upload`
- **Owner:** Person A (`backend/api/complaints.py`)
- **Request Body** (`multipart/form-data` or JSON):
  - `file`: CSV/JSON file (synthetic or authorized local dataset) OR `complaint_payload` JSON:
    ```json
    {
      "external_reference_id": "TBD_NCRP_ACK_NO",
      "incident_summary": "Text description of reported cyber fraud.",
      "reported_at": "2026-12-25T10:00:00Z",
      "raw_fields": {
        "tbd_ncrp_schema_fields": "TBD (requires official NCRP schema)"
      }
    }
    ```
- **Response Body (`201 Created`):**
  ```json
  {
    "complaint_id": "UUID",
    "external_reference_id": "TBD_NCRP_ACK_NO",
    "ingestion_status": "STORED",
    "record_count": 1,
    "created_at": "datetime"
  }
  ```
- **Validation Rules:** Non-empty payload; max file size configurable via `.env`; reject unsupported MIME types; strip/avoid logging raw PII.
- **Possible Errors:** `400 INVALID_FILE_FORMAT`, `422 VALIDATION_ERROR`, `500 INTERNAL_ERROR`.

---

### 2.2 Extract & Normalize Indicators

- **Method & URL:** `POST /api/v1/intelligence/extract`
- **Owner:** Person A (`backend/api/intelligence.py`)
- **Request Body:**
  ```json
  {
    "complaint_id": "UUID",
    "use_llm_assist": false
  }
  ```
- **Response Body (`200 OK`):**
  ```json
  {
    "complaint_id": "UUID",
    "extracted_count": 2,
    "deduplicated_count": 2,
    "indicators": [
      {
        "indicator_id": "UUID",
        "complaint_id": "UUID",
        "indicator_type": "url",
        "raw_value": "hxxps://example-fraud.tld/login",
        "normalized_value": "https://example-fraud.tld/login",
        "dedup_hash": "sha256-hex-string",
        "extraction_source": "deterministic_parser",
        "extraction_confidence": 1.0,
        "first_seen_at": "datetime",
        "metadata": {}
      }
    ]
  }
  ```
- **Validation Rules:** `complaint_id` must be valid UUID and exist in `complaints`.
- **Possible Errors:** `404 NOT_FOUND`, `422 VALIDATION_ERROR`, `500 INTERNAL_ERROR`.

---

### 2.3 Historical Correlation

- **Method & URL:** `GET /api/v1/intelligence/correlate/{indicator_id}`
- **Owner:** Person A (`backend/api/intelligence.py`)
- **Request Body:** None (path parameter `indicator_id: UUID`).
- **Response Body (`200 OK`):**
  ```json
  {
    "indicator_id": "UUID",
    "normalized_value": "example-fraud.tld",
    "dedup_hash": "sha256-hex-string",
    "total_linked_complaints": 3,
    "linked_complaint_ids": ["UUID"],
    "prior_investigation_ids": ["UUID"],
    "first_seen_at": "datetime",
    "last_seen_at": "datetime"
  }
  ```
- **Validation Rules:** `indicator_id` must be valid UUID.
- **Possible Errors:** `404 NOT_FOUND`, `422 VALIDATION_ERROR`, `500 INTERNAL_ERROR`.

---

### 2.4 Start Passive Investigation

- **Method & URL:** `POST /api/v1/investigations`
- **Owner:** Person B (`backend/investigation/`), orchestrated via Person C (`backend/orchestration/`)
- **Request Body:**
  ```json
  {
    "indicator_id": "UUID",
    "target_url": "https://example-fraud.tld",
    "options": {
      "capture_screenshot": true,
      "max_redirects": 5,
      "timeout_seconds": 30
    }
  }
  ```
- **Response Body (`202 Accepted` or `200 OK`):**
  ```json
  {
    "investigation_id": "UUID",
    "indicator_id": "UUID",
    "target_url": "https://example-fraud.tld",
    "status": "COMPLETED | IN_PROGRESS | FAILED | BLOCKED",
    "started_at": "datetime",
    "completed_at": "datetime | null"
  }
  ```
- **Validation Rules:**
  - Scheme must be `http` or `https` only.
  - SSRF check mandatory: reject `localhost`, `127.0.0.0/8`, `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `169.254.0.0/16`, `::1`, and private DNS resolutions.
  - `max_redirects <= 5`, `timeout_seconds <= 60`.
- **Possible Errors:** `403 SSRF_BLOCKED`, `404 NOT_FOUND`, `422 VALIDATION_ERROR`, `504 INVESTIGATION_TIMEOUT`, `500 INTERNAL_ERROR`.

---

### 2.5 Get Investigation Result

- **Method & URL:** `GET /api/v1/investigations/{investigation_id}`
- **Owner:** Person B (`backend/investigation/`, `backend/evidence/`) & Person C (`backend/orchestration/`)
- **Request Body:** None (path parameter `investigation_id: UUID`).
- **Response Body (`200 OK`):**
  ```json
  {
    "investigation_id": "UUID",
    "indicator_id": "UUID",
    "target_url": "https://example-fraud.tld",
    "status": "COMPLETED",
    "website_findings": [],
    "infrastructure_findings": [],
    "payment_findings": [],
    "evidence": [],
    "started_at": "datetime",
    "completed_at": "datetime"
  }
  ```
- **Validation Rules:** `investigation_id` must be valid UUID.
- **Possible Errors:** `404 NOT_FOUND`, `422 VALIDATION_ERROR`, `500 INTERNAL_ERROR`.

---

### 2.6 Compute / Get Risk Score

- **Method & URL:** `POST /api/v1/risk/score/{investigation_id}`
- **Owner:** Person A (`backend/api/risk.py`, `backend/intelligence/`)
- **Request Body:** Optional `{ "recalculate": false }`.
- **Response Body (`200 OK`):**
  ```json
  {
    "risk_assessment_id": "UUID",
    "investigation_id": "UUID",
    "website_risk": {
      "score_percentage": 72.5,
      "risk_band": "HIGH",
      "assessable_criteria_count": 8,
      "total_criteria_count": 12,
      "coverage_percentage": 66.7,
      "not_assessable_criteria": ["CRIT_WHOIS_AGE"],
      "model_confidence": 0.81,
      "linked_evidence_ids": ["UUID"]
    },
    "payment_risk": {
      "score_percentage": 80.0,
      "risk_band": "HIGH",
      "assessable_criteria_count": 4,
      "total_criteria_count": 6,
      "coverage_percentage": 66.7,
      "not_assessable_criteria": ["TBD_PAY_05", "TBD_PAY_06"],
      "model_confidence": null,
      "linked_evidence_ids": ["UUID"]
    },
    "scoring_version": "0.1.0-tbd",
    "assessed_at": "datetime"
  }
  ```
- **Validation Rules:** Investigation must exist and be `COMPLETED`. `model_confidence` is optional and strictly separated from `score_percentage`.
- **Possible Errors:** `404 NOT_FOUND`, `409 CONFLICT`, `422 VALIDATION_ERROR`, `500 INTERNAL_ERROR`.

---

### 2.7 Officer Review (Human-in-the-Loop Approval)

- **Method & URL:** `POST /api/v1/reviews`
- **Owner:** Person C (`backend/orchestration/`, `frontend/`) + Person A (`backend/database/`)
- **Request Body:**
  ```json
  {
    "investigation_id": "UUID",
    "risk_assessment_id": "UUID",
    "reviewer_id": "officer-badge-or-local-id",
    "decision": "APPROVE_ESCALATION | REQUEST_MORE_EVIDENCE | DISMISS | HOLD",
    "rationale": "Verified evidence artifacts support escalation.",
    "approved_official_action": false
  }
  ```
- **Response Body (`201 Created`):**
  ```json
  {
    "review_id": "UUID",
    "investigation_id": "UUID",
    "risk_assessment_id": "UUID",
    "reviewer_id": "officer-badge-or-local-id",
    "decision": "APPROVE_ESCALATION",
    "rationale": "Verified evidence artifacts support escalation.",
    "approved_official_action": false,
    "reviewed_at": "datetime"
  }
  ```
- **Validation Rules:** `decision` must be a valid enum; `rationale` non-empty; no automated enforcement action may occur without explicit `approved_official_action = true` and human officer `reviewer_id`.
- **Possible Errors:** `404 NOT_FOUND`, `409 CONFLICT`, `422 VALIDATION_ERROR`, `500 INTERNAL_ERROR`.
