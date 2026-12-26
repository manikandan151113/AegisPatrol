# 03 — System Architecture

> **Status:** Proposed Specification — Requires team approval before implementation.

---

## 1. End-to-End Cyber Patrolling Workflow

AegisPatrol executes a 12-stage local-first pipeline:

```mermaid
flowchart LR
    A[1. NCRP Upload] --> B[2. Extraction]
    B --> C[3. Normalization]
    C --> D[4. Deduplication]
    D --> E[5. Historical Correlation]
    E --> F[6. Passive Investigation]
    F --> G[7. Payment Analysis]
    G --> H[8. Red-Flag Evaluation]
    H --> I[9. Risk Scoring]
    I --> J[10. Evidence Verification]
    J --> K[11. Officer Review]
    K --> L[12. Report Generation]
```

### Stage-by-Stage Breakdown & Ownership

| Stage | Description | Owner | Processing Type |
| --- | --- | --- | --- |
| **1. NCRP Upload** | Ingest complaint CSV/JSON (`TBD` official NCRP schema) into `complaints` | Person A | Deterministic |
| **2. Extraction** | Extract URLs, domains, IPs, UPI IDs, phones, emails, bank/crypto strings | Person A | Deterministic + optional LLM-assisted |
| **3. Normalization** | Canonicalize URLs/domains (punycode, defanging reversal, lowercase host) | Person A | Deterministic |
| **4. Deduplication** | Compute SHA-256 `dedup_hash` over `(indicator_type, normalized_value)` | Person A | Deterministic |
| **5. Historical Correlation** | Match `dedup_hash` against prior `complaints` & `investigations` | Person A | Deterministic |
| **6. Passive Investigation** | SSRF-guarded HTTP/DNS/TLS/WHOIS & read-only page capture | Person B | Deterministic |
| **7. Payment Analysis** | Inspect DOM/text for payment gateways, UPI handles, QR/bank indicators | Person B | Deterministic + optional LLM-assisted |
| **8. Red-Flag Evaluation** | Evaluate website, infrastructure, and payment criteria (`PRESENT` / `ABSENT` / `NOT_ASSESSABLE`) | Person B | Deterministic (+ `TBD` official flags) |
| **9. Risk Scoring** | Compute separate Website & Payment scores + Coverage % over assessable criteria | Person A | Deterministic (LLM confidence kept separate) |
| **10. Evidence Verification** | Verify SHA-256 hashes of stored artifacts in `evidence/` | Person B | Deterministic |
| **11. Officer Review** | Analyst inspects evidence & scores in UI; records human approval decision | Person C (UI) / Person A (DB) | Human-in-the-Loop |
| **12. Report Generation** | Generate evidence-linked case summary (`docs/reports/`, gitignored) | Person C | Deterministic + optional LLM summary |

---

## 2. Deterministic vs. LLM-Assisted Separation

To preserve evidentiary integrity and auditability:

| Aspect | Deterministic Processing (Mandatory) | LLM-Assisted Interpretation (Optional / Advisory) |
| --- | --- | --- |
| **Indicator extraction** | Regex, URL/domain/UPI parsers | Disambiguating unstructured complaint narratives (`extraction_source = "llm_assisted"`) |
| **SSRF & security checks** | Strict scheme, IP range, DNS, and redirect validation | **Never** delegated to an LLM |
| **Evidence capture & hashing** | Raw artifact capture + SHA-256 digest | **Never** modified or synthesized by an LLM |
| **Risk scoring** | Weighted formula over `PRESENT` / `ABSENT` assessable criteria | Optional `model_confidence` or narrative explanation only — **never** alters deterministic `score_percentage` |
| **Official actions** | Requires explicit human `officer_reviews.approved_official_action = 1` | **Never** triggers autonomous enforcement |

---

## 3. Orchestration Boundary

- **Person C (`backend/orchestration/`)** coordinates multi-step flows across Person A's intelligence/database services and Person B's investigation/evidence services without duplicating business logic.
- **Shared Contracts (`backend/schemas/`)** define the Pydantic models exchanged between modules.
