# 08 — Evidence Requirements

> **Owner:** Person B (`backend/evidence/`), linked with Person A (`backend/database/`) and Person C (`frontend/`).

## Core Requirements
- **Traceability:** Every `PRESENT` or `ABSENT` finding should reference one or more `evidence_id` UUIDs when an artifact was captured.
- **Integrity Hashing:** Compute `sha256_hash` (64-char lowercase hex) and `byte_size` at capture time; store metadata in the `evidence` table.
- **Verification (`VERIFIED | UNVERIFIED | CORRUPTED`):** Re-compute SHA-256 against the file on disk before risk reporting or officer review.
- **Supported Artifact Types:** `html_snapshot`, `http_headers`, `tls_certificate`, `dns_record`, `whois_record`, `screenshot`, `payment_page_dom`, `redirect_chain`.
- **Storage Hygiene:** Save artifacts under `evidence/<investigation_id>/<evidence_id>.<ext>`. `evidence/*` is gitignored except `evidence/.gitkeep`.
- **Retention Policy:** `TBD` (must align with official NCRP / local cyber-unit retention rules).
