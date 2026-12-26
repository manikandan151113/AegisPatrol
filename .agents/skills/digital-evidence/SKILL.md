---
name: digital-evidence
description: Tamper-evident artifact preservation, SHA-256 hashing, manifest generation, and integrity verification for AegisPatrol Person B.
---

# Digital Evidence Skill

Use this skill when designing, implementing, or verifying `backend/evidence/`.

## 1. Evidence Identification & Storage Layout
- Assign every artifact a UUIDv4 `evidence_id` and link it to a valid UUIDv4 `investigation_id`.
- Organize artifacts safely under `evidence/investigations/{investigation_id}/`:
  - `screenshots/`
  - `page_content/`
  - `infrastructure/`
  - `payment/`
  - `manifests/`
  - `audit/`
- Enforce strict path-traversal protection: validate UUIDs and verify `Path.resolve()` remains inside the configured `EVIDENCE_STORAGE_DIR`.

## 2. Original Artifact Preservation
- Write raw captured bytes/text once; **never** silently overwrite or mutate original artifacts.
- Record `byte_size`, `artifact_type`, `collection_method`, and ISO-8601 UTC `collected_at` immediately at capture time.

## 3. SHA-256 Hashing & Verification
- Compute actual `sha256_hash` (64-char lowercase hex) from the exact stored bytes; never fabricate or hardcode hashes.
- Implement deterministic verification comparing the file on disk against the recorded digest:
  - Match -> `VERIFIED`
  - Missing/unreadable -> `UNVERIFIED`
  - Digest mismatch -> `CORRUPTED`
- Record every verification check in the audit log.

## 4. Manifests, Provenance & Audit Logging
- Generate an investigation manifest JSON listing all artifacts, hashes, timestamps, source URLs/collectors, and collection status (`COMPLETED`, `PARTIAL`, `FAILED`).
- Support optional digital signatures with clear key-management boundaries (never commit private signing keys).

## 5. Chain-of-Custody Limitations
- Explicitly document that a SHA-256 hash verifies **content integrity** against a previously recorded digest — it does **not** by itself prove external authenticity or legal admissibility without institutional chain-of-custody controls.
