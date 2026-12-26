# Person B — API Integration Guide (Phase B1)

## 1. Canonical Mapping (`project-context/05_API_CONTRACT.md`)

Person B's Phase B1 models (`backend/investigation/models.py`) align with the agreed architecture while preserving B1-specific diagnostics (`blocked_subrequests`, `errors`, `limitations`, `PARTIAL` status). Person C's orchestration layer (`backend/orchestration/`) and Person A's persistence layer (`backend/database/`) should use the explicit mapping below until a coordinated contract update is approved.

| Person B (`InvestigationResult`) | Canonical (`05_API_CONTRACT.md`) | Mapping / Preservation Rule |
| --- | --- | --- |
| `investigation_id` | `investigation_id` | Direct UUIDv4 |
| `indicator_id` | `indicator_id` | Direct UUIDv4 |
| `requested_url` | `target_url` | Direct string mapping |
| `collection_status` (`PENDING`, `RUNNING`, `COMPLETED`, `PARTIAL`, `FAILED`, `BLOCKED`) | `status` (`PENDING`, `IN_PROGRESS`, `COMPLETED`, `FAILED`, `BLOCKED`) | Map `RUNNING -> IN_PROGRESS`. For `PARTIAL`: **never** discard partial state; map `PARTIAL -> COMPLETED` at the canonical boundary **only** alongside `partial_collection: true` (or `errors[]` / `NOT_ASSESSABLE` findings) until `PARTIAL` is added to `05_API_CONTRACT.md` & `06_DATABASE_SCHEMA.md`. |
| `findings` | `website_findings` | Direct list of `WebsiteFinding` (`PRESENT`, `ABSENT`, `NOT_ASSESSABLE`) |
| `evidence` (`EvidenceMetadata`) | `evidence` (`EvidenceMetadata`) | Direct mapping (`evidence_id`, `investigation_id`, `artifact_type`, `storage_path`, `sha256_hash`, `byte_size`, `collected_at`, `collection_method`, `verification_status`). |
| `blocked_subrequests` | *(proposed extension)* | Preserve in `errors[]` (`SUBREQUEST_BLOCKED`) or extended `InvestigationResult` field. |
| `started_at`, `completed_at` | `started_at`, `completed_at` | Direct ISO-8601 UTC |

## 2. Proposed Canonical Contract Escalations (For Person A & Person C Approval)
Person B has **not** modified `project-context/05_API_CONTRACT.md`, `06_DATABASE_SCHEMA.md`, or `backend/schemas/`. We propose coordinating the following additions before Phase B5:
1. Add `PARTIAL` and `RUNNING` (or standardize `IN_PROGRESS`) to `investigations.status` in `05_API_CONTRACT.md` and `06_DATABASE_SCHEMA.md`.
2. Add optional `blocked_subrequests` and `errors` fields to `GET /api/v1/investigations/{investigation_id}` so security blocks during passive rendering remain visible to analysts.
3. Add `max_html_bytes` to `InvestigationOptions` in `05_API_CONTRACT.md` if exposed via API.
