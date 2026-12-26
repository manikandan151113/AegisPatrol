# Person B — Integration Guide for Person A & Person C

## 1. Module Ownership
Person B owns `backend/investigation/` and `backend/evidence/`:
- **Website Investigation & Egress Security (B1 + P0):** `url_safety.py` (`BoundedDnsResolver`), `egress_proxy.py` (`LocalEgressProxy`), `browser.py` (`WebsiteAccessState`, sanitized `http_headers` & `redirect_chain` artifacts), `website_analyzer.py`, `service.py`.
- **Infrastructure Intelligence (B2):** `infra_models.py`, `infra_dns.py`, `infra_tls.py`, `infra_hosting.py`, `infra_rdap.py`, `infra_service.py` (`InfrastructureInvestigationService`).
- **Evidence Infrastructure (B2.1 + Hardening):** `store.py`, `verifier.py`, `signing.py` (Ed25519 + `PublicKeyRing`), `manifest.py` (`manifest_v2`, hash-chained `AuditLogger`, checkpoints).
- **Payment, QR, OCR & 16-Slot Flags (B2.2–B2.4):** `payment_*.py`, `qr_*.py`, `ocr_*.py`, `visual_payment_service.py`, `payment_flag_*.py`.
- **Pipeline & Integration Adapters (B2.5 + Stage 6):** `person_b_pipeline.py`, `pipeline_models.py`, `persistence_adapter.py`, `api_adapter.py`.

## 2. Recommended Pipeline Entry Point
```python
from pathlib import Path
from uuid import uuid4
from backend.evidence import EvidenceStore
from backend.investigation import InvestigationRequest, PersonBPipeline
from backend.investigation.infra_service import InfrastructureInvestigationService

store = EvidenceStore(evidence_root=Path("evidence"))
infra = InfrastructureInvestigationService(evidence_store=store)
pipeline = PersonBPipeline(
    evidence_store=store,
    infra_service=infra,
    max_concurrent_investigations=2,
)
result = await pipeline.run(
    InvestigationRequest(indicator_id=uuid4(), target_url="https://example.com/"),
    run_infrastructure=True,
)
```
Pass `signature_provider=Ed25519SignatureProvider.from_pem_file(...)` when a signing key is provisioned outside Git. `run_infrastructure` defaults to `False` for backward compatibility with existing B2.5 callers.

## 3. FastAPI & SQLAlchemy Integration Seams (Zero Edits to Person A/C Files)
- **FastAPI Router (`backend/investigation/api_adapter.py`):**
  - `InvestigationApiController(pipeline, persistence=adapter)` exposes contract-aligned validation (`422`), SSRF block (`403`), timeout (`504`), persistence error (`500`), and bounded LRU result caching.
  - `build_investigation_router(controller)` imports FastAPI lazily (so Person B's `.venv` remains free of FastAPI) and mounts `POST /investigations` and `GET /investigations/{investigation_id}`.
  - Person A/C mount seam in `backend/main.py`: `app.include_router(build_investigation_router(controller), prefix="/api/v1")`.
- **SQLAlchemy Persistence (`backend/investigation/persistence_adapter.py`):**
  - `build_persistence_bundle(result)` produces immutable `DbInvestigationRow`, `DbFindingRow`, and `DbEvidenceRow` objects.
  - `SqlAlchemySessionAdapter(session_factory, investigation_model=..., finding_model=..., evidence_model=...)` persists atomically with rollback + `PersistenceError` on DB failure (never fake success).
  - Status mapping: `RUNNING` → `IN_PROGRESS`; `PARTIAL` preserved (requires shared contract approval).

## 4. Shared Contract Compatibility Notes (Pending Team Approval)
1. **`PARTIAL` status:** Not yet in `05_API_CONTRACT.md` / `06_DATABASE_SCHEMA.md`; Person A's `origin/feature/intelligence-engine` branch rejects `PARTIAL` with `409` and uses `str` IDs rather than `UUID`.
2. **Additive artifact types:** `payment_analysis_json`, `http_headers`, and `redirect_chain` should be approved in `05_API_CONTRACT.md`.
3. **Manifest & signature fields:** `hash_scope="manifest_v2"`, `signature_algorithm`, `signature_key_id`, `signature_key_version`, and `public_key_fingerprint` are additive internal fields.
4. **Criterion codes & risk scoring hazard:** Person B emits observational `WEB_*`, `INFRA_*`, and `PAYMENT_SLOT_01..16` codes. Person A's `risk_engine.py` **must not** apply a placeholder dynamic weight (e.g. `2.0`) to observational findings or treat `NOT_ASSESSABLE`/`UNCONFIGURED` as `ABSENT`.
5. **Cross-branch state (inspected read-only):** Person A's implementation resides on unmerged `origin/feature/intelligence-engine` (`da2ebe0`), and Person C's `integration/mainline` (`506dbce`) is behind `main` (`2675215`). No Person A/C files or `project-context/` contracts were modified by Person B.

## 5. Remaining External / Environment Dependencies
- Official 16 payment red-flag criteria & weights (`TBD`).
- Real `tesseract` OCR executable (absent on this Windows host).
- Live GitHub Actions `ubuntu-latest` CI run (pending approved push).
- Production container/OS egress firewall as defense-in-depth alongside `LocalEgressProxy`.
- External append-only storage for signed audit checkpoints and institutional key governance.
