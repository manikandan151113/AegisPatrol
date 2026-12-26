# Person B — Local Setup & Execution Guide

## 1. Prerequisites
- Python 3.11+ baseline (verified on Windows 11 with Python 3.13.17)
- Git branch: `feature/investigation-engine`
- Optional local system binary: **Tesseract OCR** (`tesseract` on `PATH` or trusted `TESSERACT_CMD` env var) for real OCR extraction.

## 2. Virtual Environment & Dependencies
```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install --upgrade pip
.\.venv\Scripts\python.exe -m pip install -r backend\investigation\requirements.txt
.\.venv\Scripts\playwright.exe install chromium
```
*(Linux CI uses `playwright install --with-deps chromium`.)*
Key pinned dependencies in `backend/investigation/requirements.txt` (UTF-8, no BOM) include: `playwright`, `httpx`, `pydantic`, `beautifulsoup4`, `lxml`, `opencv-python-headless`, `pillow`, `pytesseract`, `cryptography==51.0.1`, `dnspython==2.9.2`, and `pytest`/`pytest-asyncio`.
*(Note: `fastapi` is intentionally **not** required by Person B's core package; `backend/investigation/api_adapter.py` imports FastAPI lazily only when mounting `build_investigation_router()`. `.venv/` is gitignored and must never be committed.)*

## 3. Running Tests
Full suite (unit, security, integration):
```powershell
$env:PYTHONPATH = "E:\tnp"
.\.venv\Scripts\python.exe -m pytest tests/ -v -rs
```
Dependency compatibility check:
```powershell
.\.venv\Scripts\python.exe -m pip check
```
*(On unprivileged Windows hosts, 4 symlink-creation tests skip with `WinError 1314`; Linux CI executes them natively. When `tesseract` is absent, 1 real-OCR smoke test skips cleanly.)*

## 4. Programmatic Usage (`PersonBPipeline`)
```python
import asyncio
from pathlib import Path
from uuid import uuid4
from backend.investigation import InvestigationRequest, PersonBPipeline
from backend.investigation.infra_service import InfrastructureInvestigationService
from backend.evidence import EvidenceStore

async def main() -> None:
    store = EvidenceStore(evidence_root=Path("evidence"))
    infra = InfrastructureInvestigationService(evidence_store=store)
    pipeline = PersonBPipeline(evidence_store=store, infra_service=infra)
    req = InvestigationRequest(indicator_id=uuid4(), target_url="https://example.com/")
    result = await pipeline.run(req, run_infrastructure=True)
    print(result.overall_status.value, result.signature_status)

asyncio.run(main())
```

## 5. Optional Ed25519 Signing Key Provisioning
Never commit private keys inside Git. Use `generate_ed25519_keypair()` and `save_private_key_pem(priv, Path("/outside/repo/aegis_ed25519.pem"), passphrase=...)` (refuses `.git` ancestors and enforces `0o600` on POSIX), then pass `Ed25519SignatureProvider.from_pem_file(...)` into `PersonBPipeline`.

## 6. Optional Tesseract OCR Installation
- **Windows:** Install Tesseract OCR locally from an approved offline installer, add its directory to `PATH` or set `TESSERACT_CMD` to the trusted executable path.
- **Linux/Ubuntu:** `sudo apt-get install tesseract-ocr`
- Verify programmatically via `backend.investigation.ocr_extractor.detect_ocr_capability()`.
