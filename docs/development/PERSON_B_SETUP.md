# Person B — Local Setup & Execution Guide

## 1. Prerequisites
- Python 3.11+ (verified on Python 3.13.17)
- Git branch: `feature/investigation-engine`

## 2. Virtual Environment & Dependencies
```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install --upgrade pip
.\.venv\Scripts\python.exe -m pip install -r backend\investigation\requirements.txt
.\.venv\Scripts\playwright.exe install chromium
```
*(Note: `.venv/` is gitignored and must never be committed.)*

## 3. Running Tests
Run all Phase B1 unit and security tests:
```powershell
.\.venv\Scripts\python.exe -m pytest tests\security\test_b1_url_safety.py tests\unit\test_b1_website_investigation.py -v
```

## 4. Programmatic Usage (Phase B1)
```python
import asyncio
from uuid import uuid4
from backend.investigation import InvestigationRequest, WebsiteInvestigationService

async def main() -> None:
    service = WebsiteInvestigationService()
    req = InvestigationRequest(indicator_id=uuid4(), target_url="https://example.com/")
    result = await service.investigate(req)
    print(result.model_dump_json(indent=2))

asyncio.run(main())
```
