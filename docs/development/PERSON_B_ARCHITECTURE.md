# Person B — Investigation Engine Architecture (Phase B1)

## Module Layout (`backend/investigation/`)

| File | Responsibility |
| --- | --- |
| `models.py` | Pydantic v2 contracts (`InvestigationRequest`, `InvestigationResult`, `WebsiteSnapshot`, `WebsiteFinding`, `EvidenceMetadata`, `CollectionStatus`, `FindingStatus`) |
| `url_safety.py` | URL normalization, scheme/credential checks, DNS `A`/`AAAA` resolution, SSRF IP filtering, and pre-flight redirect-chain validation |
| `browser.py` | Restricted headless Playwright lifecycle, subrequest route guard, DOM/text/form extraction (read-only), HTML & screenshot capture with SHA-256 digests |
| `website_analyzer.py` | Deterministic conversion of `WebsiteSnapshot` into `WebsiteFinding` items (`PRESENT`, `ABSENT`, `NOT_ASSESSABLE`) |
| `service.py` | `WebsiteInvestigationService` orchestrating safety checks, browser capture, partial-failure preservation, and analysis |

## Data Flow (Phase B1)
`InvestigationRequest` → `validate_redirect_chain()` → `capture_website_passively()` → `analyze_website_snapshot()` → `InvestigationResult`
