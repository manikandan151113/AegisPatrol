# Person B — Visual Evidence Processing: QR & Local OCR (Phase B2.3 + Hardening)

## 1. Objective
Offline visual evidence processing under `backend/investigation/` verifying captured screenshots via single-read SHA-256 verification, decoding QR codes, running local Tesseract OCR when installed, and routing outputs into the deterministic B2.2 payment extractor.

## 2. Module Responsibilities

| Module | Responsibility |
| --- | --- |
| `qr_models.py` | Pydantic v2 models (`QrDecodeResult`, `QrBatchResult`, `BoundingBox`, `QrDecodeError`) and enums (`QrPayloadType`, `QrDecodeStatus`) |
| `qr_decoder.py` | In-memory `cv2.QRCodeDetector` decoder (`detectAndDecodeMulti` + single fallback), Pillow header bounds check, neutral payload classification, offline URL syntax & literal-IP SSRF annotation (`auto_navigated=False`, `url_syntax_safe`, `url_safety_error`) with **zero network calls** |
| `ocr_models.py` | Pydantic v2 models (`OcrExtractionResult`, `OcrSegment`, `OcrError`) and `OcrStatus` enum |
| `ocr_extractor.py` | Offline `pytesseract` adapter, `detect_ocr_capability()` (resolves `PATH` / trusted `TESSERACT_CMD` and reports availability/version without raising), bounded preprocessing variants, temporary-file cleanup, and module-locked `tesseract_cmd` access |
| `visual_payment_service.py` | Single-read `verify_and_read_evidence()` screenshot verification, QR + OCR execution, single merged `PAYMENT_ANALYSIS_JSON` persistence after deduplication |

## 3. Image Bounds & Safety
- Sources: local verified screenshot bytes only (never fetches remote images).
- Allowed formats: `PNG`, `JPEG`, `WEBP`, `BMP`, `TIFF`.
- Limits: `10 MB` encoded, `20 MP` max pixels (header check without mutating global `Image.MAX_IMAGE_PIXELS`), `8192 px` max dimension, `20` QR codes/image, `2048` chars/QR, `50,000` OCR chars, `500` OCR segments, `15 s` default / `60 s` max OCR timeout.
- QR URLs are **never** automatically navigated or fetched; UPI URIs are parsed passively only (`auto_navigated: False`).
- Undecodable QR regions emit `QR_UNDECODABLE`.

## 4. Local Tesseract OCR Status
- `pytesseract==0.3.13` and `pillow==13.0.0` are installed in `.venv/`.
- **`tesseract.exe` is NOT installed on this Windows host** (environment-blocked).
- `detect_ocr_capability()` reports unavailability accurately; `extract_text_with_ocr()` returns `OcrStatus.OCR_ENGINE_UNAVAILABLE` cleanly; the real-OCR smoke test skips explicitly while mocked runner tests validate preprocessing, limits, timeouts, and cleanup.
- Install locally via approved offline installer (Windows: add to `PATH` or set trusted `TESSERACT_CMD`; Ubuntu: `apt-get install tesseract-ocr`).
