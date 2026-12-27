"""Local offline OCR adapter using pytesseract + Tesseract executable (Phase B2.3).

Strictly offline: never calls cloud OCR APIs, never derives the Tesseract path
from website input, enforces image/text/segment/timeout limits, and degrades
gracefully to OCR_ENGINE_UNAVAILABLE when the Tesseract binary is absent.
"""

from __future__ import annotations

import io
import os
import shutil
import threading
from typing import Callable, Protocol
from uuid import UUID

from PIL import Image, ImageOps

from backend.investigation.ocr_models import (
    MAX_OCR_SEGMENT_TEXT_LEN,
    MAX_OCR_SEGMENTS,
    MAX_OCR_TEXT_LEN,
    OcrError,
    OcrExtractionResult,
    OcrSegment,
    OcrStatus,
    utc_now,
)
from backend.investigation.qr_decoder import (
    DEFAULT_MAX_DIMENSION,
    DEFAULT_MAX_IMAGE_BYTES,
    DEFAULT_MAX_IMAGE_PIXELS,
    validate_image_bytes,
)
from backend.investigation.qr_models import BoundingBox

ALLOWED_LANGUAGES = frozenset({"eng"})
ALLOWED_VARIANTS = ("original", "grayscale", "threshold")
DEFAULT_TIMEOUT_SECONDS = 15
MAX_TIMEOUT_SECONDS = 60


class OcrRunnerProtocol(Protocol):
    """Injectable OCR runner boundary for deterministic unit testing."""

    def get_version(self) -> str: ...

    def run_ocr(
        self, image: Image.Image, *, language: str, timeout_seconds: int
    ) -> tuple[str, list[OcrSegment]]: ...


def _load_pytesseract() -> tuple[object | None, str | None]:
    try:
        import pytesseract  # type: ignore[import-untyped]

        return pytesseract, None
    except ImportError as exc:
        return None, str(exc)


def resolve_trusted_tesseract_cmd(configured_path: str | None = None) -> str | None:
    """Resolve a trusted local Tesseract executable path (never from web input)."""
    candidate = configured_path or os.environ.get("TESSERACT_CMD")
    if candidate:
        return candidate if os.path.isfile(candidate) else None
    return shutil.which("tesseract")


def detect_ocr_capability(
    configured_tesseract_cmd: str | None = None,
    *,
    wrapper_loader: Callable[[], tuple[object | None, str | None]] = _load_pytesseract,
) -> dict[str, object]:
    """Probe local offline OCR readiness cleanly without executing OCR on target data."""
    pytesseract_mod, import_err = wrapper_loader()
    if pytesseract_mod is None:
        return {
            "available": False,
            "status": OcrStatus.OCR_WRAPPER_UNAVAILABLE.value,
            "configured_path": configured_tesseract_cmd or os.environ.get("TESSERACT_CMD"),
            "resolved_executable": None,
            "version": None,
            "reason": f"pytesseract unavailable: {import_err}",
        }
    tess_cmd = resolve_trusted_tesseract_cmd(configured_tesseract_cmd)
    if not tess_cmd:
        return {
            "available": False,
            "status": OcrStatus.OCR_ENGINE_UNAVAILABLE.value,
            "configured_path": configured_tesseract_cmd or os.environ.get("TESSERACT_CMD"),
            "resolved_executable": None,
            "version": None,
            "reason": "Tesseract executable not found on PATH or TESSERACT_CMD (NOT_CONFIGURED).",
        }
    try:
        version = _PyTesseractRunner(pytesseract_mod, tess_cmd).get_version()[:64]
    except Exception as exc:
        return {
            "available": False,
            "status": OcrStatus.OCR_ENGINE_UNAVAILABLE.value,
            "configured_path": configured_tesseract_cmd or os.environ.get("TESSERACT_CMD"),
            "resolved_executable": tess_cmd,
            "version": None,
            "reason": f"Tesseract version probe failed: {exc}"[:256],
        }
    return {
        "available": True,
        "status": "READY",
        "configured_path": configured_tesseract_cmd or os.environ.get("TESSERACT_CMD"),
        "resolved_executable": tess_cmd,
        "version": version,
        "reason": None,
    }


def _preprocess_variant(image: Image.Image, variant: str) -> Image.Image:
    """Apply deterministic, bounded preprocessing variant."""
    if variant == "grayscale":
        return ImageOps.grayscale(image)
    if variant == "threshold":
        gray = ImageOps.grayscale(image)
        return gray.point(lambda px: 255 if px > 140 else 0)
    return image


_PYTESSERACT_LOCK = threading.Lock()


class _PyTesseractRunner:
    """Production offline adapter wrapping pytesseract against a trusted binary.

    pytesseract stores tesseract_cmd as mutable module-global state; calls are
    serialized with _PYTESSERACT_LOCK and restored in a finally block to avoid
    cross-thread leakage within this process.
    """

    def __init__(self, pytesseract_mod: object, tesseract_cmd: str) -> None:
        self._mod = pytesseract_mod
        self._cmd = tesseract_cmd

    def get_version(self) -> str:
        with _PYTESSERACT_LOCK:
            prev_cmd = getattr(self._mod.pytesseract, "tesseract_cmd", None)  # type: ignore[attr-defined]
            self._mod.pytesseract.tesseract_cmd = self._cmd  # type: ignore[attr-defined]
            try:
                return str(self._mod.get_tesseract_version())  # type: ignore[attr-defined]
            finally:
                if prev_cmd is not None:
                    self._mod.pytesseract.tesseract_cmd = prev_cmd  # type: ignore[attr-defined]

    def run_ocr(
        self, image: Image.Image, *, language: str, timeout_seconds: int
    ) -> tuple[str, list[OcrSegment]]:
        with _PYTESSERACT_LOCK:
            prev_cmd = getattr(self._mod.pytesseract, "tesseract_cmd", None)  # type: ignore[attr-defined]
            self._mod.pytesseract.tesseract_cmd = self._cmd  # type: ignore[attr-defined]
            try:
                data: dict[str, list[object]] = self._mod.image_to_data(  # type: ignore[attr-defined]
                    image,
                    lang=language,
                    config="--psm 6",
                    output_type=self._mod.Output.DICT,  # type: ignore[attr-defined]
                    timeout=timeout_seconds,
                )
            finally:
                if prev_cmd is not None:
                    self._mod.pytesseract.tesseract_cmd = prev_cmd  # type: ignore[attr-defined]
        segments: list[OcrSegment] = []
        words: list[str] = []
        count = len(data.get("text", []))
        for i in range(count):
            raw_word = str(data["text"][i]).strip()
            if not raw_word:
                continue
            try:
                conf = float(data["conf"][i])
            except (ValueError, TypeError):
                conf = -1.0
            if conf < 0.0:
                continue
            clamped_conf = min(100.0, max(0.0, conf))
            left = max(0, int(data["left"][i]))
            top = max(0, int(data["top"][i]))
            width = max(0, int(data["width"][i]))
            height = max(0, int(data["height"][i]))
            words.append(raw_word)
            if len(segments) < MAX_OCR_SEGMENTS:
                segments.append(
                    OcrSegment(
                        text=raw_word[:MAX_OCR_SEGMENT_TEXT_LEN],
                        confidence=clamped_conf,
                        bounding_box=BoundingBox(x=left, y=top, width=width, height=height),
                    )
                )
        return " ".join(words)[:MAX_OCR_TEXT_LEN], segments


def extract_text_with_ocr(
    *,
    investigation_id: UUID,
    image_bytes: bytes,
    source_evidence_id: UUID | None = None,
    source_url: str | None = None,
    language: str = "eng",
    timeout_seconds: int = DEFAULT_TIMEOUT_SECONDS,
    variants: tuple[str, ...] = ("original", "grayscale"),
    configured_tesseract_cmd: str | None = None,
    runner: OcrRunnerProtocol | None = None,
    wrapper_loader: Callable[[], tuple[object | None, str | None]] = _load_pytesseract,
    max_image_bytes: int = DEFAULT_MAX_IMAGE_BYTES,
    max_image_pixels: int = DEFAULT_MAX_IMAGE_PIXELS,
    max_dimension: int = DEFAULT_MAX_DIMENSION,
    max_text_len: int = MAX_OCR_TEXT_LEN,
    max_segments: int = MAX_OCR_SEGMENTS,
) -> OcrExtractionResult:
    """Run local offline OCR over validated image bytes with bounded resources."""
    safe_timeout = max(1, min(MAX_TIMEOUT_SECONDS, timeout_seconds))
    if language not in ALLOWED_LANGUAGES:
        return OcrExtractionResult(
            investigation_id=investigation_id,
            source_evidence_id=source_evidence_id,
            source_url=source_url,
            extraction_status=OcrStatus.REJECTED,
            language=language[:32],
            errors=[OcrError(code="UNSUPPORTED_LANGUAGE", message=f"Unsupported language: {language}")],
            extracted_at=utc_now(),
        )

    dims, img_err = validate_image_bytes(
        image_bytes,
        max_image_bytes=max_image_bytes,
        max_image_pixels=max_image_pixels,
        max_dimension=max_dimension,
    )
    if img_err is not None or dims is None:
        return OcrExtractionResult(
            investigation_id=investigation_id,
            source_evidence_id=source_evidence_id,
            source_url=source_url,
            extraction_status=OcrStatus.REJECTED,
            language=language,
            errors=[
                OcrError(
                    code=img_err.code if img_err else "INVALID_IMAGE",
                    message=img_err.message if img_err else "Invalid image input.",
                )
            ],
            extracted_at=utc_now(),
        )

    active_runner: OcrRunnerProtocol
    if runner is not None:
        active_runner = runner
    else:
        pytesseract_mod, import_err = wrapper_loader()
        if pytesseract_mod is None:
            return OcrExtractionResult(
                investigation_id=investigation_id,
                source_evidence_id=source_evidence_id,
                source_url=source_url,
                extraction_status=OcrStatus.OCR_WRAPPER_UNAVAILABLE,
                language=language,
                errors=[
                    OcrError(
                        code="OCR_WRAPPER_UNAVAILABLE",
                        message=f"pytesseract package unavailable: {import_err}",
                    )
                ],
                extracted_at=utc_now(),
            )
        tess_cmd = resolve_trusted_tesseract_cmd(configured_tesseract_cmd)
        if not tess_cmd:
            return OcrExtractionResult(
                investigation_id=investigation_id,
                source_evidence_id=source_evidence_id,
                source_url=source_url,
                extraction_status=OcrStatus.OCR_ENGINE_UNAVAILABLE,
                language=language,
                errors=[
                    OcrError(
                        code="OCR_ENGINE_UNAVAILABLE",
                        message="Local Tesseract executable not found on PATH or TESSERACT_CMD.",
                    )
                ],
                extracted_at=utc_now(),
            )
        active_runner = _PyTesseractRunner(pytesseract_mod, tess_cmd)

    try:
        engine_version = active_runner.get_version()[:64]
    except Exception as exc:
        return OcrExtractionResult(
            investigation_id=investigation_id,
            source_evidence_id=source_evidence_id,
            source_url=source_url,
            extraction_status=OcrStatus.OCR_ENGINE_UNAVAILABLE,
            language=language,
            errors=[OcrError(code="OCR_ENGINE_ERROR", message=str(exc)[:512])],
            extracted_at=utc_now(),
        )

    safe_variants = [v for v in variants if v in ALLOWED_VARIANTS][:3] or ["original"]

    # validate_image_bytes() already enforced stricter dimension/pixel limits from
    # headers without mutating global Image.MAX_IMAGE_PIXELS.
    try:
        with Image.open(io.BytesIO(image_bytes)) as base_img:
            base_img.load()
            best_text = ""
            best_segments: list[OcrSegment] = []
            best_variant = safe_variants[0]
            errors: list[OcrError] = []

            for variant in safe_variants:
                try:
                    processed = _preprocess_variant(base_img, variant)
                    text, segs = active_runner.run_ocr(
                        processed, language=language, timeout_seconds=safe_timeout
                    )
                except TimeoutError as exc:
                    return OcrExtractionResult(
                        investigation_id=investigation_id,
                        source_evidence_id=source_evidence_id,
                        source_url=source_url,
                        extraction_status=OcrStatus.TIMEOUT,
                        language=language,
                        engine_version=engine_version,
                        errors=[OcrError(code="OCR_TIMEOUT", message=str(exc)[:512])],
                        extracted_at=utc_now(),
                    )
                except RuntimeError as exc:
                    msg = str(exc)
                    if "timeout" in msg.lower() or "terminated" in msg.lower():
                        return OcrExtractionResult(
                            investigation_id=investigation_id,
                            source_evidence_id=source_evidence_id,
                            source_url=source_url,
                            extraction_status=OcrStatus.TIMEOUT,
                            language=language,
                            engine_version=engine_version,
                            errors=[OcrError(code="OCR_TIMEOUT", message=msg[:512])],
                            extracted_at=utc_now(),
                        )
                    errors.append(OcrError(code="OCR_RUN_ERROR", message=msg[:512]))
                    continue
                except Exception as exc:
                    errors.append(OcrError(code="OCR_RUN_ERROR", message=str(exc)[:512]))
                    continue

                if len(text.strip()) > len(best_text.strip()):
                    best_text = text
                    best_segments = segs
                    best_variant = variant
    except Exception as exc:
        return OcrExtractionResult(
            investigation_id=investigation_id,
            source_evidence_id=source_evidence_id,
            source_url=source_url,
            extraction_status=OcrStatus.FAILED,
            language=language,
            engine_version=engine_version,
            errors=[OcrError(code="PREPROCESSING_FAILED", message=str(exc)[:512])],
            extracted_at=utc_now(),
        )

    bounded_text = best_text.strip()[:max_text_len]
    bounded_segments = best_segments[:max_segments]
    avg_conf = (
        round(sum(s.confidence for s in bounded_segments) / len(bounded_segments), 2)
        if bounded_segments
        else None
    )

    if not bounded_text:
        status = OcrStatus.FAILED if errors else OcrStatus.NO_TEXT
    else:
        status = OcrStatus.COMPLETED

    return OcrExtractionResult(
        investigation_id=investigation_id,
        source_evidence_id=source_evidence_id,
        source_url=source_url,
        extraction_status=status,
        extracted_text=bounded_text,
        text_segments=bounded_segments,
        average_confidence=avg_conf,
        language=language,
        engine_version=engine_version,
        processing_metadata={
            "selected_variant": best_variant,
            "variants_attempted": len(safe_variants),
            "segment_count": len(bounded_segments),
            "text_truncated": len(best_text.strip()) > max_text_len,
            "note": "OCR confidence is an engine estimate, not proof of genuineness.",
        },
        extracted_at=utc_now(),
        errors=errors,
    )
