"""Unit tests for backend/investigation/ocr_extractor.py.

Note: The local Tesseract binary is NOT installed on this Windows host; OCR
execution tests use an injectable fake OcrRunnerProtocol boundary and do NOT
claim real-world Tesseract recognition accuracy.
"""

from __future__ import annotations

from pathlib import Path
from uuid import uuid4

from PIL import Image

from backend.investigation.ocr_extractor import extract_text_with_ocr
from backend.investigation.ocr_models import OcrSegment, OcrStatus
from backend.investigation.qr_models import BoundingBox

FIXTURES = Path(__file__).resolve().parent.parent / "fixtures" / "visual_payment"


class _FakeOcrRunner:
    def __init__(self, text: str, segments: list[OcrSegment] | None = None, exc: Exception | None = None) -> None:
        self._text = text
        self._segments = segments or []
        self._exc = exc
        self.calls: int = 0

    def get_version(self) -> str:
        return "mock-tesseract-1.0"

    def run_ocr(
        self, image: Image.Image, *, language: str, timeout_seconds: int
    ) -> tuple[str, list[OcrSegment]]:
        self.calls += 1
        if self._exc is not None:
            raise self._exc
        return self._text, self._segments


def test_ocr_success_with_mock_runner() -> None:
    img_bytes = (FIXTURES / "blank.png").read_bytes()
    segs = [
        OcrSegment(text="Pay", confidence=90.0, bounding_box=BoundingBox(x=0, y=0, width=20, height=10)),
        OcrSegment(text="demo@upi", confidence=80.0, bounding_box=BoundingBox(x=25, y=0, width=60, height=10)),
    ]
    runner = _FakeOcrRunner("Pay demo@upi", segments=segs)
    res = extract_text_with_ocr(
        investigation_id=uuid4(),
        image_bytes=img_bytes,
        source_evidence_id=uuid4(),
        runner=runner,
        variants=("original", "grayscale"),
    )

    assert res.extraction_status == OcrStatus.COMPLETED
    assert res.extracted_text == "Pay demo@upi"
    assert res.average_confidence == 85.0
    assert runner.calls == 2
    assert res.engine_version == "mock-tesseract-1.0"


def test_ocr_missing_tesseract_executable_reports_unavailable() -> None:
    img_bytes = (FIXTURES / "blank.png").read_bytes()
    res = extract_text_with_ocr(
        investigation_id=uuid4(),
        image_bytes=img_bytes,
        configured_tesseract_cmd="Z:\\nonexistent\\tesseract.exe",
    )
    assert res.extraction_status == OcrStatus.OCR_ENGINE_UNAVAILABLE
    assert res.errors[0].code == "OCR_ENGINE_UNAVAILABLE"


def test_ocr_missing_wrapper_reports_wrapper_unavailable() -> None:
    img_bytes = (FIXTURES / "blank.png").read_bytes()
    res = extract_text_with_ocr(
        investigation_id=uuid4(),
        image_bytes=img_bytes,
        wrapper_loader=lambda: (None, "No module named pytesseract"),
    )
    assert res.extraction_status == OcrStatus.OCR_WRAPPER_UNAVAILABLE
    assert res.errors[0].code == "OCR_WRAPPER_UNAVAILABLE"


def test_ocr_timeout_empty_corrupt_and_bounds() -> None:
    img_bytes = (FIXTURES / "blank.png").read_bytes()

    # Timeout
    t_res = extract_text_with_ocr(
        investigation_id=uuid4(),
        image_bytes=img_bytes,
        runner=_FakeOcrRunner("", exc=TimeoutError("Tesseract timed out")),
    )
    assert t_res.extraction_status == OcrStatus.TIMEOUT

    # Empty text
    e_res = extract_text_with_ocr(
        investigation_id=uuid4(),
        image_bytes=img_bytes,
        runner=_FakeOcrRunner("   "),
    )
    assert e_res.extraction_status == OcrStatus.NO_TEXT

    # Corrupt image
    c_res = extract_text_with_ocr(
        investigation_id=uuid4(),
        image_bytes=b"bad-bytes",
        runner=_FakeOcrRunner("never called"),
    )
    assert c_res.extraction_status == OcrStatus.REJECTED

    # Oversized text & segment count clamping
    many_segs = [
        OcrSegment(text="w", confidence=50.0, bounding_box=BoundingBox(x=i, y=0, width=5, height=5))
        for i in range(10)
    ]
    b_res = extract_text_with_ocr(
        investigation_id=uuid4(),
        image_bytes=img_bytes,
        runner=_FakeOcrRunner("A" * 200, segments=many_segs),
        max_text_len=50,
        max_segments=3,
    )
    assert len(b_res.extracted_text) == 50
    assert len(b_res.text_segments) == 3
    assert b_res.processing_metadata["text_truncated"] is True

    # Unsupported language
    l_res = extract_text_with_ocr(
        investigation_id=uuid4(),
        image_bytes=img_bytes,
        language="xyz",
        runner=_FakeOcrRunner("hi"),
    )
    assert l_res.extraction_status == OcrStatus.REJECTED
    assert l_res.errors[0].code == "UNSUPPORTED_LANGUAGE"


def test_pytesseract_runner_restores_global_cmd_and_preserves_max_pixels() -> None:
    import types

    from backend.investigation.ocr_extractor import _PyTesseractRunner

    orig_pixels = Image.MAX_IMAGE_PIXELS
    fake_inner = types.SimpleNamespace(tesseract_cmd="orig_tesseract_cmd")

    def boom_version() -> str:
        assert fake_inner.tesseract_cmd == "custom_cmd"
        raise RuntimeError("version boom")

    def boom_data(*args: object, **kwargs: object) -> dict[str, list[object]]:
        assert fake_inner.tesseract_cmd == "custom_cmd"
        raise RuntimeError("data boom")

    fake_mod = types.SimpleNamespace(
        pytesseract=fake_inner,
        Output=types.SimpleNamespace(DICT="dict"),
        get_tesseract_version=boom_version,
        image_to_data=boom_data,
    )
    runner = _PyTesseractRunner(fake_mod, "custom_cmd")
    # __init__ must not mutate global tesseract_cmd
    assert fake_inner.tesseract_cmd == "orig_tesseract_cmd"

    try:
        runner.get_version()
    except RuntimeError:
        pass
    assert fake_inner.tesseract_cmd == "orig_tesseract_cmd"

    try:
        runner.run_ocr(Image.new("RGB", (10, 10), "white"), language="eng", timeout_seconds=5)
    except RuntimeError:
        pass
    assert fake_inner.tesseract_cmd == "orig_tesseract_cmd"
    assert Image.MAX_IMAGE_PIXELS == orig_pixels
