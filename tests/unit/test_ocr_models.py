"""Unit tests for backend/investigation/ocr_models.py."""

from __future__ import annotations

from datetime import datetime, timezone
from uuid import uuid4

import pytest
from pydantic import ValidationError

from backend.investigation.ocr_models import OcrExtractionResult, OcrSegment, OcrStatus
from backend.investigation.qr_models import BoundingBox


def test_ocr_models_valid() -> None:
    seg = OcrSegment(
        text="demo@upi",
        confidence=91.5,
        bounding_box=BoundingBox(x=1, y=2, width=50, height=12),
    )
    res = OcrExtractionResult(
        investigation_id=uuid4(),
        source_evidence_id=uuid4(),
        extraction_status=OcrStatus.COMPLETED,
        extracted_text="Pay demo@upi",
        text_segments=[seg],
        average_confidence=91.5,
        engine_version="5.3.0",
        extracted_at=datetime(2026, 12, 26, 10, 0, tzinfo=timezone.utc),
    )
    assert res.extraction_status == OcrStatus.COMPLETED
    assert res.average_confidence == 91.5


def test_ocr_confidence_and_ts_bounds() -> None:
    with pytest.raises(ValidationError):
        OcrSegment(
            text="bad",
            confidence=101.0,
            bounding_box=BoundingBox(x=0, y=0, width=10, height=10),
        )

    with pytest.raises(ValidationError):
        OcrExtractionResult(
            investigation_id=uuid4(),
            extraction_status=OcrStatus.COMPLETED,
            extracted_at=datetime(2026, 12, 26, 10, 0),
        )
