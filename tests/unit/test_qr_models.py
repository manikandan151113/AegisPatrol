"""Unit tests for backend/investigation/qr_models.py."""

from __future__ import annotations

from datetime import datetime, timezone
from uuid import uuid4

import pytest
from pydantic import ValidationError

from backend.investigation.qr_models import (
    BoundingBox,
    QrDecodeResult,
    QrDecodeStatus,
    QrPayloadType,
)


def test_qr_result_model_valid_and_utc() -> None:
    res = QrDecodeResult(
        investigation_id=uuid4(),
        source_evidence_id=uuid4(),
        payload="upi://pay?pa=demo@upi&cu=INR",
        payload_type=QrPayloadType.UPI_URI,
        decode_status=QrDecodeStatus.DECODED,
        bounding_box=BoundingBox(x=10, y=20, width=100, height=100),
        decoder_version="4.14.0",
        decoded_at=datetime(2026, 12, 26, 10, 0, tzinfo=timezone.utc),
    )
    assert res.payload_type == QrPayloadType.UPI_URI
    assert res.decoded_at.tzinfo == timezone.utc


def test_qr_result_rejects_naive_ts_and_oversized_payload() -> None:
    with pytest.raises(ValidationError):
        QrDecodeResult(
            investigation_id=uuid4(),
            payload="hello",
            payload_type=QrPayloadType.TEXT,
            decoder_version="4.14.0",
            decoded_at=datetime(2026, 12, 26, 10, 0),
        )

    with pytest.raises(ValidationError):
        QrDecodeResult(
            investigation_id=uuid4(),
            payload="x" * 2049,
            payload_type=QrPayloadType.TEXT,
            decoder_version="4.14.0",
        )


def test_bounding_box_forbids_negative() -> None:
    with pytest.raises(ValidationError):
        BoundingBox(x=-1, y=0, width=10, height=10)
