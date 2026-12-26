"""Unit tests for backend/investigation/qr_decoder.py."""

from __future__ import annotations

import io
from pathlib import Path
from uuid import uuid4

import pytest
from PIL import Image

from backend.investigation.qr_decoder import classify_qr_payload, decode_qr_from_bytes
from backend.investigation.qr_models import QrDecodeStatus, QrPayloadType

FIXTURES = Path(__file__).resolve().parent.parent / "fixtures" / "visual_payment"


@pytest.mark.parametrize(
    ("payload", "expected"),
    [
        ("upi://pay?pa=demo@upi&pn=Demo%20Merchant&cu=INR", QrPayloadType.UPI_URI),
        ("https://example.test/payment", QrPayloadType.HTTPS_URL),
        ("http://example.test/pay", QrPayloadType.HTTP_URL),
        ("customapp://open/123", QrPayloadType.OTHER_URI),
        ("AegisPatrol synthetic QR fixture.", QrPayloadType.TEXT),
        ("   ", QrPayloadType.UNKNOWN),
    ],
)
def test_classify_qr_payload(payload: str, expected: QrPayloadType) -> None:
    assert classify_qr_payload(payload) == expected


def test_decode_upi_text_and_https_qr_fixtures() -> None:
    inv_id = uuid4()
    ev_id = uuid4()

    upi_res = decode_qr_from_bytes(
        investigation_id=inv_id,
        source_evidence_id=ev_id,
        image_bytes=(FIXTURES / "qr_upi.png").read_bytes(),
    )
    assert upi_res.decode_status == QrDecodeStatus.DECODED
    assert len(upi_res.results) == 1
    assert upi_res.results[0].payload_type == QrPayloadType.UPI_URI
    assert "demo@upi" in upi_res.results[0].payload
    assert upi_res.results[0].source_evidence_id == ev_id
    assert upi_res.results[0].bounding_box is not None

    text_res = decode_qr_from_bytes(
        investigation_id=inv_id,
        image_bytes=(FIXTURES / "qr_text.png").read_bytes(),
    )
    assert text_res.decode_status == QrDecodeStatus.DECODED
    assert text_res.results[0].payload_type == QrPayloadType.TEXT
    assert text_res.results[0].payload == "AegisPatrol synthetic QR fixture."

    https_res = decode_qr_from_bytes(
        investigation_id=inv_id,
        image_bytes=(FIXTURES / "qr_https.png").read_bytes(),
    )
    assert https_res.decode_status == QrDecodeStatus.DECODED
    assert https_res.results[0].payload_type == QrPayloadType.HTTPS_URL
    assert https_res.results[0].payload == "https://example.test/payment"


def test_decode_multi_qr_and_no_qr() -> None:
    multi_res = decode_qr_from_bytes(
        investigation_id=uuid4(),
        image_bytes=(FIXTURES / "qr_multi.png").read_bytes(),
    )
    assert multi_res.decode_status == QrDecodeStatus.DECODED
    payloads = {r.payload for r in multi_res.results}
    assert "upi://pay?pa=demo@upi&pn=Demo%20Merchant&cu=INR" in payloads
    assert "https://example.test/payment" in payloads

    blank_res = decode_qr_from_bytes(
        investigation_id=uuid4(),
        image_bytes=(FIXTURES / "blank.png").read_bytes(),
    )
    assert blank_res.decode_status == QrDecodeStatus.NO_QR_FOUND
    assert blank_res.results == []


def test_rejects_corrupt_empty_unsupported_and_oversized_images() -> None:
    inv_id = uuid4()

    empty_res = decode_qr_from_bytes(investigation_id=inv_id, image_bytes=b"")
    assert empty_res.decode_status == QrDecodeStatus.REJECTED
    assert empty_res.errors[0].code == "EMPTY_IMAGE"

    corrupt_res = decode_qr_from_bytes(investigation_id=inv_id, image_bytes=b"not-an-image")
    assert corrupt_res.decode_status == QrDecodeStatus.REJECTED
    assert corrupt_res.errors[0].code == "INVALID_OR_CORRUPT_IMAGE"

    # GIF is unsupported by ALLOWED_IMAGE_FORMATS
    gif_buf = io.BytesIO()
    Image.new("RGB", (20, 20), "white").save(gif_buf, format="GIF")
    gif_res = decode_qr_from_bytes(investigation_id=inv_id, image_bytes=gif_buf.getvalue())
    assert gif_res.decode_status == QrDecodeStatus.REJECTED
    assert gif_res.errors[0].code == "UNSUPPORTED_IMAGE_FORMAT"

    # Byte-size limit
    png_bytes = (FIXTURES / "blank.png").read_bytes()
    size_res = decode_qr_from_bytes(
        investigation_id=inv_id, image_bytes=png_bytes, max_image_bytes=10
    )
    assert size_res.decode_status == QrDecodeStatus.REJECTED
    assert size_res.errors[0].code == "IMAGE_TOO_LARGE"

    # Pixel / dimension limits
    dim_res = decode_qr_from_bytes(
        investigation_id=inv_id, image_bytes=png_bytes, max_dimension=100
    )
    assert dim_res.decode_status == QrDecodeStatus.REJECTED
    assert dim_res.errors[0].code == "IMAGE_DIMENSION_LIMIT"

    px_res = decode_qr_from_bytes(
        investigation_id=inv_id, image_bytes=png_bytes, max_image_pixels=1000
    )
    assert px_res.decode_status == QrDecodeStatus.REJECTED
    assert px_res.errors[0].code == "IMAGE_PIXEL_LIMIT"


def test_payload_length_limit_enforced() -> None:
    res = decode_qr_from_bytes(
        investigation_id=uuid4(),
        image_bytes=(FIXTURES / "qr_upi.png").read_bytes(),
        max_payload_len=10,
    )
    assert res.decode_status == QrDecodeStatus.FAILED
    assert any(e.code == "QR_PAYLOAD_TOO_LONG" for e in res.errors)


def test_validate_image_bytes_does_not_mutate_global_max_image_pixels() -> None:
    orig = Image.MAX_IMAGE_PIXELS
    png_bytes = (FIXTURES / "blank.png").read_bytes()
    res = decode_qr_from_bytes(
        investigation_id=uuid4(),
        image_bytes=png_bytes,
        max_image_pixels=1000,
    )
    assert res.decode_status == QrDecodeStatus.REJECTED
    assert res.errors[0].code == "IMAGE_PIXEL_LIMIT"
    assert Image.MAX_IMAGE_PIXELS == orig


def test_undecodable_qr_uses_correct_error_code(monkeypatch: pytest.MonkeyPatch) -> None:
    import cv2

    def fake_multi(self: object, img: object) -> tuple[bool, list[str], list[None], None]:
        return True, [""], [None], None

    def fake_single(self: object, img: object) -> tuple[str, None, None]:
        return "", None, None

    monkeypatch.setattr(cv2.QRCodeDetector, "detectAndDecodeMulti", fake_multi)
    monkeypatch.setattr(cv2.QRCodeDetector, "detectAndDecode", fake_single)

    res = decode_qr_from_bytes(
        investigation_id=uuid4(),
        image_bytes=(FIXTURES / "blank.png").read_bytes(),
    )
    assert res.decode_status == QrDecodeStatus.NO_QR_FOUND
    assert any(e.code == "QR_UNDECODABLE" for e in res.errors)
    assert all(e.code != "QR_UNDDECODABLE" for e in res.errors)
