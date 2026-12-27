"""Partial-failure and mid-pipeline exception integration tests (Phase B2.5)."""

from __future__ import annotations

from pathlib import Path

import pytest

from backend.evidence import EvidenceStore
from backend.investigation.models import CollectionStatus, InvestigationRequest
from backend.investigation.person_b_pipeline import PersonBPipeline
from backend.investigation.pipeline_models import PipelineStatus
from backend.investigation.visual_payment_service import VisualPaymentStatus
from tests.integration.test_person_b_pipeline import QR_FIXTURES, _FakeOcrRunner, _FakeWebsiteService


@pytest.mark.asyncio
async def test_missing_tesseract_returns_partial_preserving_qr_and_html(tmp_path: Path) -> None:
    store = EvidenceStore(evidence_root=tmp_path)
    ws = _FakeWebsiteService(
        store,
        html_bytes=b"<html><body>demo@upi</body></html>",
        screenshot_bytes=(QR_FIXTURES / "qr_upi.png").read_bytes(),
        visible_text="demo@upi",
    )
    pipeline = PersonBPipeline(
        evidence_store=store,
        website_service=ws,  # type: ignore[arg-type]
        configured_tesseract_cmd="Z:\\nonexistent\\tesseract.exe",
    )

    res = await pipeline.run(InvestigationRequest(target_url="https://example.test/pay"))
    assert res.overall_status == PipelineStatus.PARTIAL
    assert res.visual_payment_analysis is not None
    assert res.visual_payment_analysis.qr_status == VisualPaymentStatus.COMPLETED
    assert res.visual_payment_analysis.ocr_status == VisualPaymentStatus.UNAVAILABLE
    assert any("OCR_ENGINE_UNAVAILABLE" in e for e in res.errors)
    assert any(i.normalized_value == "demo@upi" for i in res.unified_indicators)


@pytest.mark.asyncio
async def test_no_qr_and_no_screenshot_handled_honestly(tmp_path: Path) -> None:
    store = EvidenceStore(evidence_root=tmp_path)

    # Blank screenshot (no QR found) + OCR works
    ws_blank = _FakeWebsiteService(
        store,
        html_bytes=b"<html><body>demo@upi</body></html>",
        screenshot_bytes=(QR_FIXTURES / "blank.png").read_bytes(),
        visible_text="demo@upi",
    )
    p1 = PersonBPipeline(
        evidence_store=store,
        website_service=ws_blank,  # type: ignore[arg-type]
        ocr_runner=_FakeOcrRunner("merchant@okaxis"),
    )
    r1 = await p1.run(InvestigationRequest(target_url="https://example.test/pay"))
    assert r1.overall_status == PipelineStatus.COMPLETED
    assert r1.visual_payment_analysis is not None
    assert r1.visual_payment_analysis.qr_result is not None
    assert r1.visual_payment_analysis.qr_result.decode_status.value == "NO_QR_FOUND"

    # No screenshot captured at all
    ws_no_ss = _FakeWebsiteService(
        store,
        html_bytes=b"<html><body>demo@upi</body></html>",
        screenshot_bytes=None,
        visible_text="demo@upi",
        status=CollectionStatus.PARTIAL,
    )
    p2 = PersonBPipeline(
        evidence_store=store,
        website_service=ws_no_ss,  # type: ignore[arg-type]
        ocr_runner=_FakeOcrRunner("unused"),
    )
    r2 = await p2.run(InvestigationRequest(target_url="https://example.test/pay"))
    assert r2.overall_status == PipelineStatus.PARTIAL
    assert r2.visual_payment_analysis is not None
    assert r2.visual_payment_analysis.overall_status == VisualPaymentStatus.NO_CONTENT
    assert any(i.normalized_value == "demo@upi" for i in r2.unified_indicators)


@pytest.mark.asyncio
async def test_mid_pipeline_exceptions_preserve_earlier_stages(tmp_path: Path) -> None:
    store = EvidenceStore(evidence_root=tmp_path)
    ws = _FakeWebsiteService(
        store,
        html_bytes=b"<html><body>demo@upi</body></html>",
        screenshot_bytes=(QR_FIXTURES / "qr_upi.png").read_bytes(),
        visible_text="demo@upi",
    )

    class _ExplodingPayment:
        def extract_from_investigation(self, *args: object, **kwargs: object) -> object:
            raise RuntimeError("payment boom")

    class _ExplodingVisual:
        def process_investigation(self, *args: object, **kwargs: object) -> object:
            raise RuntimeError("visual boom")

    class _ExplodingFlags:
        def assess_from_results(self, *args: object, **kwargs: object) -> object:
            raise RuntimeError("flags boom")

    pipeline = PersonBPipeline(
        evidence_store=store,
        website_service=ws,  # type: ignore[arg-type]
        visual_service=_ExplodingVisual(),  # type: ignore[arg-type]
        payment_service=_ExplodingPayment(),  # type: ignore[arg-type]
        flag_service=_ExplodingFlags(),  # type: ignore[arg-type]
    )

    res = await pipeline.run(InvestigationRequest(target_url="https://example.test/pay"))
    assert res.overall_status == PipelineStatus.PARTIAL
    assert res.website_investigation is not None
    assert len(res.evidence_records) == 2  # html & screenshot preserved!
    assert any("B2_3_VISUAL_FAILED" in e for e in res.errors)
    assert any("B2_2_PAYMENT_FAILED" in e for e in res.errors)
    assert any("B2_4_FLAGS_FAILED" in e for e in res.errors)
    assert res.manifest is not None
