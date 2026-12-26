"""Integration tests for backend/investigation/visual_payment_service.py."""

from __future__ import annotations

import hashlib
from pathlib import Path
from uuid import uuid4

from PIL import Image

from backend.evidence import ArtifactType, AuditLogger, EvidenceProvenance, EvidenceStore
from backend.investigation.models import (
    CollectionStatus,
    EvidenceMetadata,
    InvestigationResult,
    WebsiteSnapshot,
)
from backend.investigation.ocr_models import OcrSegment
from backend.investigation.payment_models import IndicatorType, SourceType
from backend.investigation.qr_models import BoundingBox
from backend.investigation.visual_payment_service import (
    VisualPaymentService,
    VisualPaymentStatus,
)

FIXTURES = Path(__file__).resolve().parent.parent / "fixtures" / "visual_payment"


class _FakeOcrRunner:
    def __init__(self, text: str) -> None:
        self._text = text

    def get_version(self) -> str:
        return "mock-tesseract-1.0"

    def run_ocr(
        self, image: Image.Image, *, language: str, timeout_seconds: int
    ) -> tuple[str, list[OcrSegment]]:
        return self._text, [
            OcrSegment(
                text=self._text[:32],
                confidence=88.0,
                bounding_box=BoundingBox(x=0, y=0, width=100, height=20),
            )
        ]


def _build_inv(
    store: EvidenceStore,
    screenshot_bytes: bytes | None,
    html_bytes: bytes = b"<html><body><p>Pay via UPI: demo@upi</p></body></html>",
    visible_text: str = "Pay via UPI: demo@upi",
) -> InvestigationResult:
    inv_id = uuid4()
    ev_list: list[EvidenceMetadata] = []

    html_rec = store.store_bytes(
        investigation_id=inv_id,
        artifact_type=ArtifactType.HTML_SNAPSHOT,
        content=html_bytes,
        extension="html",
        mime_type="text/html; charset=utf-8",
        provenance=EvidenceProvenance(
            collection_method="headless_render_readonly",
            source_url="https://shop.example.test/pay",
        ),
    )
    ev_list.append(
        EvidenceMetadata(
            evidence_id=html_rec.evidence_id,
            investigation_id=inv_id,
            artifact_type="html_snapshot",
            storage_path=html_rec.storage_path,
            sha256_hash=html_rec.sha256_hash,
            byte_size=html_rec.byte_size,
            collected_at=html_rec.created_at,
            collection_method="headless_render_readonly",
            verification_status="VERIFIED",
        )
    )

    ss_path = None
    ss_sha = None
    if screenshot_bytes is not None:
        ss_rec = store.store_bytes(
            investigation_id=inv_id,
            artifact_type=ArtifactType.SCREENSHOT,
            content=screenshot_bytes,
            extension="png",
            mime_type="image/png",
            provenance=EvidenceProvenance(
                collection_method="headless_render_readonly",
                source_url="https://shop.example.test/pay",
            ),
        )
        ss_path = ss_rec.storage_path
        ss_sha = ss_rec.sha256_hash
        ev_list.append(
            EvidenceMetadata(
                evidence_id=ss_rec.evidence_id,
                investigation_id=inv_id,
                artifact_type="screenshot",
                storage_path=ss_rec.storage_path,
                sha256_hash=ss_rec.sha256_hash,
                byte_size=ss_rec.byte_size,
                collected_at=ss_rec.created_at,
                collection_method="headless_render_readonly",
                verification_status="VERIFIED",
            )
        )

    return InvestigationResult(
        investigation_id=inv_id,
        indicator_id=uuid4(),
        requested_url="https://shop.example.test/pay",
        collection_status=CollectionStatus.COMPLETED,
        website=WebsiteSnapshot(
            requested_url="https://shop.example.test/pay",
            final_url="https://shop.example.test/pay",
            http_status=200,
            visible_text=visible_text,
            html_snapshot_path=html_rec.storage_path,
            html_sha256=html_rec.sha256_hash,
            screenshot_path=ss_path,
            screenshot_sha256=ss_sha,
        ),
        evidence=ev_list,
    )


def test_qr_and_ocr_deduplicate_vpa_across_all_sources_preserving_provenance(
    tmp_path: Path,
) -> None:
    store = EvidenceStore(evidence_root=tmp_path)
    audit = AuditLogger(store)
    qr_bytes = (FIXTURES / "qr_upi.png").read_bytes()
    orig_sha = hashlib.sha256(qr_bytes).hexdigest()

    inv = _build_inv(store, qr_bytes)
    svc = VisualPaymentService(
        evidence_store=store,
        audit_logger=audit,
        ocr_runner=_FakeOcrRunner("Scan and pay demo@upi or IFSC TEST0001234"),
    )

    res = svc.process_investigation(inv, persist_payment_artifact=True)

    assert res.overall_status == VisualPaymentStatus.COMPLETED
    assert res.qr_status == VisualPaymentStatus.COMPLETED
    assert res.ocr_status == VisualPaymentStatus.COMPLETED
    assert res.source_evidence_sha256 == orig_sha

    # Verify original screenshot untouched on disk
    assert inv.website is not None and inv.website.screenshot_path is not None
    disk_bytes = store.resolve_artifact_path(inv.website.screenshot_path).read_bytes()
    assert hashlib.sha256(disk_bytes).hexdigest() == orig_sha

    # VPA demo@upi merged across HTML/visible_text/OCR/QR preserving all sources & evidence IDs!
    upi = next(
        i
        for i in res.indicators
        if i.indicator_type == IndicatorType.UPI_ID and i.normalized_value == "demo@upi"
    )
    assert SourceType.QR_CODE in upi.source_types_seen
    assert SourceType.OCR_TEXT_INPUT in upi.source_types_seen
    assert SourceType.VISIBLE_TEXT in upi.source_types_seen
    assert SourceType.HTML_SNAPSHOT in upi.source_types_seen
    assert len(upi.evidence_ids) == 2  # html_snapshot + screenshot

    # OCR-only IFSC also extracted via B2.2!
    assert any(
        i.indicator_type == IndicatorType.IFSC_CANDIDATE and i.normalized_value == "TEST0001234"
        for i in res.indicators
    )
    assert res.payment_result is not None
    assert res.payment_result.extraction_summary.evidence_artifact_sha256 is not None


def test_missing_tesseract_gives_partial_when_qr_succeeds(tmp_path: Path) -> None:
    store = EvidenceStore(evidence_root=tmp_path)
    qr_bytes = (FIXTURES / "qr_upi.png").read_bytes()
    inv = _build_inv(store, qr_bytes)

    svc = VisualPaymentService(
        evidence_store=store,
        configured_tesseract_cmd="Z:\\missing\\tesseract.exe",
    )
    res = svc.process_investigation(inv)

    assert res.qr_status == VisualPaymentStatus.COMPLETED
    assert res.ocr_status == VisualPaymentStatus.UNAVAILABLE
    assert res.overall_status == VisualPaymentStatus.PARTIAL
    assert any("OCR_ENGINE_UNAVAILABLE" in e for e in res.errors)


def test_corrupted_screenshot_is_rejected_before_processing(tmp_path: Path) -> None:
    store = EvidenceStore(evidence_root=tmp_path)
    inv = _build_inv(store, (FIXTURES / "qr_upi.png").read_bytes())
    assert inv.website is not None and inv.website.screenshot_path is not None
    store.resolve_artifact_path(inv.website.screenshot_path).write_bytes(b"TAMPERED!")

    svc = VisualPaymentService(evidence_store=store, ocr_runner=_FakeOcrRunner("demo@upi"))
    res = svc.process_investigation(inv)

    assert res.overall_status == VisualPaymentStatus.FAILED
    assert res.qr_status == VisualPaymentStatus.NOT_RUN
    assert res.ocr_status == VisualPaymentStatus.NOT_RUN
    assert any("SOURCE_SCREENSHOT_CORRUPTED" in e for e in res.errors)


def test_no_screenshot_and_disabled_statuses(tmp_path: Path) -> None:
    store = EvidenceStore(evidence_root=tmp_path)
    inv_no_ss = _build_inv(store, None)
    svc = VisualPaymentService(evidence_store=store)

    no_content = svc.process_investigation(inv_no_ss)
    assert no_content.overall_status == VisualPaymentStatus.NO_CONTENT

    not_run = svc.process_investigation(inv_no_ss, enabled=False)
    assert not_run.overall_status == VisualPaymentStatus.NOT_RUN


def test_persisted_payment_analysis_json_includes_qr_only_indicators(tmp_path: Path) -> None:
    import json

    from backend.evidence.models import AuditAction, VerificationStatus

    store = EvidenceStore(evidence_root=tmp_path)
    audit = AuditLogger(store)
    inv = _build_inv(
        store,
        (FIXTURES / "qr_upi.png").read_bytes(),
        html_bytes=b"<html><body><p>No VPA in HTML</p></body></html>",
        visible_text="No VPA in visible text",
    )
    svc = VisualPaymentService(
        evidence_store=store,
        audit_logger=audit,
        ocr_runner=_FakeOcrRunner("No VPA in OCR text"),
    )

    res = svc.process_investigation(inv, persist_payment_artifact=True)
    assert res.source_verification is not None
    assert res.source_verification.status == VerificationStatus.VERIFIED
    assert any(i.normalized_value == "demo@upi" for i in res.indicators)
    assert res.payment_result is not None
    art_path = res.payment_result.extraction_summary.evidence_artifact_path
    assert art_path is not None
    assert "/payment/" in art_path

    persisted = json.loads(store.resolve_artifact_path(art_path).read_text(encoding="utf-8"))
    persisted_vpas = [
        i["normalized_value"] for i in persisted["indicators"] if i["indicator_type"] == "upi_id"
    ]
    assert "demo@upi" in persisted_vpas

    events = audit.read_events(inv.investigation_id)
    assert any(
        e.action == AuditAction.EVIDENCE_CREATED
        and e.details.get("artifact_type") == "payment_analysis_json"
        for e in events
    )
