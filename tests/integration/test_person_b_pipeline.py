"""End-to-end integration tests for PersonBPipeline (Phase B2.5)."""

from __future__ import annotations

from pathlib import Path
from uuid import UUID, uuid4

import pytest
from PIL import Image

from backend.evidence import AuditLogger, EvidenceStore
from backend.investigation.models import (
    CollectionStatus,
    EvidenceMetadata,
    InvestigationRequest,
    InvestigationResult,
    WebsiteSnapshot,
)
from backend.investigation.ocr_models import OcrSegment
from backend.investigation.payment_flag_models import SLOT_IDS, FlagAssessmentStatus, SlotConfigurationStatus
from backend.investigation.payment_models import IndicatorType, SourceType
from backend.investigation.person_b_pipeline import PersonBPipeline
from backend.investigation.pipeline_models import PipelineStatus
from backend.investigation.qr_models import BoundingBox

QR_FIXTURES = Path(__file__).resolve().parent.parent / "fixtures" / "visual_payment"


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
                text=self._text[:40],
                confidence=90.0,
                bounding_box=BoundingBox(x=0, y=0, width=100, height=20),
            )
        ]


class _FakeWebsiteService:
    def __init__(
        self,
        store: EvidenceStore,
        *,
        html_bytes: bytes | None,
        screenshot_bytes: bytes | None,
        visible_text: str,
        status: CollectionStatus = CollectionStatus.COMPLETED,
        fixed_inv_id: UUID | None = None,
    ) -> None:
        self._store = store
        self._html_bytes = html_bytes
        self._screenshot_bytes = screenshot_bytes
        self._visible_text = visible_text
        self._status = status
        self._fixed_inv_id = fixed_inv_id

    async def investigate(self, request: InvestigationRequest) -> InvestigationResult:
        from backend.evidence import ArtifactType, EvidenceProvenance

        inv_id = self._fixed_inv_id or uuid4()
        ev_list: list[EvidenceMetadata] = []
        html_path = None
        html_sha = None
        ss_path = None
        ss_sha = None

        if self._html_bytes is not None:
            rec = self._store.store_bytes(
                investigation_id=inv_id,
                artifact_type=ArtifactType.HTML_SNAPSHOT,
                content=self._html_bytes,
                extension="html",
                mime_type="text/html; charset=utf-8",
                provenance=EvidenceProvenance(
                    collection_method="headless_render_readonly",
                    source_url=request.target_url,
                ),
            )
            html_path = rec.storage_path
            html_sha = rec.sha256_hash
            ev_list.append(
                EvidenceMetadata(
                    evidence_id=rec.evidence_id,
                    investigation_id=inv_id,
                    artifact_type="html_snapshot",
                    storage_path=rec.storage_path,
                    sha256_hash=rec.sha256_hash,
                    byte_size=rec.byte_size,
                    collected_at=rec.created_at,
                    collection_method="headless_render_readonly",
                    verification_status="VERIFIED",
                )
            )

        if self._screenshot_bytes is not None:
            rec = self._store.store_bytes(
                investigation_id=inv_id,
                artifact_type=ArtifactType.SCREENSHOT,
                content=self._screenshot_bytes,
                extension="png",
                mime_type="image/png",
                provenance=EvidenceProvenance(
                    collection_method="headless_render_readonly",
                    source_url=request.target_url,
                ),
            )
            ss_path = rec.storage_path
            ss_sha = rec.sha256_hash
            ev_list.append(
                EvidenceMetadata(
                    evidence_id=rec.evidence_id,
                    investigation_id=inv_id,
                    artifact_type="screenshot",
                    storage_path=rec.storage_path,
                    sha256_hash=rec.sha256_hash,
                    byte_size=rec.byte_size,
                    collected_at=rec.created_at,
                    collection_method="headless_render_readonly",
                    verification_status="VERIFIED",
                )
            )

        return InvestigationResult(
            investigation_id=inv_id,
            indicator_id=request.indicator_id,
            requested_url=request.target_url,
            collection_status=self._status,
            website=WebsiteSnapshot(
                requested_url=request.target_url,
                final_url=request.target_url,
                http_status=200,
                visible_text=self._visible_text,
                html_snapshot_path=html_path,
                html_sha256=html_sha,
                screenshot_path=ss_path,
                screenshot_sha256=ss_sha,
            ),
            evidence=ev_list,
        )


@pytest.mark.asyncio
async def test_complete_synthetic_pipeline_and_cross_source_dedup(tmp_path: Path) -> None:
    store = EvidenceStore(evidence_root=tmp_path)
    audit = AuditLogger(store)
    html = (
        b"<html><body><p>Pay demo@upi</p>"
        b"<a href='upi://pay?pa=demo@upi&amp;pn=Demo'>Pay Now</a></body></html>"
    )
    qr_bytes = (QR_FIXTURES / "qr_upi.png").read_bytes()

    ws = _FakeWebsiteService(
        store,
        html_bytes=html,
        screenshot_bytes=qr_bytes,
        visible_text="Pay demo@upi today",
    )
    pipeline = PersonBPipeline(
        evidence_store=store,
        audit_logger=audit,
        website_service=ws,  # type: ignore[arg-type]
        ocr_runner=_FakeOcrRunner("Scan and pay demo@upi"),
    )

    result = await pipeline.run(
        InvestigationRequest(target_url="https://synthetic.example.test/pay")
    )

    assert result.overall_status == PipelineStatus.COMPLETED
    assert result.evidence_verification.overall_status == "VERIFIED"
    assert result.evidence_verification.total_records == 3  # html, screenshot, payment json
    assert result.manifest is not None
    assert result.manifest.entry_count == 3
    assert result.manifest_path is not None
    assert result.audit_summary.event_count > 0
    assert result.audit_summary.tamper_proof is False

    # Cross-source dedup across HTML text, href, QR, OCR, and visible text
    upi = next(
        i
        for i in result.unified_indicators
        if i.indicator_type == IndicatorType.UPI_ID and i.normalized_value == "demo@upi"
    )
    assert SourceType.VISIBLE_TEXT in upi.source_types_seen
    assert SourceType.HTML_SNAPSHOT in upi.source_types_seen
    assert SourceType.ANCHOR_HREF in upi.source_types_seen
    assert SourceType.QR_CODE in upi.source_types_seen
    assert SourceType.OCR_TEXT_INPUT in upi.source_types_seen

    # 16 unconfigured payment flag slots
    assert result.payment_flag_assessments is not None
    assert len(result.payment_flag_assessments.assessments) == 16
    assert [a.slot_id for a in result.payment_flag_assessments.assessments] == list(SLOT_IDS)
    assert all(
        a.configuration_status == SlotConfigurationStatus.UNCONFIGURED
        and a.assessment_status == FlagAssessmentStatus.NOT_ASSESSABLE
        for a in result.payment_flag_assessments.assessments
    )
    assert result.payment_flag_assessments.coverage.configuration_coverage == 0.0
    assert result.payment_flag_assessments.coverage.assessment_coverage == 0.0


@pytest.mark.asyncio
async def test_blocked_private_url_stops_before_browser_and_evidence(tmp_path: Path) -> None:
    pipeline = PersonBPipeline(evidence_root=tmp_path)  # Real production B1 service
    result = await pipeline.run(InvestigationRequest(target_url="http://127.0.0.1:8000/secret"))

    assert result.overall_status == PipelineStatus.BLOCKED
    assert result.evidence_records == []
    assert result.manifest is None
    assert result.evidence_verification.overall_status == "NOT_AVAILABLE"
    assert any("SSRF_BLOCKED" in e for e in result.errors)
    assert result.audit_summary.event_count == 1
    assert "EVIDENCE_ACCESS_FAILED" in result.audit_summary.actions_recorded


@pytest.mark.asyncio
async def test_pipeline_rejects_mismatched_evidence_root(tmp_path: Path) -> None:
    from backend.investigation.service import WebsiteInvestigationService

    store_a = EvidenceStore(evidence_root=tmp_path / "root_a")
    ws_b = WebsiteInvestigationService(evidence_root=tmp_path / "root_b")
    with pytest.raises(ValueError, match="Mismatched evidence_root"):
        PersonBPipeline(evidence_store=store_a, website_service=ws_b)


@pytest.mark.asyncio
async def test_pipeline_disabled_screenshot_stays_completed_and_no_double_verify(
    tmp_path: Path,
) -> None:
    from backend.evidence.models import ArtifactType, AuditAction
    from backend.investigation.models import InvestigationOptions

    store = EvidenceStore(evidence_root=tmp_path)
    audit = AuditLogger(store)
    ws = _FakeWebsiteService(
        store,
        html_bytes=b"<html><body>demo@upi</body></html>",
        screenshot_bytes=None,
        visible_text="demo@upi",
        status=CollectionStatus.COMPLETED,
    )
    pipeline = PersonBPipeline(
        evidence_store=store,
        audit_logger=audit,
        website_service=ws,  # type: ignore[arg-type]
    )
    res = await pipeline.run(
        InvestigationRequest(
            target_url="https://synthetic.example.test/no-ss",
            options=InvestigationOptions(capture_screenshot=False),
        )
    )
    assert res.overall_status == PipelineStatus.COMPLETED
    # Payment analysis artifact uses PAYMENT_ANALYSIS_JSON and real byte_size.
    pay_rec = next(r for r in res.evidence_records if r.artifact_type == ArtifactType.PAYMENT_ANALYSIS_JSON)
    disk_bytes = store.resolve_artifact_path(pay_rec.storage_path).read_bytes()
    assert pay_rec.byte_size == len(disk_bytes) and pay_rec.byte_size > 0

    # Exactly 1 EVIDENCE_VERIFIED audit event per artifact (no redundant double hashing).
    verified_events = [
        e for e in audit.read_events(res.investigation_id) if e.action == AuditAction.EVIDENCE_VERIFIED
    ]
    assert len(verified_events) == len(res.evidence_records)
    assert len({e.evidence_id for e in verified_events}) == len(res.evidence_records)


@pytest.mark.asyncio
async def test_pipeline_separates_unverified_from_corrupted_for_flags(tmp_path: Path) -> None:
    store = EvidenceStore(evidence_root=tmp_path)
    seen_flags: dict[str, set[UUID]] = {}

    class _MissingHtmlVisual:
        def __init__(self, inner: object) -> None:
            self._inner = inner

        def process_investigation(self, result: InvestigationResult, **kwargs: object) -> object:
            html_meta = next(e for e in result.evidence if e.artifact_type == "html_snapshot")
            store.resolve_artifact_path(html_meta.storage_path).unlink()
            return self._inner.process_investigation(result, **kwargs)  # type: ignore[attr-defined]

    class _SpyFlagService:
        def assess_from_results(
            self,
            *,
            investigation_id: UUID,
            available_evidence_ids: set[UUID] | None = None,
            corrupted_evidence_ids: set[UUID] | None = None,
            **kwargs: object,
        ) -> object:
            from backend.investigation.payment_flag_engine import PaymentFlagEngine
            from backend.investigation.payment_flag_registry import PaymentFlagRegistry

            seen_flags["available"] = set(available_evidence_ids or ())
            seen_flags["corrupted"] = set(corrupted_evidence_ids or ())
            return PaymentFlagEngine(PaymentFlagRegistry()).evaluate(
                investigation_id=investigation_id,
                available_evidence_ids=available_evidence_ids,
                corrupted_evidence_ids=corrupted_evidence_ids,
            )

    ws = _FakeWebsiteService(
        store,
        html_bytes=b"<html><body>demo@upi</body></html>",
        screenshot_bytes=(QR_FIXTURES / "qr_upi.png").read_bytes(),
        visible_text="demo@upi",
    )
    base = PersonBPipeline(
        evidence_store=store,
        website_service=ws,  # type: ignore[arg-type]
        ocr_runner=_FakeOcrRunner("demo@upi"),
    )
    pipeline = PersonBPipeline(
        evidence_store=store,
        website_service=ws,  # type: ignore[arg-type]
        visual_service=_MissingHtmlVisual(base._visual_service),  # type: ignore[arg-type]
        flag_service=_SpyFlagService(),  # type: ignore[arg-type]
    )
    res = await pipeline.run(InvestigationRequest(target_url="https://synthetic.example.test/missing"))
    assert res.evidence_verification.unverified_count == 1
    assert res.evidence_verification.corrupted_count == 0
    assert seen_flags["corrupted"] == set()


def test_pipeline_validates_audit_nested_relative_and_case_roots(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import os

    from backend.investigation.payment_flag_service import PaymentFlagService
    from backend.investigation.payment_service import PaymentExtractionService
    from backend.investigation.service import WebsiteInvestigationService

    root_a = tmp_path / "root_a"
    root_b = tmp_path / "root_b"
    root_a.mkdir()
    root_b.mkdir()
    store_a = EvidenceStore(evidence_root=root_a)
    store_b = EvidenceStore(evidence_root=root_b)

    # Mismatched AuditLogger root rejected
    with pytest.raises(ValueError, match="audit_logger"):
        PersonBPipeline(evidence_store=store_a, audit_logger=AuditLogger(store_b))

    # Mismatched nested PaymentFlagService.payment_service root rejected
    nested_bad_flags = PaymentFlagService(
        evidence_store=store_a,
        payment_service=PaymentExtractionService(evidence_store=store_b),
    )
    with pytest.raises(ValueError, match="flag_service.payment_service"):
        PersonBPipeline(evidence_store=store_a, flag_service=nested_bad_flags)

    # Relative vs absolute equivalent paths accepted
    monkeypatch.chdir(tmp_path)
    rel_store = EvidenceStore(evidence_root=Path("root_a"))
    abs_ws = WebsiteInvestigationService(evidence_root=root_a.resolve())
    p_rel = PersonBPipeline(evidence_store=rel_store, website_service=abs_ws)
    assert p_rel._store.root == Path("root_a")

    # Case-variant equivalent path accepted on Windows
    if os.name == "nt":
        upper_root = Path(str(root_a.resolve()).upper())
        case_ws = WebsiteInvestigationService(evidence_root=upper_root)
        p_case = PersonBPipeline(evidence_store=store_a, website_service=case_ws)
        assert p_case._store.root == root_a
