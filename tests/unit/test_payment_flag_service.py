"""Integration tests for backend/investigation/payment_flag_service.py."""

from __future__ import annotations

from pathlib import Path
from uuid import uuid4

from backend.evidence import ArtifactType, EvidenceProvenance, EvidenceStore
from backend.investigation.models import (
    CollectionStatus,
    EvidenceMetadata,
    InvestigationResult,
    WebsiteSnapshot,
)
from backend.investigation.payment_flag_models import (
    SLOT_IDS,
    FlagAssessmentStatus,
    SlotConfigurationStatus,
)
from backend.investigation.payment_flag_service import PaymentFlagService
from backend.investigation.payment_models import (
    ExtractionStatus,
    PaymentExtractionError,
    PaymentExtractionResult,
)
from backend.investigation.visual_payment_service import VisualPaymentService


def test_service_default_investigation_returns_16_unconfigured_slots(tmp_path: Path) -> None:
    store = EvidenceStore(evidence_root=tmp_path)
    inv_id = uuid4()
    html_rec = store.store_bytes(
        investigation_id=inv_id,
        artifact_type=ArtifactType.HTML_SNAPSHOT,
        content=b"<html><body>Pay demo@upi</body></html>",
        extension="html",
        mime_type="text/html",
        provenance=EvidenceProvenance(
            collection_method="headless_render_readonly",
            source_url="https://shop.example.test/",
        ),
    )
    inv = InvestigationResult(
        investigation_id=inv_id,
        indicator_id=uuid4(),
        requested_url="https://shop.example.test/",
        collection_status=CollectionStatus.COMPLETED,
        website=WebsiteSnapshot(
            requested_url="https://shop.example.test/",
            final_url="https://shop.example.test/",
            visible_text="Pay demo@upi",
            html_snapshot_path=html_rec.storage_path,
            html_sha256=html_rec.sha256_hash,
        ),
        evidence=[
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
        ],
    )

    visual_svc = VisualPaymentService(evidence_store=store)
    flag_svc = PaymentFlagService(evidence_store=store, visual_service=visual_svc)
    res = flag_svc.assess_investigation(inv)

    assert res.framework_status == "UNCONFIGURED_DEFAULT"
    assert [a.slot_id for a in res.assessments] == list(SLOT_IDS)
    assert all(a.configuration_status == SlotConfigurationStatus.UNCONFIGURED for a in res.assessments)
    assert all(a.assessment_status == FlagAssessmentStatus.NOT_ASSESSABLE for a in res.assessments)
    assert res.coverage.configuration_coverage == 0.0
    assert res.coverage.assessment_coverage == 0.0


def test_service_preserves_upstream_payment_failure_errors() -> None:
    inv_id = uuid4()
    failed_pay = PaymentExtractionResult(
        investigation_id=inv_id,
        extraction_status=ExtractionStatus.FAILED,
        errors=[
            PaymentExtractionError(
                code="NO_WEBSITE_SNAPSHOT",
                message="No snapshot available.",
                source="investigation_result",
            )
        ],
    )
    svc = PaymentFlagService()
    res = svc.assess_from_results(investigation_id=inv_id, payment_result=failed_pay)

    assert len(res.assessments) == 16
    assert all(a.assessment_status == FlagAssessmentStatus.NOT_ASSESSABLE for a in res.assessments)
    assert any("PAYMENT_NO_WEBSITE_SNAPSHOT" in e for e in res.errors)
    assert any("PAYMENT_EXTRACTION_FAILED" in e for e in res.errors)


def test_service_scopes_corrupted_evidence_to_exact_id() -> None:
    from backend.investigation.payment_flag_models import FlagAssessmentStatus
    from backend.investigation.payment_flag_registry import (
        PaymentFlagEvaluatorInput,
        PaymentFlagEvaluatorOutput,
        PaymentFlagRegistry,
    )
    from backend.investigation.payment_models import (
        ExtractedPaymentIndicator,
        ExtractionMethod,
        IndicatorType,
        PaymentExtractionSummary,
        SourceType,
    )

    html_ev_id = uuid4()
    ss_ev_id = uuid4()
    captured: dict[str, tuple[object, ...]] = {}

    class _SpyEvaluator:
        def evaluate(self, data: PaymentFlagEvaluatorInput) -> PaymentFlagEvaluatorOutput:
            captured["available"] = data.available_evidence_ids
            return PaymentFlagEvaluatorOutput(
                status=FlagAssessmentStatus.ABSENT,
                reason="SPY_OK",
            )

    from pathlib import Path as _Path

    reg = PaymentFlagRegistry(evaluators={"synthetic_upi_present": _SpyEvaluator()})
    cfg = (_Path(__file__).resolve().parent.parent / "fixtures" / "payment_flags" / "synthetic_configuration.json").read_text(encoding="utf-8")
    reg.load_config_json(cfg)

    ind = ExtractedPaymentIndicator(
        indicator_type=IndicatorType.UPI_ID,
        original_value="demo@upi",
        normalized_value="demo@upi",
        source_type=SourceType.QR_CODE,
        evidence_ids=[ss_ev_id],
        context="demo@upi",
        extraction_method=ExtractionMethod.QR_DECODER_DETERMINISTIC,
        confidence=0.9,
    )
    pay_res = PaymentExtractionResult(
        investigation_id=uuid4(),
        extraction_status=ExtractionStatus.PARTIAL,
        indicators=[ind],
        errors=[
            PaymentExtractionError(
                code="SOURCE_EVIDENCE_CORRUPTED",
                message="HTML snapshot corrupted.",
                source="evidence_verifier",
                evidence_id=html_ev_id,
            )
        ],
        extraction_summary=PaymentExtractionSummary(
            total_indicators=1,
            sources_inspected=["html_snapshot"],
        ),
    )

    svc = PaymentFlagService(registry=reg)
    svc.assess_from_results(
        investigation_id=pay_res.investigation_id,
        payment_result=pay_res,
        available_evidence_ids={html_ev_id, ss_ev_id},
    )
    # html_ev_id is excluded as corrupted, while unrelated ss_ev_id stays available.
    assert captured["available"] == (ss_ev_id,)


def test_service_never_auto_trusts_visual_source_when_verification_is_none() -> None:
    from pathlib import Path as _Path

    from backend.evidence.models import VerificationReport, VerificationStatus
    from backend.investigation.payment_flag_registry import (
        PaymentFlagEvaluatorInput,
        PaymentFlagEvaluatorOutput,
        PaymentFlagRegistry,
    )
    from backend.investigation.payment_models import PaymentExtractionSummary
    from backend.investigation.qr_models import QrBatchResult, QrDecodeStatus
    from backend.investigation.visual_payment_service import VisualPaymentStatus

    inv_id = uuid4()
    ss_ev_id = uuid4()
    other_verified_id = uuid4()
    corrupted_id = uuid4()
    seen: list[tuple[object, ...]] = []

    class _Spy:
        def evaluate(self, data: PaymentFlagEvaluatorInput) -> PaymentFlagEvaluatorOutput:
            seen.append(data.available_evidence_ids)
            return PaymentFlagEvaluatorOutput(
                status=FlagAssessmentStatus.ABSENT,
                reason="SPY",
            )

    reg = PaymentFlagRegistry(evaluators={"synthetic_upi_present": _Spy()})
    cfg = (
        _Path(__file__).resolve().parent.parent
        / "fixtures"
        / "payment_flags"
        / "synthetic_configuration.json"
    ).read_text(encoding="utf-8")
    reg.load_config_json(cfg)
    svc = PaymentFlagService(registry=reg)

    pay_res = PaymentExtractionResult(
        investigation_id=inv_id,
        extraction_status=ExtractionStatus.COMPLETED,
        extraction_summary=PaymentExtractionSummary(sources_inspected=["html_snapshot"]),
    )
    base_vis = dict(
        investigation_id=inv_id,
        source_evidence_id=ss_ev_id,
        overall_status=VisualPaymentStatus.COMPLETED,
        qr_status=VisualPaymentStatus.COMPLETED,
        ocr_status=VisualPaymentStatus.NOT_RUN,
        qr_result=QrBatchResult(
            investigation_id=inv_id,
            decode_status=QrDecodeStatus.DECODED,
            decoder_version="test",
        ),
    )
    from backend.investigation.visual_payment_service import VisualPaymentResult

    # Case 1: source_verification=None + explicit empty available_evidence_ids
    svc.assess_from_results(
        investigation_id=inv_id,
        payment_result=pay_res,
        visual_result=VisualPaymentResult(**base_vis, source_verification=None),
        available_evidence_ids=set(),
    )
    assert seen[-1] == ()

    # Case 2: source_verification=None + available_evidence_ids=None
    svc.assess_from_results(
        investigation_id=inv_id,
        payment_result=pay_res,
        visual_result=VisualPaymentResult(**base_vis, source_verification=None),
        available_evidence_ids=None,
    )
    assert seen[-1] == ()

    # Case 3: explicit UNVERIFIED report stays untrusted even if listed in available_evidence_ids
    unver_rep = VerificationReport(
        evidence_id=ss_ev_id,
        investigation_id=inv_id,
        storage_path="investigations/x/screenshots/y.png",
        expected_sha256="a" * 64,
        status=VerificationStatus.UNVERIFIED,
        reason="FILE_MISSING",
    )
    svc.assess_from_results(
        investigation_id=inv_id,
        payment_result=pay_res,
        visual_result=VisualPaymentResult(**base_vis, source_verification=unver_rep),
        available_evidence_ids={ss_ev_id, other_verified_id},
        corrupted_evidence_ids={corrupted_id},
    )
    assert seen[-1] == (other_verified_id,)

    # Case 4: explicit VERIFIED report is trusted when available_evidence_ids=None
    ver_rep = VerificationReport(
        evidence_id=ss_ev_id,
        investigation_id=inv_id,
        storage_path="investigations/x/screenshots/y.png",
        expected_sha256="a" * 64,
        actual_sha256="a" * 64,
        status=VerificationStatus.VERIFIED,
    )
    svc.assess_from_results(
        investigation_id=inv_id,
        payment_result=pay_res,
        visual_result=VisualPaymentResult(**base_vis, source_verification=ver_rep),
        available_evidence_ids=None,
        corrupted_evidence_ids={corrupted_id},
    )
    assert seen[-1] == (ss_ev_id,)


def test_service_rejects_cross_investigation_verification_reports_and_results() -> None:
    from pathlib import Path as _Path

    from backend.evidence.models import VerificationReport, VerificationStatus
    from backend.investigation.payment_flag_registry import (
        PaymentFlagEvaluatorInput,
        PaymentFlagEvaluatorOutput,
        PaymentFlagRegistry,
    )
    from backend.investigation.payment_models import PaymentExtractionSummary
    from backend.investigation.qr_models import QrBatchResult, QrDecodeStatus
    from backend.investigation.visual_payment_service import VisualPaymentResult, VisualPaymentStatus

    inv_a = uuid4()
    inv_b = uuid4()
    pay_ev = uuid4()
    vis_ev = uuid4()
    seen: list[tuple[object, ...]] = []

    class _Spy:
        def evaluate(self, data: PaymentFlagEvaluatorInput) -> PaymentFlagEvaluatorOutput:
            seen.append(data.available_evidence_ids)
            return PaymentFlagEvaluatorOutput(status=FlagAssessmentStatus.ABSENT, reason="OK")

    reg = PaymentFlagRegistry(evaluators={"synthetic_upi_present": _Spy()})
    cfg = (
        _Path(__file__).resolve().parent.parent
        / "fixtures"
        / "payment_flags"
        / "synthetic_configuration.json"
    ).read_text(encoding="utf-8")
    reg.load_config_json(cfg)
    svc = PaymentFlagService(registry=reg)

    pay_ok_ver = VerificationReport(
        evidence_id=pay_ev,
        investigation_id=inv_a,
        storage_path="a.html",
        expected_sha256="a" * 64,
        actual_sha256="a" * 64,
        status=VerificationStatus.VERIFIED,
    )
    pay_wrong_ver = pay_ok_ver.model_copy(update={"investigation_id": inv_b})
    vis_ok_ver = VerificationReport(
        evidence_id=vis_ev,
        investigation_id=inv_a,
        storage_path="a.png",
        expected_sha256="b" * 64,
        actual_sha256="b" * 64,
        status=VerificationStatus.VERIFIED,
    )
    vis_wrong_ver = vis_ok_ver.model_copy(update={"investigation_id": inv_b})

    pay_base = PaymentExtractionResult(
        investigation_id=inv_a,
        extraction_status=ExtractionStatus.COMPLETED,
        extraction_summary=PaymentExtractionSummary(sources_inspected=["html_snapshot"]),
        source_verification=pay_ok_ver,
    )
    vis_base = VisualPaymentResult(
        investigation_id=inv_a,
        source_evidence_id=vis_ev,
        overall_status=VisualPaymentStatus.COMPLETED,
        qr_status=VisualPaymentStatus.COMPLETED,
        ocr_status=VisualPaymentStatus.NOT_RUN,
        qr_result=QrBatchResult(investigation_id=inv_a, decode_status=QrDecodeStatus.DECODED, decoder_version="t"),
        source_verification=vis_ok_ver,
    )

    # 1. Both match active investigation_id -> both trusted
    r_ok = svc.assess_from_results(
        investigation_id=inv_a, payment_result=pay_base, visual_result=vis_base
    )
    assert set(seen[-1]) == {pay_ev, vis_ev}
    assert not any("CROSS_INVESTIGATION" in e for e in r_ok.errors)

    # 2. Wrong payment verification investigation_id -> payment excluded, visual kept
    r_pw = svc.assess_from_results(
        investigation_id=inv_a,
        payment_result=pay_base.model_copy(update={"source_verification": pay_wrong_ver}),
        visual_result=vis_base,
    )
    assert seen[-1] == (vis_ev,)
    assert any("CROSS_INVESTIGATION_VERIFICATION_REPORT" in e for e in r_pw.errors)

    # 3. Wrong visual verification investigation_id -> visual excluded, payment kept
    r_vw = svc.assess_from_results(
        investigation_id=inv_a,
        payment_result=pay_base,
        visual_result=vis_base.model_copy(update={"source_verification": vis_wrong_ver}),
    )
    assert seen[-1] == (pay_ev,)
    assert any("CROSS_INVESTIGATION_VERIFICATION_REPORT" in e for e in r_vw.errors)

    # 4. Both wrong verification investigation_ids -> empty trusted set
    svc.assess_from_results(
        investigation_id=inv_a,
        payment_result=pay_base.model_copy(update={"source_verification": pay_wrong_ver}),
        visual_result=vis_base.model_copy(update={"source_verification": vis_wrong_ver}),
    )
    assert seen[-1] == ()

    # 5. Wrong PaymentExtractionResult / VisualPaymentResult investigation_id rejected even if passed in available_evidence_ids
    r_res_wrong = svc.assess_from_results(
        investigation_id=inv_a,
        payment_result=pay_base.model_copy(update={"investigation_id": inv_b}),
        visual_result=vis_base.model_copy(update={"investigation_id": inv_b}),
        available_evidence_ids={pay_ev, vis_ev},
    )
    assert any("CROSS_INVESTIGATION_PAYMENT_RESULT" in e for e in r_res_wrong.errors)
    assert any("CROSS_INVESTIGATION_VISUAL_RESULT" in e for e in r_res_wrong.errors)
    assert r_res_wrong.framework_status in ("PARTIAL", "FAILED")
