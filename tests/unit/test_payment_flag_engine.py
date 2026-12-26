"""Unit tests for backend/investigation/payment_flag_engine.py."""

from __future__ import annotations

from pathlib import Path
from uuid import uuid4

from backend.investigation.payment_flag_engine import PaymentFlagEngine
from backend.investigation.payment_flag_models import (
    SLOT_IDS,
    FlagAssessmentStatus,
    FlagProcessingStatus,
    SlotConfigurationStatus,
)
from backend.investigation.payment_flag_registry import (
    PaymentFlagEvaluatorInput,
    PaymentFlagEvaluatorOutput,
    PaymentFlagRegistry,
)
from backend.investigation.payment_models import (
    ExtractedPaymentIndicator,
    ExtractionMethod,
    ExtractionStatus,
    IndicatorType,
    PaymentExtractionResult,
    PaymentExtractionSummary,
    SourceType,
)

FIXTURES = Path(__file__).resolve().parent.parent / "fixtures" / "payment_flags"


class _SyntheticUpiEvaluator:
    def evaluate(self, data: PaymentFlagEvaluatorInput) -> PaymentFlagEvaluatorOutput:
        fake_ev = uuid4()  # Should be filtered out by engine!
        upi_inds = [i for i in data.indicators if i.indicator_type == IndicatorType.UPI_ID]
        if upi_inds:
            return PaymentFlagEvaluatorOutput(
                status=FlagAssessmentStatus.PRESENT,
                reason="SYNTHETIC_UPI_OBSERVED",
                explanation="Synthetic test evaluator observed UPI indicator.",
                related_indicator_ids=[upi_inds[0].indicator_id, uuid4()],
                evidence_ids=[*upi_inds[0].evidence_ids, fake_ev],
                source_types=["html_snapshot"],
                verification_required=True,
            )
        return PaymentFlagEvaluatorOutput(
            status=FlagAssessmentStatus.ABSENT,
            reason="SYNTHETIC_UPI_NOT_OBSERVED",
        )


def test_default_unconfigured_engine_returns_16_not_assessable_slots() -> None:
    engine = PaymentFlagEngine(PaymentFlagRegistry())
    inv_id = uuid4()

    r1 = engine.evaluate(investigation_id=inv_id)
    r2 = engine.evaluate(investigation_id=inv_id)

    assert r1.framework_status == "UNCONFIGURED_DEFAULT"
    assert len(r1.assessments) == 16
    assert [a.slot_id for a in r1.assessments] == list(SLOT_IDS)
    assert [a.slot_id for a in r2.assessments] == list(SLOT_IDS)
    assert r1.coverage.configured_slots == 0
    assert r1.coverage.configuration_coverage == 0.0
    assert r1.coverage.assessable_slots == 0
    assert r1.coverage.assessment_coverage == 0.0

    for a in r1.assessments:
        assert a.configuration_status == SlotConfigurationStatus.UNCONFIGURED
        assert a.assessment_status == FlagAssessmentStatus.NOT_ASSESSABLE
        assert a.processing_status == FlagProcessingStatus.NOT_RUN
        assert a.reason == "OFFICIAL_CRITERIA_NOT_CONFIGURED"


def test_configured_slot_gates_and_filters_fabricated_ids() -> None:
    reg = PaymentFlagRegistry(evaluators={"synthetic_upi_present": _SyntheticUpiEvaluator()})
    reg.load_config_json((FIXTURES / "synthetic_configuration.json").read_text(encoding="utf-8"))
    engine = PaymentFlagEngine(reg)

    inv_id = uuid4()
    ev_id = uuid4()
    ind = ExtractedPaymentIndicator(
        indicator_type=IndicatorType.UPI_ID,
        original_value="demo@upi",
        normalized_value="demo@upi",
        source_type=SourceType.HTML_SNAPSHOT,
        evidence_ids=[ev_id],
        context="demo@upi",
        extraction_method=ExtractionMethod.REGEX_DETERMINISTIC,
        confidence=0.85,
    )
    pay_res = PaymentExtractionResult(
        investigation_id=inv_id,
        extraction_status=ExtractionStatus.COMPLETED,
        indicators=[ind],
        extraction_summary=PaymentExtractionSummary(
            total_indicators=1,
            sources_inspected=["html_snapshot"],
        ),
    )

    out = engine.evaluate(
        investigation_id=inv_id,
        payment_result=pay_res,
        available_evidence_ids={ev_id},
    )

    assert out.framework_status == "PARTIAL"
    assert out.coverage.configured_slots == 1
    assert out.coverage.configuration_coverage == round(1 / 16, 4)
    assert out.coverage.assessable_slots == 1
    assert out.coverage.assessment_coverage == round(1 / 16, 4)

    by_slot = {a.slot_id: a for a in out.assessments}
    s1 = by_slot["PAYMENT_SLOT_01"]
    assert s1.assessment_status == FlagAssessmentStatus.PRESENT
    assert s1.processing_status == FlagProcessingStatus.AWAITING_HUMAN_REVIEW
    assert s1.verification_required is True
    # Engine filtered out fabricated indicator/evidence UUIDs and surfaced errors!
    assert s1.related_indicator_ids == [ind.indicator_id]
    assert s1.evidence_ids == [ev_id]
    assert any("INVALID_INDICATOR_REFERENCE:" in e for e in out.errors)
    assert any("INVALID_EVIDENCE_REFERENCE:" in e for e in out.errors)

    s2 = by_slot["PAYMENT_SLOT_02"]
    assert s2.configuration_status == SlotConfigurationStatus.DISABLED
    assert s2.assessment_status == FlagAssessmentStatus.NOT_ASSESSABLE
    assert s2.reason == "SLOT_DISABLED"


def test_corrupted_and_missing_required_evidence_block_evaluation() -> None:
    reg = PaymentFlagRegistry(evaluators={"synthetic_upi_present": _SyntheticUpiEvaluator()})
    reg.load_config_json((FIXTURES / "synthetic_configuration.json").read_text(encoding="utf-8"))
    engine = PaymentFlagEngine(reg)

    inv_id = uuid4()
    bad_ev = uuid4()

    # Corrupted evidence
    corrupt_out = engine.evaluate(
        investigation_id=inv_id,
        corrupted_evidence_ids={bad_ev},
    )
    assert corrupt_out.assessments[0].assessment_status == FlagAssessmentStatus.NOT_ASSESSABLE
    assert corrupt_out.assessments[0].reason == "SOURCE_EVIDENCE_CORRUPTED"

    # Missing required html_snapshot source
    missing_out = engine.evaluate(
        investigation_id=inv_id,
        available_evidence_ids={uuid4()},
    )
    assert missing_out.assessments[0].assessment_status == FlagAssessmentStatus.NOT_ASSESSABLE
    assert missing_out.assessments[0].reason == "REQUIRED_EVIDENCE_UNAVAILABLE"


def test_evaluator_exception_recorded_honestly() -> None:
    class _BrokenEvaluator:
        def evaluate(self, data: PaymentFlagEvaluatorInput) -> PaymentFlagEvaluatorOutput:
            raise RuntimeError("boom")

    reg = PaymentFlagRegistry(evaluators={"synthetic_upi_present": _BrokenEvaluator()})
    reg.load_config_json((FIXTURES / "synthetic_configuration.json").read_text(encoding="utf-8"))
    engine = PaymentFlagEngine(reg)

    pay_res = PaymentExtractionResult(
        investigation_id=uuid4(),
        extraction_status=ExtractionStatus.COMPLETED,
        extraction_summary=PaymentExtractionSummary(sources_inspected=["html_snapshot"]),
    )
    out = engine.evaluate(investigation_id=pay_res.investigation_id, payment_result=pay_res)
    assert out.framework_status == "FAILED"
    assert out.assessments[0].processing_status == FlagProcessingStatus.FAILED
    assert out.assessments[0].reason == "EVALUATOR_ERROR"
    assert any("PAYMENT_SLOT_01_EVALUATOR_ERROR" in e for e in out.errors)


def test_engine_does_not_auto_trust_indicator_evidence_ids_and_inputs_are_tuples() -> None:
    observed: dict[str, object] = {}

    class _InspectingEvaluator:
        def evaluate(self, data: PaymentFlagEvaluatorInput) -> PaymentFlagEvaluatorOutput:
            observed["indicators_type"] = type(data.indicators)
            observed["evidence_type"] = type(data.available_evidence_ids)
            observed["evidence_ids"] = data.available_evidence_ids
            return PaymentFlagEvaluatorOutput(
                status=FlagAssessmentStatus.PRESENT,
                reason="SYNTHETIC_CHECK",
                evidence_ids=list(data.indicators[0].evidence_ids),
            )

    reg = PaymentFlagRegistry(evaluators={"synthetic_upi_present": _InspectingEvaluator()})
    reg.load_config_json((FIXTURES / "synthetic_configuration.json").read_text(encoding="utf-8"))
    engine = PaymentFlagEngine(reg)

    unverified_ev_id = uuid4()
    ind = ExtractedPaymentIndicator(
        indicator_type=IndicatorType.UPI_ID,
        original_value="demo@upi",
        normalized_value="demo@upi",
        source_type=SourceType.HTML_SNAPSHOT,
        evidence_ids=[unverified_ev_id],
        context="demo@upi",
        extraction_method=ExtractionMethod.REGEX_DETERMINISTIC,
        confidence=0.85,
    )
    pay_res = PaymentExtractionResult(
        investigation_id=uuid4(),
        extraction_status=ExtractionStatus.COMPLETED,
        indicators=[ind],
        extraction_summary=PaymentExtractionSummary(
            total_indicators=1,
            sources_inspected=["html_snapshot"],
        ),
    )

    out = engine.evaluate(
        investigation_id=pay_res.investigation_id,
        payment_result=pay_res,
        available_evidence_ids=set(),  # Explicitly NOT approved!
    )
    assert observed["indicators_type"] is tuple
    assert observed["evidence_type"] is tuple
    assert observed["evidence_ids"] == ()
    assert out.assessments[0].evidence_ids == []
    assert out.assessments[0].assessment_status == FlagAssessmentStatus.NOT_ASSESSABLE
    assert out.assessments[0].processing_status == FlagProcessingStatus.FAILED
    assert out.assessments[0].reason == "INVALID_EVALUATOR_PROVENANCE"
    assert any("INVALID_EVIDENCE_REFERENCE" in e for e in out.errors)


def test_evaluator_inputs_are_deeply_immutable_and_isolated() -> None:
    import json

    from backend.investigation.ocr_models import OcrExtractionResult, OcrSegment, OcrStatus
    from backend.investigation.qr_models import BoundingBox, QrBatchResult, QrDecodeStatus, QrPayloadType, QrDecodeResult
    from backend.investigation.visual_payment_service import VisualPaymentResult, VisualPaymentStatus

    inv_id = uuid4()
    ev_id = uuid4()
    mutation_failures: list[str] = []

    class _MutatingEvaluator:
        def evaluate(self, data: PaymentFlagEvaluatorInput) -> PaymentFlagEvaluatorOutput:
            # Every nested collection must be immutable and reject mutation attempts.
            for label, fn in (
                ("slot.evidence_requirements", lambda: data.slot.evidence_requirements.append("x")),  # type: ignore[attr-defined]
                ("slot.related_indicator_types", lambda: data.slot.related_indicator_types.append("x")),  # type: ignore[attr-defined]
                ("indicators[0].evidence_ids", lambda: data.indicators[0].evidence_ids.append(uuid4())),  # type: ignore[attr-defined]
                ("indicators[0].source_types_seen", lambda: data.indicators[0].source_types_seen.append(SourceType.QR_CODE)),  # type: ignore[attr-defined]
                ("indicators[0].metadata", lambda: data.indicators[0].metadata.__setitem__("hacked", True)),  # type: ignore[index]
                ("payment_result.indicators", lambda: data.payment_result.indicators.clear()),  # type: ignore[union-attr,attr-defined]
                ("payment_result.summary.counts", lambda: data.payment_result.extraction_summary.counts_by_type.__setitem__("x", 9)),  # type: ignore[union-attr,index]
                ("visual_result.errors", lambda: data.visual_result.errors.append("x")),  # type: ignore[union-attr,attr-defined]
                ("visual_result.qr_result.results", lambda: data.visual_result.qr_result.results.clear()),  # type: ignore[union-attr,attr-defined]
                ("visual_result.ocr_result.text_segments", lambda: data.visual_result.ocr_result.text_segments.clear()),  # type: ignore[union-attr,attr-defined]
            ):
                try:
                    fn()
                except (AttributeError, TypeError):
                    mutation_failures.append(label)

            # Frozen input must remain JSON-serializable despite MappingProxyType fields.
            serialized = json.dumps(data.model_dump(mode="json"))
            assert "demo@upi" in serialized

            return PaymentFlagEvaluatorOutput(
                status=FlagAssessmentStatus.PRESENT,
                reason="IMMUTABLE_OK",
                related_indicator_ids=[data.indicators[0].indicator_id],
                evidence_ids=[ev_id],
            )

    reg = PaymentFlagRegistry(evaluators={"synthetic_upi_present": _MutatingEvaluator()})
    reg.load_config_json((FIXTURES / "synthetic_configuration.json").read_text(encoding="utf-8"))
    engine = PaymentFlagEngine(reg)

    ind = ExtractedPaymentIndicator(
        indicator_type=IndicatorType.UPI_ID,
        original_value="demo@upi",
        normalized_value="demo@upi",
        source_type=SourceType.HTML_SNAPSHOT,
        evidence_ids=[ev_id],
        context="demo@upi",
        extraction_method=ExtractionMethod.REGEX_DETERMINISTIC,
        confidence=0.85,
        metadata={"handle": "upi"},
    )
    pay_res = PaymentExtractionResult(
        investigation_id=inv_id,
        extraction_status=ExtractionStatus.COMPLETED,
        indicators=[ind],
        extraction_summary=PaymentExtractionSummary(
            total_indicators=1,
            counts_by_type={"upi_id": 1},
            sources_inspected=["html_snapshot"],
        ),
    )
    vis_res = VisualPaymentResult(
        investigation_id=inv_id,
        source_evidence_id=ev_id,
        overall_status=VisualPaymentStatus.COMPLETED,
        qr_status=VisualPaymentStatus.COMPLETED,
        ocr_status=VisualPaymentStatus.COMPLETED,
        payment_result=pay_res,
        indicators=[ind],
        qr_result=QrBatchResult(
            investigation_id=inv_id,
            decode_status=QrDecodeStatus.DECODED,
            decoder_version="test",
            results=[
                QrDecodeResult(
                    investigation_id=inv_id,
                    payload="upi://pay?pa=demo@upi",
                    payload_type=QrPayloadType.UPI_URI,
                    decoder_version="test",
                )
            ],
        ),
        ocr_result=OcrExtractionResult(
            investigation_id=inv_id,
            extraction_status=OcrStatus.COMPLETED,
            extracted_text="demo@upi",
            text_segments=[
                OcrSegment(
                    text="demo@upi",
                    confidence=90.0,
                    bounding_box=BoundingBox(x=0, y=0, width=10, height=10),
                )
            ],
        ),
    )

    out = engine.evaluate(
        investigation_id=inv_id,
        payment_result=pay_res,
        visual_result=vis_res,
        available_evidence_ids={ev_id},
    )
    assert out.framework_status == "COMPLETED"
    assert len(mutation_failures) == 10
    # Original caller objects completely untouched
    assert ind.evidence_ids == [ev_id]
    assert ind.metadata == {"handle": "upi"}
    assert len(pay_res.indicators) == 1
    assert vis_res.errors == []


def test_engine_reports_invalid_corrupted_and_duplicate_evaluator_references() -> None:
    import json

    inv_id = uuid4()
    valid_ev = uuid4()
    corrupted_ev = uuid4()
    unknown_ev = uuid4()
    unknown_ind = uuid4()

    ind = ExtractedPaymentIndicator(
        indicator_type=IndicatorType.UPI_ID,
        original_value="demo@upi",
        normalized_value="demo@upi",
        source_type=SourceType.HTML_SNAPSHOT,
        evidence_ids=[valid_ev],
        context="demo@upi",
        extraction_method=ExtractionMethod.REGEX_DETERMINISTIC,
        confidence=0.85,
    )
    pay_res = PaymentExtractionResult(
        investigation_id=inv_id,
        extraction_status=ExtractionStatus.COMPLETED,
        indicators=[ind],
        extraction_summary=PaymentExtractionSummary(
            total_indicators=1,
            sources_inspected=["html_snapshot"],
        ),
    )

    class _MixedBadRefs:
        def evaluate(self, data: PaymentFlagEvaluatorInput) -> PaymentFlagEvaluatorOutput:
            return PaymentFlagEvaluatorOutput(
                status=FlagAssessmentStatus.PRESENT,
                reason="MIXED_REFS",
                related_indicator_ids=[ind.indicator_id, ind.indicator_id, unknown_ind],
                evidence_ids=[valid_ev, valid_ev, corrupted_ev, unknown_ev],
            )

    class _AllInvalidIndRefs:
        def evaluate(self, data: PaymentFlagEvaluatorInput) -> PaymentFlagEvaluatorOutput:
            return PaymentFlagEvaluatorOutput(
                status=FlagAssessmentStatus.PRESENT,
                reason="ALL_BAD_IND",
                related_indicator_ids=[unknown_ind],
                evidence_ids=[valid_ev],
            )

    class _CleanValidSlot:
        def evaluate(self, data: PaymentFlagEvaluatorInput) -> PaymentFlagEvaluatorOutput:
            return PaymentFlagEvaluatorOutput(
                status=FlagAssessmentStatus.PRESENT,
                reason="CLEAN_VALID",
                related_indicator_ids=[ind.indicator_id],
                evidence_ids=[valid_ev],
            )

    cfg_dict = json.loads((FIXTURES / "synthetic_configuration.json").read_text(encoding="utf-8"))
    slot_template = dict(cfg_dict["slots"][0])
    s1 = dict(slot_template, slot_id="PAYMENT_SLOT_01", official_criterion_id="C1", evaluator_key="mixed")
    s2 = dict(slot_template, slot_id="PAYMENT_SLOT_02", official_criterion_id="C2", evaluator_key="bad_ind")
    s3 = dict(slot_template, slot_id="PAYMENT_SLOT_03", official_criterion_id="C3", evaluator_key="clean")
    cfg = json.dumps({"schema_version": "1.0", "slots": [s1, s2, s3]})

    reg = PaymentFlagRegistry(
        evaluators={
            "mixed": _MixedBadRefs(),
            "bad_ind": _AllInvalidIndRefs(),
            "clean": _CleanValidSlot(),
        }
    )
    reg.load_config_json(cfg)
    engine = PaymentFlagEngine(reg)

    out = engine.evaluate(
        investigation_id=inv_id,
        payment_result=pay_res,
        available_evidence_ids={valid_ev},
        corrupted_evidence_ids={corrupted_ev},
    )
    by_slot = {a.slot_id: a for a in out.assessments}

    # Mixed slot keeps only unique valid refs and explicitly reports invalid/corrupted/duplicates.
    assert by_slot["PAYMENT_SLOT_01"].related_indicator_ids == [ind.indicator_id]
    assert by_slot["PAYMENT_SLOT_01"].evidence_ids == [valid_ev]
    assert any("PAYMENT_SLOT_01_DUPLICATE_INDICATOR_REFERENCE" in e for e in out.errors)
    assert any("PAYMENT_SLOT_01_DUPLICATE_EVIDENCE_REFERENCE" in e for e in out.errors)
    assert any("PAYMENT_SLOT_01_INVALID_INDICATOR_REFERENCE" in e for e in out.errors)
    assert any("PAYMENT_SLOT_01_CORRUPTED_EVIDENCE_REFERENCE" in e for e in out.errors)
    assert any("PAYMENT_SLOT_01_INVALID_EVIDENCE_REFERENCE" in e for e in out.errors)

    # All-invalid indicator slot fails provenance cleanly while unrelated slot stays operational.
    assert by_slot["PAYMENT_SLOT_02"].assessment_status == FlagAssessmentStatus.NOT_ASSESSABLE
    assert by_slot["PAYMENT_SLOT_02"].processing_status == FlagProcessingStatus.FAILED
    assert by_slot["PAYMENT_SLOT_02"].reason == "INVALID_EVALUATOR_PROVENANCE"
    assert by_slot["PAYMENT_SLOT_03"].assessment_status == FlagAssessmentStatus.PRESENT
    assert by_slot["PAYMENT_SLOT_03"].evidence_ids == [valid_ev]
    assert out.framework_status == "PARTIAL"
