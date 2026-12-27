"""Deterministic 16-slot payment red-flag assessment engine (Phase B2.4)."""

from __future__ import annotations

from uuid import UUID

from backend.investigation.ocr_models import OcrExtractionResult
from backend.investigation.payment_flag_models import (
    TOTAL_SLOT_COUNT,
    CoverageMetrics,
    FlagAssessmentStatus,
    FlagProcessingStatus,
    PaymentFlagAssessment,
    PaymentFlagEvaluationResult,
    SlotConfigurationStatus,
    utc_now,
)
from backend.investigation.payment_flag_registry import (
    PaymentFlagEvaluatorInput,
    PaymentFlagRegistry,
    freeze_indicator,
    freeze_payment_result,
    freeze_slot,
    freeze_visual_result,
)
from backend.investigation.payment_models import (
    ExtractedPaymentIndicator,
    PaymentExtractionResult,
)
from backend.investigation.qr_models import QrBatchResult
from backend.investigation.visual_payment_service import VisualPaymentResult

STANDARD_LIMITATIONS = [
    "PAYMENT_SLOT_01..PAYMENT_SLOT_16 are internal framework identifiers only, not official NCRP codes.",
    "Official 16 payment red-flag definitions, weights, and thresholds are TBD and not invented.",
    "Configuration and assessment coverage metrics are NOT fraud-risk percentages or severity bands.",
    "A plain SHA-256 configuration hash tracks file integrity only, not cryptographic authority approval.",
]


class PaymentFlagEngine:
    """Evaluates all 16 slots deterministically with strict activation gates."""

    def __init__(self, registry: PaymentFlagRegistry) -> None:
        self._registry = registry

    def evaluate(
        self,
        *,
        investigation_id: UUID,
        payment_result: PaymentExtractionResult | None = None,
        visual_result: VisualPaymentResult | None = None,
        qr_result: QrBatchResult | None = None,
        ocr_result: OcrExtractionResult | None = None,
        available_evidence_ids: set[UUID] | None = None,
        corrupted_evidence_ids: set[UUID] | None = None,
        upstream_errors: list[str] | None = None,
    ) -> PaymentFlagEvaluationResult:
        """Produce deterministic assessments for all 16 slots."""
        now = utc_now()
        errors = list(upstream_errors or [])
        execution_errors = False
        valid_ev_ids: set[UUID] = set(available_evidence_ids or ())
        bad_ev_ids: set[UUID] = set(corrupted_evidence_ids or ())
        valid_ev_ids -= bad_ev_ids

        indicators: list[ExtractedPaymentIndicator]
        safe_payment = payment_result
        safe_visual = visual_result
        if payment_result is not None and payment_result.investigation_id != investigation_id:
            execution_errors = True
            errors.append(
                f"CROSS_INVESTIGATION_PAYMENT_RESULT: expected={investigation_id}, "
                f"actual={payment_result.investigation_id}"
            )
            safe_payment = None
        if visual_result is not None and visual_result.investigation_id != investigation_id:
            execution_errors = True
            errors.append(
                f"CROSS_INVESTIGATION_VISUAL_RESULT: expected={investigation_id}, "
                f"actual={visual_result.investigation_id}"
            )
            safe_visual = None

        if safe_visual is not None and safe_visual.indicators:
            indicators = list(safe_visual.indicators)
        elif safe_payment is not None:
            indicators = list(safe_payment.indicators)
        else:
            indicators = []

        valid_ind_ids = {ind.indicator_id for ind in indicators}
        frozen_payment = freeze_payment_result(safe_payment)
        frozen_visual = freeze_visual_result(safe_visual)
        frozen_indicators = tuple(freeze_indicator(ind) for ind in indicators)
        frozen_valid_ev = tuple(sorted(valid_ev_ids, key=str))

        available_source_types: set[str] = set()
        if safe_payment is not None:
            available_source_types.update(safe_payment.extraction_summary.sources_inspected)
        if safe_visual is not None and safe_visual.qr_result is not None:
            available_source_types.add("qr_code")
        elif qr_result is not None and qr_result.investigation_id == investigation_id:
            available_source_types.add("qr_code")
        elif qr_result is not None:
            execution_errors = True
            errors.append(
                f"CROSS_INVESTIGATION_QR_RESULT: expected={investigation_id}, "
                f"actual={qr_result.investigation_id}"
            )
        if safe_visual is not None and safe_visual.ocr_result is not None:
            available_source_types.add("ocr_text_input")
        elif ocr_result is not None and ocr_result.investigation_id == investigation_id:
            available_source_types.add("ocr_text_input")
        elif ocr_result is not None:
            execution_errors = True
            errors.append(
                f"CROSS_INVESTIGATION_OCR_RESULT: expected={investigation_id}, "
                f"actual={ocr_result.investigation_id}"
            )

        assessments: list[PaymentFlagAssessment] = []
        configured_count = 0
        assessable_count = 0

        for slot in self._registry.get_slots():
            if slot.configuration_status == SlotConfigurationStatus.CONFIGURED:
                configured_count += 1

            # Gate 1: Unconfigured slot (default state while official specs are TBD)
            if slot.configuration_status == SlotConfigurationStatus.UNCONFIGURED:
                assessments.append(
                    PaymentFlagAssessment(
                        investigation_id=investigation_id,
                        slot_id=slot.slot_id,
                        configuration_status=slot.configuration_status,
                        assessment_status=FlagAssessmentStatus.NOT_ASSESSABLE,
                        processing_status=FlagProcessingStatus.NOT_RUN,
                        reason="OFFICIAL_CRITERIA_NOT_CONFIGURED",
                        explanation="Slot awaits an authoritative approved criterion definition.",
                        assessed_at=now,
                    )
                )
                continue

            # Gate 2: Disabled slot
            if slot.configuration_status == SlotConfigurationStatus.DISABLED:
                assessments.append(
                    PaymentFlagAssessment(
                        investigation_id=investigation_id,
                        slot_id=slot.slot_id,
                        configuration_status=slot.configuration_status,
                        assessment_status=FlagAssessmentStatus.NOT_ASSESSABLE,
                        processing_status=FlagProcessingStatus.NOT_RUN,
                        rule_version=slot.specification_version,
                        evaluator_key=slot.evaluator_key,
                        reason="SLOT_DISABLED",
                        explanation="Slot is explicitly disabled in configuration.",
                        assessed_at=now,
                    )
                )
                continue

            # Gate 3: Invalid configuration
            if slot.configuration_status == SlotConfigurationStatus.INVALID_CONFIGURATION:
                assessments.append(
                    PaymentFlagAssessment(
                        investigation_id=investigation_id,
                        slot_id=slot.slot_id,
                        configuration_status=slot.configuration_status,
                        assessment_status=FlagAssessmentStatus.NOT_ASSESSABLE,
                        processing_status=FlagProcessingStatus.FAILED,
                        reason="INVALID_CONFIGURATION",
                        explanation="Slot configuration failed validation and was not activated.",
                        assessed_at=now,
                    )
                )
                continue

            # Gate 4: Evaluator allowlist check
            evaluator = self._registry.get_evaluator(slot.evaluator_key)
            if evaluator is None:
                assessments.append(
                    PaymentFlagAssessment(
                        investigation_id=investigation_id,
                        slot_id=slot.slot_id,
                        configuration_status=slot.configuration_status,
                        assessment_status=FlagAssessmentStatus.NOT_ASSESSABLE,
                        processing_status=FlagProcessingStatus.EVALUATOR_UNAVAILABLE,
                        rule_version=slot.specification_version,
                        evaluator_key=slot.evaluator_key,
                        reason="EVALUATOR_NOT_REGISTERED",
                        explanation="Configured evaluator implementation is not registered.",
                        assessed_at=now,
                    )
                )
                continue

            # Gate 5: Evidence & corrupted-source check
            if bad_ev_ids and not valid_ev_ids:
                assessments.append(
                    PaymentFlagAssessment(
                        investigation_id=investigation_id,
                        slot_id=slot.slot_id,
                        configuration_status=slot.configuration_status,
                        assessment_status=FlagAssessmentStatus.NOT_ASSESSABLE,
                        processing_status=FlagProcessingStatus.NOT_RUN,
                        rule_version=slot.specification_version,
                        evaluator_key=slot.evaluator_key,
                        reason="SOURCE_EVIDENCE_CORRUPTED",
                        explanation="Required source evidence failed integrity verification.",
                        assessed_at=now,
                    )
                )
                continue

            missing_reqs = [
                req for req in slot.evidence_requirements if req not in available_source_types
            ]
            if missing_reqs:
                assessments.append(
                    PaymentFlagAssessment(
                        investigation_id=investigation_id,
                        slot_id=slot.slot_id,
                        configuration_status=slot.configuration_status,
                        assessment_status=FlagAssessmentStatus.NOT_ASSESSABLE,
                        processing_status=FlagProcessingStatus.NOT_RUN,
                        rule_version=slot.specification_version,
                        evaluator_key=slot.evaluator_key,
                        reason="REQUIRED_EVIDENCE_UNAVAILABLE",
                        explanation=f"Missing required source(s): {', '.join(missing_reqs)}.",
                        assessed_at=now,
                    )
                )
                continue

            # Execute read-only evaluator with deeply immutable isolated snapshots.
            ev_input = PaymentFlagEvaluatorInput(
                investigation_id=investigation_id,
                slot=freeze_slot(slot),
                payment_result=frozen_payment,
                visual_result=frozen_visual,
                indicators=frozen_indicators,
                available_evidence_ids=frozen_valid_ev,
            )
            try:
                output = evaluator.evaluate(ev_input)
            except Exception as exc:
                execution_errors = True
                errors.append(f"{slot.slot_id}_EVALUATOR_ERROR: {exc}")
                assessments.append(
                    PaymentFlagAssessment(
                        investigation_id=investigation_id,
                        slot_id=slot.slot_id,
                        configuration_status=slot.configuration_status,
                        assessment_status=FlagAssessmentStatus.NOT_ASSESSABLE,
                        processing_status=FlagProcessingStatus.FAILED,
                        rule_version=slot.specification_version,
                        evaluator_key=slot.evaluator_key,
                        reason="EVALUATOR_ERROR",
                        explanation=f"Evaluator failed: {exc}"[:1024],
                        assessed_at=now,
                    )
                )
                continue

            # Explicitly validate and report evaluator-returned indicator & evidence references.
            raw_ind_ids = list(output.related_indicator_ids)
            raw_ev_ids = list(output.evidence_ids)
            dedup_ind_ids = list(dict.fromkeys(raw_ind_ids))
            dedup_ev_ids = list(dict.fromkeys(raw_ev_ids))

            ref_notes: list[str] = []
            if len(dedup_ind_ids) != len(raw_ind_ids):
                msg = f"{slot.slot_id}_DUPLICATE_INDICATOR_REFERENCE: duplicate indicator IDs returned."
                errors.append(msg)
                ref_notes.append("Duplicate indicator references removed.")
            if len(dedup_ev_ids) != len(raw_ev_ids):
                msg = f"{slot.slot_id}_DUPLICATE_EVIDENCE_REFERENCE: duplicate evidence IDs returned."
                errors.append(msg)
                ref_notes.append("Duplicate evidence references removed.")

            filtered_ind_ids = [iid for iid in dedup_ind_ids if iid in valid_ind_ids]
            invalid_ind_ids = [iid for iid in dedup_ind_ids if iid not in valid_ind_ids]
            if invalid_ind_ids:
                execution_errors = True
                joined = ",".join(str(x) for x in invalid_ind_ids[:10])
                errors.append(f"{slot.slot_id}_INVALID_INDICATOR_REFERENCE: {joined}")
                ref_notes.append(f"Rejected unknown indicator reference(s): {joined}.")

            filtered_ev_ids = [eid for eid in dedup_ev_ids if eid in valid_ev_ids]
            corrupted_refs = [eid for eid in dedup_ev_ids if eid in bad_ev_ids]
            unverified_or_unknown_refs = [
                eid for eid in dedup_ev_ids if eid not in valid_ev_ids and eid not in bad_ev_ids
            ]
            if corrupted_refs:
                execution_errors = True
                joined = ",".join(str(x) for x in corrupted_refs[:10])
                errors.append(f"{slot.slot_id}_CORRUPTED_EVIDENCE_REFERENCE: {joined}")
                ref_notes.append(f"Rejected corrupted evidence reference(s): {joined}.")
            if unverified_or_unknown_refs:
                execution_errors = True
                joined = ",".join(str(x) for x in unverified_or_unknown_refs[:10])
                errors.append(f"{slot.slot_id}_INVALID_EVIDENCE_REFERENCE: {joined}")
                ref_notes.append(f"Rejected unknown/unverified evidence reference(s): {joined}.")

            ind_provenance_failed = bool(dedup_ind_ids) and not filtered_ind_ids
            ev_provenance_failed = bool(dedup_ev_ids) and not filtered_ev_ids
            if ind_provenance_failed or ev_provenance_failed:
                execution_errors = True
                note_suffix = " ".join(ref_notes)
                assessments.append(
                    PaymentFlagAssessment(
                        investigation_id=investigation_id,
                        slot_id=slot.slot_id,
                        configuration_status=slot.configuration_status,
                        assessment_status=FlagAssessmentStatus.NOT_ASSESSABLE,
                        processing_status=FlagProcessingStatus.FAILED,
                        rule_version=slot.specification_version,
                        evaluator_key=slot.evaluator_key,
                        reason="INVALID_EVALUATOR_PROVENANCE",
                        explanation=(
                            f"Evaluator output lacked valid provenance. {note_suffix}"
                        )[:1024],
                        related_indicator_ids=filtered_ind_ids,
                        evidence_ids=filtered_ev_ids,
                        source_types=output.source_types,
                        assessed_at=now,
                        verification_required=True,
                    )
                )
                continue

            if output.status in (FlagAssessmentStatus.PRESENT, FlagAssessmentStatus.ABSENT):
                assessable_count += 1

            verification_flag = output.verification_required or bool(
                invalid_ind_ids or corrupted_refs or unverified_or_unknown_refs
            )
            proc_status = (
                FlagProcessingStatus.AWAITING_HUMAN_REVIEW
                if verification_flag
                else FlagProcessingStatus.EVALUATED
            )
            explanation_text = output.explanation
            if ref_notes:
                suffix = " ".join(ref_notes)
                explanation_text = (
                    f"{explanation_text} [{suffix}]" if explanation_text else suffix
                )[:1024]
            assessments.append(
                PaymentFlagAssessment(
                    investigation_id=investigation_id,
                    slot_id=slot.slot_id,
                    configuration_status=slot.configuration_status,
                    assessment_status=output.status,
                    processing_status=proc_status,
                    rule_version=slot.specification_version,
                    evaluator_key=slot.evaluator_key,
                    reason=output.reason,
                    explanation=explanation_text,
                    related_indicator_ids=filtered_ind_ids,
                    evidence_ids=filtered_ev_ids,
                    source_types=output.source_types,
                    assessed_at=now,
                    verification_required=verification_flag,
                )
            )

        coverage = CoverageMetrics(
            total_slots=TOTAL_SLOT_COUNT,
            configured_slots=configured_count,
            configuration_coverage=round(configured_count / TOTAL_SLOT_COUNT, 4),
            assessable_slots=assessable_count,
            assessment_coverage=round(assessable_count / TOTAL_SLOT_COUNT, 4),
        )

        if configured_count == 0:
            fw_status = "UNCONFIGURED_DEFAULT"
        elif execution_errors:
            fw_status = "PARTIAL" if assessable_count > 0 else "FAILED"
        elif upstream_errors:
            fw_status = "PARTIAL" if assessable_count > 0 else "FAILED"
        elif assessable_count == configured_count:
            fw_status = "COMPLETED"
        else:
            fw_status = "PARTIAL"

        return PaymentFlagEvaluationResult(
            investigation_id=investigation_id,
            framework_status=fw_status,
            assessments=assessments,
            coverage=coverage,
            errors=errors[:100],
            limitations=list(STANDARD_LIMITATIONS),
            evaluated_at=now,
        )
