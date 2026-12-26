"""Unit tests for backend/investigation/payment_flag_models.py."""

from __future__ import annotations

from datetime import datetime, timezone
from uuid import uuid4

import pytest
from pydantic import ValidationError

from backend.investigation.payment_flag_models import (
    SLOT_IDS,
    CoverageMetrics,
    FlagAssessmentStatus,
    FlagProcessingStatus,
    PaymentFlagAssessment,
    PaymentFlagSlot,
    SlotConfigEntry,
    SlotConfigurationStatus,
)


def test_exactly_16_stable_internal_slot_ids() -> None:
    assert len(SLOT_IDS) == 16
    assert len(set(SLOT_IDS)) == 16
    assert SLOT_IDS[0] == "PAYMENT_SLOT_01"
    assert SLOT_IDS[15] == "PAYMENT_SLOT_16"


def test_default_slot_is_unconfigured_and_optional_fields_unset() -> None:
    slot = PaymentFlagSlot(slot_id="PAYMENT_SLOT_01")
    assert slot.configuration_status == SlotConfigurationStatus.UNCONFIGURED
    assert slot.assessment_status == FlagAssessmentStatus.NOT_ASSESSABLE
    assert slot.official_criterion_id is None
    assert slot.weight is None
    assert slot.severity is None
    assert slot.configuration_hash is None


def test_invalid_slot_id_and_extra_fields_rejected() -> None:
    with pytest.raises(ValidationError):
        PaymentFlagSlot(slot_id="PAYMENT_SLOT_17")
    with pytest.raises(ValidationError):
        PaymentFlagSlot(slot_id="TBD_PAY_01")
    with pytest.raises(ValidationError):
        PaymentFlagSlot(slot_id="PAYMENT_SLOT_01", unknown_field="nope")  # type: ignore[call-arg]


def test_naive_timestamp_rejected_in_config_and_assessment() -> None:
    with pytest.raises(ValidationError):
        SlotConfigEntry(
            slot_id="PAYMENT_SLOT_01",
            official_criterion_id="SYNTH_01",
            criterion_name="Test",
            criterion_description="Desc",
            category="cat",
            authority_reference="auth",
            specification_version="1.0",
            approval_reference="apr",
            approved_by="role",
            approved_at=datetime(2026, 12, 26, 10, 0),
            evaluator_key="eval_1",
        )

    with pytest.raises(ValidationError):
        PaymentFlagAssessment(
            investigation_id=uuid4(),
            slot_id="PAYMENT_SLOT_01",
            configuration_status=SlotConfigurationStatus.UNCONFIGURED,
            assessment_status=FlagAssessmentStatus.NOT_ASSESSABLE,
            processing_status=FlagProcessingStatus.NOT_RUN,
            reason="OFFICIAL_CRITERIA_NOT_CONFIGURED",
            assessed_at=datetime(2026, 12, 26, 10, 0),
        )


def test_coverage_metrics_forbid_wrong_denominator() -> None:
    cov = CoverageMetrics(
        configured_slots=0,
        configuration_coverage=0.0,
        assessable_slots=0,
        assessment_coverage=0.0,
    )
    assert cov.total_slots == 16
    with pytest.raises(ValidationError):
        CoverageMetrics(
            total_slots=4,
            configured_slots=0,
            configuration_coverage=0.0,
            assessable_slots=0,
            assessment_coverage=0.0,
        )
    assert datetime(2026, 12, 26, 0, 0, tzinfo=timezone.utc).tzinfo == timezone.utc
