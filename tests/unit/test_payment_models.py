"""Unit tests for backend/investigation/payment_models.py."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from uuid import uuid4

import pytest
from pydantic import ValidationError

from backend.investigation.payment_models import (
    ExtractedPaymentIndicator,
    ExtractionMethod,
    ExtractionStatus,
    IndicatorType,
    PaymentExtractionResult,
    SourceType,
)


def test_extracted_indicator_defaults_and_utc_conversion() -> None:
    non_utc = datetime(2026, 12, 26, 14, 0, tzinfo=timezone(timedelta(hours=5, minutes=30)))
    ind = ExtractedPaymentIndicator(
        indicator_type=IndicatorType.UPI_ID,
        original_value="Demo@UPI",
        normalized_value="demo@upi",
        source_type=SourceType.VISIBLE_TEXT,
        source_url="https://example.test/",
        evidence_ids=[uuid4()],
        context="Pay via UPI: Demo@UPI",
        extraction_method=ExtractionMethod.REGEX_DETERMINISTIC,
        confidence=0.85,
        first_observed_at=non_utc,
        metadata={"handle": "upi", "known_handle": True},
    )

    assert ind.first_observed_at.tzinfo == timezone.utc
    assert ind.first_observed_at.hour == 8
    assert ind.source_types_seen == [SourceType.VISIBLE_TEXT]


def test_naive_timestamp_rejected() -> None:
    with pytest.raises(ValidationError):
        ExtractedPaymentIndicator(
            indicator_type=IndicatorType.UPI_ID,
            original_value="demo@upi",
            normalized_value="demo@upi",
            source_type=SourceType.VISIBLE_TEXT,
            extraction_method=ExtractionMethod.REGEX_DETERMINISTIC,
            confidence=0.8,
            first_observed_at=datetime(2026, 12, 26, 10, 0),
        )


def test_unbounded_metadata_rejected() -> None:
    too_many = {f"k{i}": i for i in range(21)}
    with pytest.raises(ValidationError):
        ExtractedPaymentIndicator(
            indicator_type=IndicatorType.PAYMENT_KEYWORD,
            original_value="checkout",
            normalized_value="checkout",
            source_type=SourceType.VISIBLE_TEXT,
            extraction_method=ExtractionMethod.KEYWORD_CONTEXT_MATCH,
            confidence=0.6,
            metadata=too_many,
        )

    with pytest.raises(ValidationError):
        ExtractedPaymentIndicator(
            indicator_type=IndicatorType.PAYMENT_KEYWORD,
            original_value="checkout",
            normalized_value="checkout",
            source_type=SourceType.VISIBLE_TEXT,
            extraction_method=ExtractionMethod.KEYWORD_CONTEXT_MATCH,
            confidence=0.6,
            metadata={"note": "x" * 513},
        )


def test_context_length_and_confidence_bounds_enforced() -> None:
    with pytest.raises(ValidationError):
        ExtractedPaymentIndicator(
            indicator_type=IndicatorType.UPI_ID,
            original_value="demo@upi",
            normalized_value="demo@upi",
            source_type=SourceType.VISIBLE_TEXT,
            extraction_method=ExtractionMethod.REGEX_DETERMINISTIC,
            confidence=1.5,
        )

    with pytest.raises(ValidationError):
        ExtractedPaymentIndicator(
            indicator_type=IndicatorType.UPI_ID,
            original_value="demo@upi",
            normalized_value="demo@upi",
            source_type=SourceType.VISIBLE_TEXT,
            extraction_method=ExtractionMethod.REGEX_DETERMINISTIC,
            confidence=0.5,
            context="a" * 301,
        )


def test_payment_extraction_result_forbids_extra_fields() -> None:
    with pytest.raises(ValidationError):
        PaymentExtractionResult(
            investigation_id=uuid4(),
            extraction_status=ExtractionStatus.COMPLETED,
            unexpected_field="boom",  # type: ignore[call-arg]
        )
