"""Unit tests for backend/investigation/payment_extractor.py."""

from __future__ import annotations

from pathlib import Path
from uuid import uuid4

from backend.investigation.models import FormSummary
from backend.investigation.payment_extractor import extract_payment_indicators
from backend.investigation.payment_models import (
    ExtractionStatus,
    IndicatorType,
    SourceType,
    StructuredOcrInput,
)

FIXTURES_DIR = Path(__file__).resolve().parent.parent / "fixtures" / "payment_extraction"


def test_extracts_synthetic_payment_page_accurately() -> None:
    html = (FIXTURES_DIR / "synthetic_payment_page.html").read_text(encoding="utf-8")
    inv_id = uuid4()
    ev_html = uuid4()

    res = extract_payment_indicators(
        investigation_id=inv_id,
        source_url="https://shop.example.test/pay",
        visible_text="Pay via UPI: demo@upi or merchant123@okaxis",
        html_content=html,
        forms=[FormSummary(action="/billing/submit", method="POST", input_types=["text", "password"], has_password_field=True)],
        evidence_ids=[ev_html],
        html_evidence_ids=[ev_html],
    )

    assert res.extraction_status == ExtractionStatus.COMPLETED
    assert res.extraction_summary.official_red_flags_status == "TBD_NOT_IMPLEMENTED"

    by_type: dict[IndicatorType, set[str]] = {}
    for ind in res.indicators:
        by_type.setdefault(ind.indicator_type, set()).add(ind.normalized_value)
        assert ev_html in ind.evidence_ids
        assert ind.source_url == "https://shop.example.test/pay"
        assert len(ind.context) <= 300

    # UPI IDs extracted & deduplicated (demo@upi in visible text + HTML; hiddenjs@okaxis ignored inside <script>)
    assert "demo@upi" in by_type[IndicatorType.UPI_ID]
    assert "merchant123@okaxis" in by_type[IndicatorType.UPI_ID]
    assert "sample.store@paytm" in by_type[IndicatorType.UPI_ID]
    assert "hiddenjs@okaxis" not in by_type[IndicatorType.UPI_ID]
    assert "help@example.com" not in by_type[IndicatorType.UPI_ID]
    assert res.extraction_summary.duplicates_merged > 0

    # UPI URI parsed without invocation
    assert any("pa=sample.store%40paytm" in u for u in by_type[IndicatorType.UPI_URI])

    # Bank & IFSC (phone & order ID excluded!)
    assert "TEST0001234" in by_type[IndicatorType.IFSC_CANDIDATE]
    assert "123456789012" in by_type[IndicatorType.BANK_ACCOUNT_CANDIDATE]
    assert "9876543210" not in by_type[IndicatorType.BANK_ACCOUNT_CANDIDATE]
    assert "987654321012" not in by_type[IndicatorType.BANK_ACCOUNT_CANDIDATE]

    # Payment URLs (relative resolved; javascript: and /about excluded)
    assert "https://shop.example.test/checkout/confirm" in by_type[IndicatorType.PAYMENT_URL]
    assert "https://shop.example.test/billing/submit" in by_type[IndicatorType.PAYMENT_URL]
    assert not any("javascript:" in u for u in by_type[IndicatorType.PAYMENT_URL])
    assert "https://shop.example.test/about" not in by_type[IndicatorType.PAYMENT_URL]

    # Password value never extracted
    assert not any("do_not_extract_me" in ind.original_value for ind in res.indicators)

    # Providers & crypto candidate
    assert "razorpay" in by_type[IndicatorType.PAYMENT_PROVIDER_REF]
    assert "paytm" in by_type[IndicatorType.PAYMENT_PROVIDER_REF]
    assert "0x000000000000000000000000000000000000dead" in by_type[IndicatorType.CRYPTO_WALLET_CANDIDATE]


def test_clean_page_produces_no_false_positive_payment_ids() -> None:
    html = (FIXTURES_DIR / "synthetic_clean_page.html").read_text(encoding="utf-8")
    res = extract_payment_indicators(
        investigation_id=uuid4(),
        source_url="https://community.example.test/",
        visible_text="",
        html_content=html,
    )

    assert res.extraction_status == ExtractionStatus.COMPLETED
    sensitive_types = {
        IndicatorType.UPI_ID,
        IndicatorType.UPI_URI,
        IndicatorType.IFSC_CANDIDATE,
        IndicatorType.BANK_ACCOUNT_CANDIDATE,
        IndicatorType.PAYMENT_URL,
        IndicatorType.PAYMENT_PROVIDER_REF,
        IndicatorType.CRYPTO_WALLET_CANDIDATE,
    }
    assert not any(ind.indicator_type in sensitive_types for ind in res.indicators)


def test_structured_ocr_input_preserves_ocr_provenance() -> None:
    ocr_ev_id = uuid4()
    res = extract_payment_indicators(
        investigation_id=uuid4(),
        source_url="https://example.test/pay",
        visible_text=None,
        html_content=None,
        ocr_inputs=[
            StructuredOcrInput(
                evidence_id=ocr_ev_id,
                text="Scan and pay via UPI: shop@examplebank",
            )
        ],
    )

    assert res.extraction_status == ExtractionStatus.PARTIAL
    upi = next(i for i in res.indicators if i.indicator_type == IndicatorType.UPI_ID)
    assert upi.normalized_value == "shop@examplebank"
    assert upi.source_type == SourceType.OCR_TEXT_INPUT
    assert upi.evidence_ids == [ocr_ev_id]


def test_no_sources_available_returns_failed() -> None:
    res = extract_payment_indicators(
        investigation_id=uuid4(),
        visible_text=None,
        html_content=None,
    )
    assert res.extraction_status == ExtractionStatus.FAILED


def test_malformed_html_and_oversized_upi_uri_handled_safely() -> None:
    oversized = "upi://pay?pa=demo@upi&tn=" + ("a" * 1200)
    bad_html = f"<html><body><p>Unclosed <b>tag {oversized} <i>ok merchant@okicici"
    res = extract_payment_indicators(
        investigation_id=uuid4(),
        source_url="https://example.test/",
        visible_text=None,
        html_content=bad_html,
    )

    assert res.extraction_status == ExtractionStatus.PARTIAL
    assert any(e.code == "OVERSIZED_UPI_URI" for e in res.errors)
    assert any(i.normalized_value == "merchant@okicici" for i in res.indicators)
    assert res.extraction_summary.canonical_status_mapping.startswith("COMPLETED")


def test_deterministic_repeated_invocation() -> None:
    html = (FIXTURES_DIR / "synthetic_payment_page.html").read_text(encoding="utf-8")
    inv_id = uuid4()
    ev_id = uuid4()

    r1 = extract_payment_indicators(
        investigation_id=inv_id,
        source_url="https://shop.example.test/pay",
        visible_text="demo@upi",
        html_content=html,
        evidence_ids=[ev_id],
    )
    r2 = extract_payment_indicators(
        investigation_id=inv_id,
        source_url="https://shop.example.test/pay",
        visible_text="demo@upi",
        html_content=html,
        evidence_ids=[ev_id],
    )

    keys1 = [(i.indicator_type.value, i.normalized_value) for i in r1.indicators]
    keys2 = [(i.indicator_type.value, i.normalized_value) for i in r2.indicators]
    assert keys1 == keys2
    assert r1.extraction_summary.counts_by_type == r2.extraction_summary.counts_by_type
