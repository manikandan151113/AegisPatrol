"""Unit tests for backend/investigation/payment_normalizer.py."""

from __future__ import annotations

from datetime import datetime, timezone
from uuid import uuid4

import pytest

from backend.investigation.payment_models import (
    ExtractedPaymentIndicator,
    ExtractionMethod,
    IndicatorType,
    SourceType,
)
from backend.investigation.payment_normalizer import (
    deduplicate_indicators,
    normalize_bank_account,
    normalize_crypto_candidate,
    normalize_ifsc,
    normalize_payment_url,
    normalize_upi_id,
    parse_and_normalize_upi_uri,
    truncate_context,
)


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("  Demo.Store@OKAXIS., ", "demo.store@okaxis"),
        ("merchant123@upi", "merchant123@upi"),
        ("user@gmail.com", None),
        (".leading@upi", None),
        ("trailing.@upi", None),
        ("bad..dot@upi", None),
        ("a@upi", None),
        ("user@1bad", None),
        ("not-a-vpa", None),
        ("two@@upi", None),
    ],
)
def test_normalize_upi_id(raw: str, expected: str | None) -> None:
    assert normalize_upi_id(raw) == expected


def test_parse_upi_uri_complete_and_deterministic() -> None:
    raw = "upi://pay?pn=Sample%20Store&tr=TXN1&pa=Shop@ExampleBank&am=250.00&cu=INR"
    parsed, err = parse_and_normalize_upi_uri(raw)
    assert err is None
    assert parsed is not None
    assert parsed.params["pa"] == "shop@examplebank"
    assert parsed.params["pn"] == "Sample Store"
    assert parsed.params["am"] == "250.00"
    assert parsed.warnings == ()
    assert parsed.normalized_uri.startswith("upi://pay?am=250.00&cu=INR&pa=shop%40examplebank")


def test_parse_upi_uri_edge_cases() -> None:
    # Missing pa and pn
    parsed, err = parse_and_normalize_upi_uri("upi://pay?am=100&cu=INR")
    assert err is None and parsed is not None
    assert "MISSING_PA" in parsed.warnings
    assert "MISSING_PN" in parsed.warnings

    # Duplicate and unexpected parameters + malformed percent encoding
    parsed2, err2 = parse_and_normalize_upi_uri(
        "upi://pay?pa=demo@upi&pa=other@upi&foo=bar&tn=50%ZZoff"
    )
    assert err2 is None and parsed2 is not None
    assert parsed2.params["pa"] == "demo@upi"
    assert "pa" in parsed2.duplicate_keys
    assert "foo" in parsed2.unexpected_keys
    assert "MALFORMED_PERCENT_ENCODING" in parsed2.warnings

    # Oversized URI
    oversized = "upi://pay?pa=demo@upi&tn=" + ("a" * 1100)
    parsed3, err3 = parse_and_normalize_upi_uri(oversized)
    assert parsed3 is None
    assert err3 == "OVERSIZED_UPI_URI"

    # Invalid scheme
    parsed4, err4 = parse_and_normalize_upi_uri("https://example.test/pay")
    assert parsed4 is None
    assert err4 == "INVALID_UPI_URI"


def test_normalize_ifsc_and_bank_account() -> None:
    assert normalize_ifsc(" test0001234. ") == "TEST0001234"
    assert normalize_bank_account("1234 5678 9012") == "123456789012"


@pytest.mark.parametrize(
    ("raw", "base", "expected"),
    [
        ("/checkout/pay", "https://Example.COM/home", "https://example.com/checkout/pay"),
        ("HTTPS://EXAMPLE.COM:443/pay?a=1#frag", None, "https://example.com/pay?a=1"),
        ("http://bücher.example/checkout", None, "http://xn--bcher-kva.example/checkout"),
        ("javascript:alert(1)", "https://example.com/", None),
        ("data:text/html,hi", "https://example.com/", None),
        ("vbscript:msgbox(1)", "https://example.com/", None),
        ("#section", "https://example.com/", None),
        ("/checkout", None, None),
    ],
)
def test_normalize_payment_url(raw: str, base: str | None, expected: str | None) -> None:
    assert normalize_payment_url(raw, base_url=base) == expected


def test_normalize_crypto_preserves_case_where_needed() -> None:
    assert normalize_crypto_candidate("evm", "0xABCD") == "0xabcd"
    assert normalize_crypto_candidate("btc_bech32", "BC1QTEST") == "bc1qtest"
    assert normalize_crypto_candidate("tron_trc20", "TAbCdEf") == "TAbCdEf"


def test_truncate_context_is_bounded() -> None:
    text = "x" * 500
    snippet = truncate_context(text, 200, 210, radius=200, max_len=100)
    assert len(snippet) <= 100
    assert snippet.endswith("...")


def test_deduplicate_indicators_merges_provenance_deterministically() -> None:
    ev1, ev2 = uuid4(), uuid4()
    t1 = datetime(2026, 12, 26, 10, 0, tzinfo=timezone.utc)
    t2 = datetime(2026, 12, 26, 10, 5, tzinfo=timezone.utc)

    a = ExtractedPaymentIndicator(
        indicator_type=IndicatorType.UPI_ID,
        original_value="Demo@UPI",
        normalized_value="demo@upi",
        source_type=SourceType.VISIBLE_TEXT,
        evidence_ids=[ev1],
        context="ctx1",
        extraction_method=ExtractionMethod.REGEX_DETERMINISTIC,
        confidence=0.70,
        first_observed_at=t2,
    )
    b = ExtractedPaymentIndicator(
        indicator_type=IndicatorType.UPI_ID,
        original_value="demo@upi",
        normalized_value="demo@upi",
        source_type=SourceType.HTML_SNAPSHOT,
        evidence_ids=[ev2],
        context="ctx2",
        extraction_method=ExtractionMethod.REGEX_DETERMINISTIC,
        confidence=0.85,
        first_observed_at=t1,
    )

    deduped, merged = deduplicate_indicators([a, b])
    assert len(deduped) == 1
    assert merged == 1
    assert deduped[0].evidence_ids == [ev1, ev2]
    assert deduped[0].source_types_seen == [SourceType.VISIBLE_TEXT, SourceType.HTML_SNAPSHOT]
    assert deduped[0].confidence == 0.85
    assert deduped[0].first_observed_at == t1


@pytest.mark.parametrize(
    "bad_uri",
    [
        "upi://pay?pa=demo@upi&pn=Store&tn=bad%FFutf8",
        "upi://pay?pa=demo@upi&pn=bad%FE",
        "upi://pay?pa=demo@upi&tn=%E0%A4",
        "upi://pay?pa=bad%FF@upi&pn=Store",
        "upi://pay?pa=demo@upi&pn=Store&tr=tx%FF",
        "upi://pay?pa=demo@upi&bad%FF=",
    ],
)
def test_parse_upi_uri_rejects_invalid_utf8_percent_encoding(bad_uri: str) -> None:
    parsed, err = parse_and_normalize_upi_uri(bad_uri)
    assert parsed is None
    assert err == "INVALID_UTF8_PERCENT_ENCODING"


def test_parse_upi_uri_preserves_ascii_unicode_plus_and_flags_non_hex() -> None:
    good, err = parse_and_normalize_upi_uri(
        "upi://pay?pa=demo@upi&pn=Sample+Store&tn=Caf%C3%A9%2B%E0%A4%A8%E0%A4%AE%E0%A4%B8%E0%A5%8D%E0%A4%A4%E0%A5%87&cu=INR"
    )
    assert err is None and good is not None
    assert good.params["pn"] == "Sample Store"
    assert good.params["tn"] == "Café+नमस्ते"
    assert "\ufffd" not in good.normalized_uri
    assert "%EF%BF%BD" not in good.normalized_uri.upper()
    assert good.warnings == ()

    # Incomplete percent escape and invalid hex escape emit MALFORMED_PERCENT_ENCODING warning
    incomplete, err_inc = parse_and_normalize_upi_uri("upi://pay?pa=demo@upi&tn=val%2")
    assert err_inc is None and incomplete is not None
    assert "MALFORMED_PERCENT_ENCODING" in incomplete.warnings
