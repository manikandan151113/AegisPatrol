"""Unit tests for backend/investigation/payment_patterns.py."""

from __future__ import annotations

import pytest

from backend.investigation.payment_patterns import (
    BANK_ACCOUNT_PATTERN,
    BANK_CONTEXT_NEGATIVE_PATTERN,
    BANK_CONTEXT_POSITIVE_PATTERN,
    CRYPTO_BTC_BECH32_PATTERN,
    CRYPTO_EVM_PATTERN,
    CRYPTO_TRON_PATTERN,
    IFSC_PATTERN,
    PAYMENT_PROVIDER_PATTERNS,
    PAYMENT_URL_KEYWORD_PATTERN,
    UPI_ID_PATTERN,
)


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("Pay to demo@upi today", ["demo@upi"]),
        ("merchant123@okaxis and sample.store@paytm", ["merchant123@okaxis", "sample.store@paytm"]),
        ("shop@examplebank", ["shop@examplebank"]),
        ("Email us at alice@gmail.com or bob@company.co.in", []),
    ],
)
def test_upi_id_pattern_positive_and_email_negative(text: str, expected: list[str]) -> None:
    assert UPI_ID_PATTERN.findall(text) == expected


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("IFSC: TEST0001234", ["TEST0001234"]),
        ("Branch DEMO0ABC123", ["DEMO0ABC123"]),
        ("Invalid TEST1001234", []),  # 5th char must be 0
        ("lowercase test0001234", []),
    ],
)
def test_ifsc_pattern(text: str, expected: list[str]) -> None:
    assert IFSC_PATTERN.findall(text) == expected


def test_bank_context_patterns() -> None:
    assert BANK_ACCOUNT_PATTERN.findall("A/C No: 123456789012") == ["123456789012"]
    assert BANK_CONTEXT_POSITIVE_PATTERN.search("Bank Account Number:") is not None
    assert BANK_CONTEXT_NEGATIVE_PATTERN.search("Order ID: 987654321012") is not None
    assert BANK_CONTEXT_NEGATIVE_PATTERN.search("Phone: +91 9876543210") is not None


def test_payment_url_and_provider_boundaries() -> None:
    assert PAYMENT_URL_KEYWORD_PATTERN.search("https://example.test/checkout") is not None
    assert PAYMENT_URL_KEYWORD_PATTERN.search("https://example.test/display-guide") is None
    assert PAYMENT_URL_KEYWORD_PATTERN.search("https://example.test/repay-story") is None

    assert PAYMENT_PROVIDER_PATTERNS["razorpay"].search("Paid via Razorpay") is not None
    assert PAYMENT_PROVIDER_PATTERNS["stripe"].search("Use Stripe checkout") is not None
    assert PAYMENT_PROVIDER_PATTERNS["stripe"].search("A striped shirt") is None


def test_crypto_patterns_bounded() -> None:
    assert CRYPTO_EVM_PATTERN.findall("0x000000000000000000000000000000000000dEaD") == [
        "0x000000000000000000000000000000000000dEaD"
    ]
    assert CRYPTO_EVM_PATTERN.findall("0x1234") == []
    assert CRYPTO_EVM_PATTERN.findall("0x" + ("a" * 42)) == []

    bech = "bc1qtest0000000000000000000000000000000000"
    assert CRYPTO_BTC_BECH32_PATTERN.findall(bech) == [bech]
    assert CRYPTO_BTC_BECH32_PATTERN.findall("bc1qshort") == []

    tron_valid = "TAbcDefGhijKmnoPqrsTuvwxYz12345678"  # 34 Base58 chars (no 0, O, I, l)
    assert CRYPTO_TRON_PATTERN.findall(tron_valid) == [tron_valid]
    assert CRYPTO_TRON_PATTERN.findall("ordinarystring123") == []


def test_known_upi_handles_has_no_synthetic_or_duplicate_entries() -> None:
    import ast
    from pathlib import Path

    from backend.investigation.payment_patterns import KNOWN_UPI_HANDLES

    assert "examplebank" not in KNOWN_UPI_HANDLES

    src_path = Path(__file__).resolve().parents[2] / "backend" / "investigation" / "payment_patterns.py"
    tree = ast.parse(src_path.read_text(encoding="utf-8"))
    raw_handles: list[str] = []
    for node in tree.body:
        if (
            isinstance(node, ast.AnnAssign)
            and isinstance(node.target, ast.Name)
            and node.target.id == "KNOWN_UPI_HANDLES"
            and isinstance(node.value, ast.Call)
            and node.value.args
            and isinstance(node.value.args[0], ast.Set)
        ):
            raw_handles = [
                elt.value for elt in node.value.args[0].elts if isinstance(elt, ast.Constant)
            ]
    assert len(raw_handles) > 0
    assert len(raw_handles) == len(set(raw_handles))
