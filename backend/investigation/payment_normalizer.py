"""Deterministic normalization and deduplication helpers for payment indicators."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from urllib.parse import parse_qsl, urlencode, urljoin, urlsplit, urlunsplit

from backend.investigation.payment_models import (
    MAX_CONTEXT_LEN,
    ExtractedPaymentIndicator,
    IndicatorType,
)
from backend.investigation.payment_patterns import (
    DISALLOWED_URL_SCHEMES,
    KNOWN_UPI_URI_PARAMS,
    MAX_UPI_ID_LENGTH,
    MAX_UPI_URI_LENGTH,
)

SURROUNDING_NOISE = " \t\r\n.,;:!?()[]{}<>\"'"
INVALID_PERCENT_ENCODING_RE = re.compile(r"%(?![0-9A-Fa-f]{2})")
WHITESPACE_COLLAPSE_RE = re.compile(r"\s+")


@dataclass(frozen=True)
class ParsedUpiUri:
    """Safely parsed UPI URI without ever invoking handlers or payments."""

    normalized_uri: str
    params: dict[str, str]
    duplicate_keys: tuple[str, ...] = field(default_factory=tuple)
    unexpected_keys: tuple[str, ...] = field(default_factory=tuple)
    warnings: tuple[str, ...] = field(default_factory=tuple)


def strip_surrounding_noise(value: str) -> str:
    """Trim whitespace and harmless surrounding punctuation."""
    return value.strip(SURROUNDING_NOISE)


def normalize_upi_id(raw_value: str) -> str | None:
    """Normalize and validate a candidate UPI VPA identifier deterministically."""
    wrapper_chars = " \t\r\n,;!?()[]{}<>\"'"
    cleaned = raw_value.strip(wrapper_chars).rstrip(".").lower()
    if not cleaned or len(cleaned) > MAX_UPI_ID_LENGTH:
        return None
    if cleaned.count("@") != 1:
        return None

    local, handle = cleaned.split("@", 1)
    if len(local) < 2 or len(local) > 64 or len(handle) < 2 or len(handle) > 32:
        return None
    if local[0] in ".-_" or local[-1] in ".-_" or ".." in local:
        return None
    if "." in handle or "-" in handle or "_" in handle:
        return None
    if not handle[0].isalpha() or not handle.isalnum():
        return None
    if not all(ch.isalnum() or ch in "._-" for ch in local):
        return None
    return f"{local}@{handle}"


def parse_and_normalize_upi_uri(
    raw_uri: str,
    *,
    max_length: int = MAX_UPI_URI_LENGTH,
) -> tuple[ParsedUpiUri | None, str | None]:
    """Parse upi://pay?... passively. Returns (ParsedUpiUri, error_code)."""
    cleaned = strip_surrounding_noise(raw_uri)
    if len(cleaned) > max_length:
        return None, "OVERSIZED_UPI_URI"

    parsed = urlsplit(cleaned)
    if parsed.scheme.lower() != "upi" or parsed.netloc.lower() != "pay":
        return None, "INVALID_UPI_URI"

    warnings: list[str] = []
    if INVALID_PERCENT_ENCODING_RE.search(parsed.query):
        warnings.append("MALFORMED_PERCENT_ENCODING")

    params: dict[str, str] = {}
    duplicate_keys: list[str] = []
    unexpected_keys: list[str] = []

    try:
        # Strict UTF-8 decoding across all parameter keys and values (including blank entries);
        # reject malformed byte sequences such as %FF instead of substituting U+FFFD.
        all_pairs = parse_qsl(parsed.query, keep_blank_values=True, errors="strict")
    except UnicodeDecodeError:
        return None, "INVALID_UTF8_PERCENT_ENCODING"
    raw_pairs = [(key, val) for key, val in all_pairs if val != ""]

    for key, val in raw_pairs:
        norm_key = key.strip().lower()
        norm_val = val.strip()
        if not norm_key:
            continue
        if norm_key not in KNOWN_UPI_URI_PARAMS and norm_key not in unexpected_keys:
            unexpected_keys.append(norm_key)
        if norm_key in params:
            if norm_key not in duplicate_keys:
                duplicate_keys.append(norm_key)
            continue
        params[norm_key] = norm_val

    if "pa" not in params:
        warnings.append("MISSING_PA")
    else:
        norm_pa = normalize_upi_id(params["pa"])
        if norm_pa is not None:
            params["pa"] = norm_pa
        else:
            warnings.append("INVALID_PA_FORMAT")

    if "pn" not in params:
        warnings.append("MISSING_PN")

    sorted_items = sorted(params.items(), key=lambda kv: kv[0])
    normalized_query = urlencode(sorted_items, doseq=False)
    normalized_uri = urlunsplit(("upi", "pay", "", normalized_query, ""))

    return (
        ParsedUpiUri(
            normalized_uri=normalized_uri,
            params=dict(sorted_items),
            duplicate_keys=tuple(sorted(duplicate_keys)),
            unexpected_keys=tuple(sorted(unexpected_keys)),
            warnings=tuple(warnings),
        ),
        None,
    )


def normalize_ifsc(raw_value: str) -> str:
    """Normalize an IFSC-like identifier to stripped uppercase."""
    return strip_surrounding_noise(raw_value).upper()


def normalize_bank_account(raw_value: str) -> str:
    """Normalize a contextual bank-account-number candidate to digits only."""
    return "".join(ch for ch in raw_value if ch.isdigit())


def normalize_payment_url(raw_url: str, *, base_url: str | None = None) -> str | None:
    """Resolve and normalize an HTTP/HTTPS payment URL safely without navigation."""
    cleaned = strip_surrounding_noise(raw_url)
    if not cleaned:
        return None
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in cleaned):
        return None

    prelim = urlsplit(cleaned)
    if prelim.scheme:
        scheme_lower = prelim.scheme.lower()
        if scheme_lower in DISALLOWED_URL_SCHEMES or scheme_lower not in ("http", "https"):
            return None
        target = cleaned
    elif base_url:
        if cleaned.startswith("#"):
            return None
        target = urljoin(base_url, cleaned)
    else:
        return None

    parsed = urlsplit(target)
    scheme = parsed.scheme.lower()
    if scheme not in ("http", "https") or not parsed.hostname:
        return None

    try:
        ascii_host = parsed.hostname.lower().encode("idna").decode("ascii")
    except UnicodeError:
        return None

    try:
        port = parsed.port
    except ValueError:
        return None

    default_port = 80 if scheme == "http" else 443
    netloc = f"[{ascii_host}]" if ":" in ascii_host else ascii_host
    if port is not None and port != default_port:
        netloc = f"{netloc}:{port}"

    path = parsed.path or "/"
    return urlunsplit((scheme, netloc, path, parsed.query, ""))


def normalize_crypto_candidate(network: str, raw_value: str) -> str:
    """Normalize crypto wallet-like string without altering case-sensitive formats."""
    cleaned = strip_surrounding_noise(raw_value)
    if network in ("btc_bech32", "evm"):
        return cleaned.lower()
    return cleaned


def truncate_context(
    text: str,
    start: int,
    end: int,
    *,
    radius: int = 60,
    max_len: int = MAX_CONTEXT_LEN,
) -> str:
    """Extract a bounded, single-line context snippet around a match span."""
    lo = max(0, start - radius)
    hi = min(len(text), end + radius)
    snippet = WHITESPACE_COLLAPSE_RE.sub(" ", text[lo:hi]).strip()
    if len(snippet) > max_len:
        snippet = snippet[: max_len - 3].rstrip() + "..."
    return snippet


def deduplicate_indicators(
    indicators: list[ExtractedPaymentIndicator],
) -> tuple[list[ExtractedPaymentIndicator], int]:
    """Deterministically deduplicate equivalent indicators while preserving provenance."""
    merged_map: dict[tuple[str, str], ExtractedPaymentIndicator] = {}
    duplicates_merged = 0

    for item in indicators:
        key = (item.indicator_type.value, item.normalized_value)
        if key not in merged_map:
            merged_map[key] = item
            continue

        duplicates_merged += 1
        existing = merged_map[key]

        combined_evidence = list(dict.fromkeys([*existing.evidence_ids, *item.evidence_ids]))
        combined_sources = list(
            dict.fromkeys([*existing.source_types_seen, *item.source_types_seen])
        )
        merged_metadata = dict(existing.metadata)
        for mk, mv in item.metadata.items():
            if mk not in merged_metadata and len(merged_metadata) < 20:
                merged_metadata[mk] = mv

        best_confidence = max(existing.confidence, item.confidence)
        earliest_ts = min(existing.first_observed_at, item.first_observed_at)
        best_context = existing.context if existing.context else item.context

        merged_map[key] = existing.model_copy(
            update={
                "evidence_ids": combined_evidence[:50],
                "source_types_seen": combined_sources[:10],
                "confidence": best_confidence,
                "first_observed_at": earliest_ts,
                "context": best_context,
                "metadata": merged_metadata,
            }
        )

    sorted_items = sorted(
        merged_map.values(),
        key=lambda ind: (ind.indicator_type.value, ind.normalized_value),
    )
    return sorted_items, duplicates_merged
