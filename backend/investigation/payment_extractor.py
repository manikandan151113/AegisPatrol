"""Deterministic, passive payment indicator extraction engine (Phase B2.2).

No network calls, no JavaScript execution, no form submission, no URI launching,
no OCR execution, and no fraud scoring or red-flag invention.
"""

from __future__ import annotations

from collections import Counter
from html.parser import HTMLParser
from uuid import UUID

from backend.investigation.models import FormSummary
from backend.investigation.payment_models import (
    ExtractedPaymentIndicator,
    ExtractionMethod,
    ExtractionStatus,
    IndicatorType,
    PaymentExtractionError,
    PaymentExtractionResult,
    PaymentExtractionSummary,
    SourceType,
    StructuredOcrInput,
    utc_now,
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
from backend.investigation.payment_patterns import (
    BANK_ACCOUNT_PATTERN,
    BANK_CONTEXT_NEGATIVE_PATTERN,
    BANK_CONTEXT_POSITIVE_PATTERN,
    BANK_CONTEXT_WINDOW_CHARS,
    CRYPTO_BTC_BASE58_PATTERN,
    CRYPTO_BTC_BECH32_PATTERN,
    CRYPTO_CONTEXT_PATTERN,
    CRYPTO_CONTEXT_WINDOW_CHARS,
    CRYPTO_EVM_PATTERN,
    CRYPTO_TRON_PATTERN,
    IFSC_PATTERN,
    KNOWN_UPI_HANDLES,
    MAX_UPI_URI_LENGTH,
    PAYMENT_KEYWORD_PATTERNS,
    PAYMENT_PROVIDER_PATTERNS,
    PAYMENT_URL_KEYWORD_PATTERN,
    UPI_CONTEXT_KEYWORDS_PATTERN,
    UPI_ID_PATTERN,
    UPI_URI_PATTERN,
    URL_TEXT_PATTERN,
)

DEFAULT_MAX_INPUT_CHARS = 200_000
CANDIDATE_NOTE = "Observed pattern candidate only; not proof of validity, ownership, or fraud."
STANDARD_LIMITATIONS = [
    "Extraction is deterministic and passive only; no payment URIs, links, or forms are opened or submitted.",
    "Official 16 payment red-flag definitions and weights are TBD and not evaluated in Phase B2.2.",
    "OCR is not executed in Phase B2.2; only pre-existing structured OCR text inputs are inspected if supplied.",
]


class _PassiveHtmlExtractor(HTMLParser):
    """Safe stdlib HTMLParser extracting anchor hrefs, form metadata, and visible text."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.hrefs: list[str] = []
        self.form_actions: list[str] = []
        self.form_text_tokens: list[str] = []
        self._text_parts: list[str] = []
        self._skip_depth = 0

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        tag_lower = tag.lower()
        if tag_lower in ("script", "style", "noscript"):
            self._skip_depth += 1
            return

        attr_map = {k.lower(): (v or "") for k, v in attrs}
        if tag_lower == "a":
            href = attr_map.get("href", "").strip()
            if href:
                self.hrefs.append(href)
        elif tag_lower == "form":
            action = attr_map.get("action", "").strip()
            if action:
                self.form_actions.append(action)
        elif tag_lower in ("input", "button", "select", "textarea"):
            for key in ("name", "placeholder", "value", "aria-label"):
                val = attr_map.get(key, "").strip()
                if val and attr_map.get("type", "").lower() != "password":
                    self.form_text_tokens.append(val)

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() in ("script", "style", "noscript") and self._skip_depth > 0:
            self._skip_depth -= 1

    def handle_data(self, data: str) -> None:
        if self._skip_depth == 0 and data.strip():
            self._text_parts.append(data)

    @property
    def visible_text(self) -> str:
        return " ".join(self._text_parts)


def _is_payment_url(normalized_url: str) -> bool:
    return bool(PAYMENT_URL_KEYWORD_PATTERN.search(normalized_url))


def _scan_text_block(
    *,
    text: str,
    source_type: SourceType,
    source_url: str | None,
    evidence_ids: list[UUID],
    default_method: ExtractionMethod,
    errors: list[PaymentExtractionError],
) -> list[ExtractedPaymentIndicator]:
    """Scan a bounded plain-text block for deterministic payment indicators."""
    indicators: list[ExtractedPaymentIndicator] = []
    observed_at = utc_now()
    bounded_ev = list(evidence_ids[:50])

    # 1. UPI URIs (parse parameters safely, never launch/navigate)
    for match in UPI_URI_PATTERN.finditer(text):
        raw_uri = match.group(0)
        parsed, err_code = parse_and_normalize_upi_uri(raw_uri, max_length=MAX_UPI_URI_LENGTH)
        if err_code is not None or parsed is None:
            errors.append(
                PaymentExtractionError(
                    code=err_code or "INVALID_UPI_URI",
                    message=f"Rejected UPI URI candidate (length={len(raw_uri)}).",
                    source=source_type.value,
                )
            )
            continue

        ctx = truncate_context(text, match.start(), match.end())
        meta: dict[str, str | int | float | bool | None] = {
            "note": CANDIDATE_NOTE,
            "param_count": len(parsed.params),
        }
        for key in ("pa", "pn", "am", "cu", "tn", "tr", "mc", "mode", "orgid"):
            if key in parsed.params:
                meta[f"upi_{key}"] = parsed.params[key][:512]
        if parsed.duplicate_keys:
            meta["duplicate_keys"] = ",".join(parsed.duplicate_keys)[:256]
        if parsed.unexpected_keys:
            meta["unexpected_keys"] = ",".join(parsed.unexpected_keys)[:256]
        if parsed.warnings:
            meta["warnings"] = ",".join(parsed.warnings)[:256]

        indicators.append(
            ExtractedPaymentIndicator(
                indicator_type=IndicatorType.UPI_URI,
                original_value=raw_uri[:2048],
                normalized_value=parsed.normalized_uri[:2048],
                source_type=source_type,
                source_url=source_url,
                evidence_ids=bounded_ev,
                context=ctx,
                extraction_method=ExtractionMethod.URI_PARSER_DETERMINISTIC,
                confidence=0.90 if "pa" in parsed.params else 0.65,
                first_observed_at=observed_at,
                metadata=meta,
            )
        )

        # Also surface extracted VPA from 'pa' parameter as a normalized UPI_ID indicator
        pa_val = parsed.params.get("pa")
        if pa_val and normalize_upi_id(pa_val) is not None:
            indicators.append(
                ExtractedPaymentIndicator(
                    indicator_type=IndicatorType.UPI_ID,
                    original_value=pa_val[:2048],
                    normalized_value=normalize_upi_id(pa_val) or pa_val.lower(),
                    source_type=source_type,
                    source_url=source_url,
                    evidence_ids=bounded_ev,
                    context=ctx,
                    extraction_method=ExtractionMethod.URI_PARSER_DETERMINISTIC,
                    confidence=0.92,
                    first_observed_at=observed_at,
                    metadata={"note": CANDIDATE_NOTE, "derived_from_upi_uri": True},
                )
            )

    # 2. Standalone UPI IDs / VPAs
    for match in UPI_ID_PATTERN.finditer(text):
        raw_upi = match.group(1)
        # Skip mailto: prefixes explicitly
        prefix = text[max(0, match.start() - 8) : match.start()].lower()
        if "mailto:" in prefix:
            continue
        norm_upi = normalize_upi_id(raw_upi)
        if norm_upi is None:
            continue
        handle = norm_upi.split("@", 1)[1]
        ctx = truncate_context(text, match.start(), match.end())
        has_known_handle = handle in KNOWN_UPI_HANDLES
        has_upi_ctx = bool(UPI_CONTEXT_KEYWORDS_PATTERN.search(ctx))
        if not has_known_handle and not has_upi_ctx:
            # Avoid false positives on arbitrary user@internal tokens with no payment context
            continue

        conf = 0.85 if has_known_handle else 0.70
        indicators.append(
            ExtractedPaymentIndicator(
                indicator_type=IndicatorType.UPI_ID,
                original_value=raw_upi[:2048],
                normalized_value=norm_upi,
                source_type=source_type,
                source_url=source_url,
                evidence_ids=bounded_ev,
                context=ctx,
                extraction_method=default_method,
                confidence=conf,
                first_observed_at=observed_at,
                metadata={
                    "note": CANDIDATE_NOTE,
                    "handle": handle,
                    "known_handle": has_known_handle,
                },
            )
        )

    # 3. IFSC-like codes
    for match in IFSC_PATTERN.finditer(text):
        raw_ifsc = match.group(1)
        norm_ifsc = normalize_ifsc(raw_ifsc)
        ctx = truncate_context(text, match.start(), match.end())
        indicators.append(
            ExtractedPaymentIndicator(
                indicator_type=IndicatorType.IFSC_CANDIDATE,
                original_value=raw_ifsc,
                normalized_value=norm_ifsc,
                source_type=source_type,
                source_url=source_url,
                evidence_ids=bounded_ev,
                context=ctx,
                extraction_method=default_method,
                confidence=0.80,
                first_observed_at=observed_at,
                metadata={"note": CANDIDATE_NOTE},
            )
        )

    # 4. Contextual Bank Account-Number candidates (reject phone/order/invoice/tracking numbers)
    for match in BANK_ACCOUNT_PATTERN.finditer(text):
        raw_num = match.group(1)
        norm_num = normalize_bank_account(raw_num)
        lo = max(0, match.start() - BANK_CONTEXT_WINDOW_CHARS)
        hi = min(len(text), match.end() + BANK_CONTEXT_WINDOW_CHARS)
        window = text[lo:hi]
        # Require positive bank context close to the number
        local_before = text[max(0, match.start() - 35) : match.start()]
        if BANK_CONTEXT_NEGATIVE_PATTERN.search(local_before):
            continue
        if not BANK_CONTEXT_POSITIVE_PATTERN.search(window):
            continue
        # Reject if immediately preceded by negative label even in slightly wider local window
        if BANK_CONTEXT_NEGATIVE_PATTERN.search(window) and not BANK_CONTEXT_POSITIVE_PATTERN.search(
            local_before
        ):
            continue

        ctx = truncate_context(text, match.start(), match.end())
        indicators.append(
            ExtractedPaymentIndicator(
                indicator_type=IndicatorType.BANK_ACCOUNT_CANDIDATE,
                original_value=raw_num,
                normalized_value=norm_num,
                source_type=source_type,
                source_url=source_url,
                evidence_ids=bounded_ev,
                context=ctx,
                extraction_method=default_method,
                confidence=0.60,
                first_observed_at=observed_at,
                metadata={"note": CANDIDATE_NOTE, "digit_length": len(norm_num)},
            )
        )

    # 5. Payment URLs appearing inline in text
    for match in URL_TEXT_PATTERN.finditer(text):
        raw_url = match.group(0)
        norm_url = normalize_payment_url(raw_url, base_url=source_url)
        if norm_url is None or not _is_payment_url(norm_url):
            continue
        ctx = truncate_context(text, match.start(), match.end())
        indicators.append(
            ExtractedPaymentIndicator(
                indicator_type=IndicatorType.PAYMENT_URL,
                original_value=raw_url[:2048],
                normalized_value=norm_url[:2048],
                source_type=source_type,
                source_url=source_url,
                evidence_ids=bounded_ev,
                context=ctx,
                extraction_method=ExtractionMethod.URI_PARSER_DETERMINISTIC,
                confidence=0.70,
                first_observed_at=observed_at,
                metadata={"note": CANDIDATE_NOTE},
            )
        )

    # 6. Payment Provider references (neutral observation, != fraud risk)
    for provider_key, pattern in PAYMENT_PROVIDER_PATTERNS.items():
        match = pattern.search(text)
        if match is None:
            continue
        ctx = truncate_context(text, match.start(), match.end())
        indicators.append(
            ExtractedPaymentIndicator(
                indicator_type=IndicatorType.PAYMENT_PROVIDER_REF,
                original_value=match.group(0),
                normalized_value=provider_key,
                source_type=source_type,
                source_url=source_url,
                evidence_ids=bounded_ev,
                context=ctx,
                extraction_method=ExtractionMethod.KEYWORD_CONTEXT_MATCH,
                confidence=0.75,
                first_observed_at=observed_at,
                metadata={"note": "Provider reference only; not a risk assessment."},
            )
        )

    # 7. Cryptocurrency wallet-like candidates (conservative patterns; no ownership claims)
    crypto_specs = (
        ("btc_bech32", CRYPTO_BTC_BECH32_PATTERN, False, 0.80),
        ("evm", CRYPTO_EVM_PATTERN, False, 0.75),
        ("btc_base58", CRYPTO_BTC_BASE58_PATTERN, True, 0.65),
        ("tron_trc20", CRYPTO_TRON_PATTERN, True, 0.65),
    )
    for network, pattern, requires_ctx, conf in crypto_specs:
        for match in pattern.finditer(text):
            raw_addr = match.group(1)
            if network == "btc_base58" and not any(ch.isdigit() for ch in raw_addr):
                continue
            lo = max(0, match.start() - CRYPTO_CONTEXT_WINDOW_CHARS)
            hi = min(len(text), match.end() + CRYPTO_CONTEXT_WINDOW_CHARS)
            window = text[lo:hi]
            if requires_ctx and not CRYPTO_CONTEXT_PATTERN.search(window):
                continue
            norm_addr = normalize_crypto_candidate(network, raw_addr)
            ctx = truncate_context(text, match.start(), match.end())
            indicators.append(
                ExtractedPaymentIndicator(
                    indicator_type=IndicatorType.CRYPTO_WALLET_CANDIDATE,
                    original_value=raw_addr,
                    normalized_value=norm_addr,
                    source_type=source_type,
                    source_url=source_url,
                    evidence_ids=bounded_ev,
                    context=ctx,
                    extraction_method=default_method,
                    confidence=conf,
                    first_observed_at=observed_at,
                    metadata={
                        "note": CANDIDATE_NOTE,
                        "network_format": network,
                        "candidate_only": True,
                    },
                )
            )

    # 8. Contextual payment keywords
    for kw_key, pattern in PAYMENT_KEYWORD_PATTERNS.items():
        match = pattern.search(text)
        if match is None:
            continue
        ctx = truncate_context(text, match.start(), match.end())
        indicators.append(
            ExtractedPaymentIndicator(
                indicator_type=IndicatorType.PAYMENT_KEYWORD,
                original_value=match.group(0),
                normalized_value=kw_key,
                source_type=source_type,
                source_url=source_url,
                evidence_ids=bounded_ev,
                context=ctx,
                extraction_method=ExtractionMethod.KEYWORD_CONTEXT_MATCH,
                confidence=0.60,
                first_observed_at=observed_at,
                metadata={"note": "Contextual keyword observation only."},
            )
        )

    return indicators


def _extract_from_href(
    *,
    href: str,
    source_url: str | None,
    evidence_ids: list[UUID],
    errors: list[PaymentExtractionError],
) -> list[ExtractedPaymentIndicator]:
    """Inspect a single anchor href or form action without navigating to it."""
    results: list[ExtractedPaymentIndicator] = []
    observed_at = utc_now()
    bounded_ev = list(evidence_ids[:50])
    lowered = href.strip().lower()

    if lowered.startswith("upi://"):
        parsed, err_code = parse_and_normalize_upi_uri(href, max_length=MAX_UPI_URI_LENGTH)
        if err_code is not None or parsed is None:
            errors.append(
                PaymentExtractionError(
                    code=err_code or "INVALID_UPI_URI",
                    message=f"Rejected UPI URI in href/action (length={len(href)}).",
                    source=SourceType.ANCHOR_HREF.value,
                )
            )
            return results
        meta: dict[str, str | int | float | bool | None] = {
            "note": CANDIDATE_NOTE,
            "param_count": len(parsed.params),
        }
        for key in ("pa", "pn", "am", "cu", "tn", "tr", "mc", "mode", "orgid"):
            if key in parsed.params:
                meta[f"upi_{key}"] = parsed.params[key][:512]
        if parsed.warnings:
            meta["warnings"] = ",".join(parsed.warnings)[:256]
        results.append(
            ExtractedPaymentIndicator(
                indicator_type=IndicatorType.UPI_URI,
                original_value=href[:2048],
                normalized_value=parsed.normalized_uri[:2048],
                source_type=SourceType.ANCHOR_HREF,
                source_url=source_url,
                evidence_ids=bounded_ev,
                context=truncate_context(href, 0, len(href)),
                extraction_method=ExtractionMethod.HTML_ATTRIBUTE_PARSER,
                confidence=0.92 if "pa" in parsed.params else 0.70,
                first_observed_at=observed_at,
                metadata=meta,
            )
        )
        pa_val = parsed.params.get("pa")
        if pa_val and normalize_upi_id(pa_val) is not None:
            results.append(
                ExtractedPaymentIndicator(
                    indicator_type=IndicatorType.UPI_ID,
                    original_value=pa_val[:2048],
                    normalized_value=normalize_upi_id(pa_val) or pa_val.lower(),
                    source_type=SourceType.ANCHOR_HREF,
                    source_url=source_url,
                    evidence_ids=bounded_ev,
                    context=truncate_context(href, 0, len(href)),
                    extraction_method=ExtractionMethod.URI_PARSER_DETERMINISTIC,
                    confidence=0.92,
                    first_observed_at=observed_at,
                    metadata={"note": CANDIDATE_NOTE, "derived_from_upi_uri": True},
                )
            )
        return results

    norm_url = normalize_payment_url(href, base_url=source_url)
    if norm_url is not None and _is_payment_url(norm_url):
        results.append(
            ExtractedPaymentIndicator(
                indicator_type=IndicatorType.PAYMENT_URL,
                original_value=href[:2048],
                normalized_value=norm_url[:2048],
                source_type=SourceType.ANCHOR_HREF,
                source_url=source_url,
                evidence_ids=bounded_ev,
                context=truncate_context(href, 0, len(href)),
                extraction_method=ExtractionMethod.HTML_ATTRIBUTE_PARSER,
                confidence=0.75,
                first_observed_at=observed_at,
                metadata={"note": CANDIDATE_NOTE},
            )
        )
    return results


def extract_payment_indicators(
    *,
    investigation_id: UUID,
    source_url: str | None = None,
    visible_text: str | None = None,
    html_content: str | None = None,
    forms: list[FormSummary] | None = None,
    ocr_inputs: list[StructuredOcrInput] | None = None,
    evidence_ids: list[UUID] | None = None,
    html_evidence_ids: list[UUID] | None = None,
    max_input_chars: int = DEFAULT_MAX_INPUT_CHARS,
) -> PaymentExtractionResult:
    """Deterministically extract normalized, provenance-linked payment indicators."""
    all_indicators: list[ExtractedPaymentIndicator] = []
    errors: list[PaymentExtractionError] = []
    sources_inspected: list[str] = []
    sources_unavailable: list[str] = []

    base_ev_ids = list(evidence_ids or [])
    html_ev_ids = list(html_evidence_ids if html_evidence_ids is not None else base_ev_ids)

    # 1. Visible text
    if visible_text is not None:
        sources_inspected.append(SourceType.VISIBLE_TEXT.value)
        bounded = visible_text[:max_input_chars]
        if len(visible_text) > max_input_chars:
            errors.append(
                PaymentExtractionError(
                    code="INPUT_TRUNCATED",
                    message=f"visible_text truncated from {len(visible_text)} to {max_input_chars} chars.",
                    source=SourceType.VISIBLE_TEXT.value,
                )
            )
        all_indicators.extend(
            _scan_text_block(
                text=bounded,
                source_type=SourceType.VISIBLE_TEXT,
                source_url=source_url,
                evidence_ids=base_ev_ids,
                default_method=ExtractionMethod.REGEX_DETERMINISTIC,
                errors=errors,
            )
        )
    else:
        sources_unavailable.append(SourceType.VISIBLE_TEXT.value)

    # 2. HTML snapshot (text + href + form attributes)
    if html_content is not None:
        sources_inspected.append(SourceType.HTML_SNAPSHOT.value)
        bounded_html = html_content[:max_input_chars]
        if len(html_content) > max_input_chars:
            errors.append(
                PaymentExtractionError(
                    code="INPUT_TRUNCATED",
                    message=f"html_content truncated from {len(html_content)} to {max_input_chars} chars.",
                    source=SourceType.HTML_SNAPSHOT.value,
                )
            )

        parser = _PassiveHtmlExtractor()
        try:
            parser.feed(bounded_html)
            parser.close()
        except Exception as exc:
            errors.append(
                PaymentExtractionError(
                    code="HTML_PARSE_ERROR",
                    message=f"HTML parsing failed: {exc}",
                    source=SourceType.HTML_SNAPSHOT.value,
                )
            )
        else:
            if parser.visible_text:
                all_indicators.extend(
                    _scan_text_block(
                        text=parser.visible_text,
                        source_type=SourceType.HTML_SNAPSHOT,
                        source_url=source_url,
                        evidence_ids=html_ev_ids,
                        default_method=ExtractionMethod.REGEX_DETERMINISTIC,
                        errors=errors,
                    )
                )
            if parser.hrefs:
                sources_inspected.append(SourceType.ANCHOR_HREF.value)
                for href in parser.hrefs[:500]:
                    all_indicators.extend(
                        _extract_from_href(
                            href=href,
                            source_url=source_url,
                            evidence_ids=html_ev_ids,
                            errors=errors,
                        )
                    )
            if parser.form_actions or parser.form_text_tokens:
                sources_inspected.append(SourceType.FORM_METADATA.value)
                for action in parser.form_actions[:100]:
                    extracted = _extract_from_href(
                        href=action,
                        source_url=source_url,
                        evidence_ids=html_ev_ids,
                        errors=errors,
                    )
                    for ind in extracted:
                        all_indicators.append(
                            ind.model_copy(
                                update={
                                    "source_type": SourceType.FORM_METADATA,
                                    "source_types_seen": [SourceType.FORM_METADATA],
                                    "extraction_method": ExtractionMethod.FORM_METADATA_PARSER,
                                }
                            )
                        )
                if parser.form_text_tokens:
                    form_text = " ".join(parser.form_text_tokens)[:10_000]
                    all_indicators.extend(
                        _scan_text_block(
                            text=form_text,
                            source_type=SourceType.FORM_METADATA,
                            source_url=source_url,
                            evidence_ids=html_ev_ids,
                            default_method=ExtractionMethod.FORM_METADATA_PARSER,
                            errors=errors,
                        )
                    )
    else:
        sources_unavailable.append(SourceType.HTML_SNAPSHOT.value)

    # 3. Structured FormSummary metadata passed directly from B1 snapshot
    if forms:
        if SourceType.FORM_METADATA.value not in sources_inspected:
            sources_inspected.append(SourceType.FORM_METADATA.value)
        for form in forms[:100]:
            if form.action:
                extracted = _extract_from_href(
                    href=form.action,
                    source_url=source_url,
                    evidence_ids=base_ev_ids,
                    errors=errors,
                )
                for ind in extracted:
                    all_indicators.append(
                        ind.model_copy(
                            update={
                                "source_type": SourceType.FORM_METADATA,
                                "source_types_seen": [SourceType.FORM_METADATA],
                                "extraction_method": ExtractionMethod.FORM_METADATA_PARSER,
                            }
                        )
                    )

    # 4. Optional pre-existing structured OCR text input (no OCR executed here)
    if ocr_inputs:
        sources_inspected.append(SourceType.OCR_TEXT_INPUT.value)
        for ocr_item in ocr_inputs[:50]:
            all_indicators.extend(
                _scan_text_block(
                    text=ocr_item.text[:max_input_chars],
                    source_type=SourceType.OCR_TEXT_INPUT,
                    source_url=ocr_item.source_url or source_url,
                    evidence_ids=[ocr_item.evidence_id],
                    default_method=ExtractionMethod.STRUCTURED_OCR_INPUT,
                    errors=errors,
                )
            )

    deduped, duplicates_merged = deduplicate_indicators(all_indicators)
    counts = dict(sorted(Counter(ind.indicator_type.value for ind in deduped).items()))

    if not sources_inspected:
        status = ExtractionStatus.FAILED
    elif errors or (SourceType.VISIBLE_TEXT.value in sources_unavailable and SourceType.HTML_SNAPSHOT.value in sources_unavailable):
        status = ExtractionStatus.PARTIAL
    elif sources_unavailable and not ocr_inputs:
        status = ExtractionStatus.PARTIAL
    else:
        status = ExtractionStatus.COMPLETED

    canonical_mapping = (
        "COMPLETED (with partial_collection details)"
        if status == ExtractionStatus.PARTIAL
        else status.value
    )

    return PaymentExtractionResult(
        investigation_id=investigation_id,
        extraction_status=status,
        indicators=deduped,
        errors=errors,
        extraction_summary=PaymentExtractionSummary(
            total_indicators=len(deduped),
            counts_by_type=counts,
            sources_inspected=list(dict.fromkeys(sources_inspected)),
            sources_unavailable=list(dict.fromkeys(sources_unavailable)),
            duplicates_merged=duplicates_merged,
            signature_status="NOT_CONFIGURED",
            canonical_status_mapping=canonical_mapping,
            official_red_flags_status="TBD_NOT_IMPLEMENTED",
        ),
        limitations=list(STANDARD_LIMITATIONS),
        extracted_at=utc_now(),
    )
