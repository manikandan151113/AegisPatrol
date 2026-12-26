"""Orchestration service for Phase B2.3 visual evidence (QR + local OCR + B2.2 integration)."""

from __future__ import annotations

from collections import Counter
from datetime import datetime, timezone
from enum import Enum
from pathlib import Path
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field

from backend.evidence import (
    ArtifactType,
    AuditLogger,
    EvidenceProvenance,
    EvidenceRecord,
    EvidenceStore,
    VerificationReport,
    VerificationStatus,
    verify_and_read_evidence,
)
from backend.investigation.models import InvestigationResult
from backend.investigation.ocr_extractor import OcrRunnerProtocol, extract_text_with_ocr
from backend.investigation.ocr_models import OcrExtractionResult, OcrStatus
from backend.investigation.payment_models import (
    ExtractedPaymentIndicator,
    ExtractionMethod,
    IndicatorType,
    PaymentExtractionResult,
    SourceType,
    StructuredOcrInput,
)
from backend.investigation.payment_normalizer import (
    deduplicate_indicators,
    normalize_payment_url,
    normalize_upi_id,
    parse_and_normalize_upi_uri,
    truncate_context,
)
from backend.investigation.payment_patterns import MAX_UPI_URI_LENGTH, PAYMENT_URL_KEYWORD_PATTERN
from backend.investigation.payment_service import PaymentExtractionService
from backend.investigation.qr_decoder import decode_qr_from_bytes
from backend.investigation.qr_models import QrBatchResult, QrDecodeStatus, QrPayloadType


def utc_now() -> datetime:
    """Return current timezone-aware UTC timestamp."""
    return datetime.now(timezone.utc)


class VisualPaymentStatus(str, Enum):
    """Aggregated and per-step status for visual evidence processing."""

    NOT_RUN = "NOT_RUN"
    COMPLETED = "COMPLETED"
    PARTIAL = "PARTIAL"
    FAILED = "FAILED"
    UNAVAILABLE = "UNAVAILABLE"
    NO_CONTENT = "NO_CONTENT"


class VisualPaymentResult(BaseModel):
    """Structured output combining verified screenshot QR decoding, OCR, and B2.2 extraction."""

    model_config = ConfigDict(extra="forbid")

    investigation_id: UUID
    source_evidence_id: UUID | None = None
    source_evidence_sha256: str | None = Field(default=None, pattern=r"^[0-9a-f]{64}$")
    source_url: str | None = None
    overall_status: VisualPaymentStatus
    qr_status: VisualPaymentStatus
    ocr_status: VisualPaymentStatus
    qr_result: QrBatchResult | None = None
    ocr_result: OcrExtractionResult | None = None
    payment_result: PaymentExtractionResult | None = None
    indicators: list[ExtractedPaymentIndicator] = Field(default_factory=list)
    duplicates_merged: int = Field(ge=0, default=0)
    source_verification: VerificationReport | None = None
    errors: list[str] = Field(default_factory=list)
    limitations: list[str] = Field(default_factory=list)
    processed_at: datetime = Field(default_factory=utc_now)


STANDARD_LIMITATIONS = [
    "QR payloads and OCR text are untrusted passive observations, never proof of fraud or ownership.",
    "No QR URLs or payment deep links are opened, navigated, or executed.",
    "Derived payment analysis JSON is stored under internal ArtifactType.PAYMENT_ANALYSIS_JSON; coordinate adding it to shared 05_API_CONTRACT.md.",
]


def _qr_status_to_visual(status: QrDecodeStatus) -> VisualPaymentStatus:
    if status in (QrDecodeStatus.DECODED, QrDecodeStatus.NO_QR_FOUND):
        return VisualPaymentStatus.COMPLETED
    return VisualPaymentStatus.FAILED


def _ocr_status_to_visual(status: OcrStatus) -> VisualPaymentStatus:
    if status in (OcrStatus.COMPLETED, OcrStatus.NO_TEXT):
        return VisualPaymentStatus.COMPLETED
    if status in (OcrStatus.OCR_ENGINE_UNAVAILABLE, OcrStatus.OCR_WRAPPER_UNAVAILABLE):
        return VisualPaymentStatus.UNAVAILABLE
    return VisualPaymentStatus.FAILED


def _indicators_from_qr(
    qr_batch: QrBatchResult,
    *,
    source_url: str | None,
    source_evidence_id: UUID,
) -> tuple[list[ExtractedPaymentIndicator], list[str]]:
    """Convert decoded QR payloads into B2.2 ExtractedPaymentIndicator items without invocation."""
    items: list[ExtractedPaymentIndicator] = []
    errors: list[str] = []

    for qr in qr_batch.results:
        if qr.payload_type == QrPayloadType.UPI_URI:
            parsed, err_code = parse_and_normalize_upi_uri(qr.payload, max_length=MAX_UPI_URI_LENGTH)
            if err_code is not None or parsed is None:
                errors.append(f"QR {qr.qr_id}: {err_code or 'INVALID_UPI_URI'}")
                continue
            meta: dict[str, str | int | float | bool | None] = {
                "qr_id": str(qr.qr_id),
                "note": "Decoded from QR passively; never invoked.",
                "param_count": len(parsed.params),
            }
            for key in ("pa", "pn", "am", "cu", "tn", "tr", "mc", "mode", "orgid"):
                if key in parsed.params:
                    meta[f"upi_{key}"] = parsed.params[key][:512]
            if parsed.warnings:
                meta["warnings"] = ",".join(parsed.warnings)[:256]

            items.append(
                ExtractedPaymentIndicator(
                    indicator_type=IndicatorType.UPI_URI,
                    original_value=qr.payload[:2048],
                    normalized_value=parsed.normalized_uri[:2048],
                    source_type=SourceType.QR_CODE,
                    source_url=source_url,
                    evidence_ids=[source_evidence_id],
                    context=truncate_context(qr.payload, 0, len(qr.payload)),
                    extraction_method=ExtractionMethod.QR_DECODER_DETERMINISTIC,
                    confidence=0.95 if "pa" in parsed.params else 0.70,
                    first_observed_at=qr.decoded_at,
                    metadata=meta,
                )
            )
            pa_val = parsed.params.get("pa")
            norm_pa = normalize_upi_id(pa_val) if pa_val else None
            if norm_pa is not None:
                items.append(
                    ExtractedPaymentIndicator(
                        indicator_type=IndicatorType.UPI_ID,
                        original_value=pa_val[:2048],  # type: ignore[index]
                        normalized_value=norm_pa,
                        source_type=SourceType.QR_CODE,
                        source_url=source_url,
                        evidence_ids=[source_evidence_id],
                        context=truncate_context(qr.payload, 0, len(qr.payload)),
                        extraction_method=ExtractionMethod.QR_DECODER_DETERMINISTIC,
                        confidence=0.95,
                        first_observed_at=qr.decoded_at,
                        metadata={"qr_id": str(qr.qr_id), "derived_from_upi_qr": True},
                    )
                )
        elif qr.payload_type in (QrPayloadType.HTTP_URL, QrPayloadType.HTTPS_URL):
            norm_url = normalize_payment_url(qr.payload, base_url=source_url)
            if norm_url is not None and PAYMENT_URL_KEYWORD_PATTERN.search(norm_url):
                items.append(
                    ExtractedPaymentIndicator(
                        indicator_type=IndicatorType.PAYMENT_URL,
                        original_value=qr.payload[:2048],
                        normalized_value=norm_url[:2048],
                        source_type=SourceType.QR_CODE,
                        source_url=source_url,
                        evidence_ids=[source_evidence_id],
                        context=truncate_context(qr.payload, 0, len(qr.payload)),
                        extraction_method=ExtractionMethod.QR_DECODER_DETERMINISTIC,
                        confidence=0.80,
                        first_observed_at=qr.decoded_at,
                        metadata={"qr_id": str(qr.qr_id), "note": "Observed QR URL; never fetched."},
                    )
                )
    return items, errors


class VisualPaymentService:
    """Coordinates verified screenshot retrieval, QR decoding, local OCR, and B2.2 extraction."""

    def __init__(
        self,
        *,
        evidence_store: EvidenceStore,
        audit_logger: AuditLogger | None = None,
        ocr_runner: OcrRunnerProtocol | None = None,
        configured_tesseract_cmd: str | None = None,
    ) -> None:
        self._store = evidence_store
        self._audit = audit_logger
        self._ocr_runner = ocr_runner
        self._tesseract_cmd = configured_tesseract_cmd

    @property
    def evidence_root(self) -> Path:
        """Return configured EvidenceStore root."""
        return self._store.root

    def process_investigation(
        self,
        result: InvestigationResult,
        *,
        enabled: bool = True,
        run_qr: bool = True,
        run_ocr: bool = True,
        persist_payment_artifact: bool = False,
        preverified_screenshot_bytes: bytes | None = None,
        preverified_html_bytes: bytes | None = None,
    ) -> VisualPaymentResult:
        """Process verified screenshot evidence from an InvestigationResult."""
        inv_id = result.investigation_id
        source_url = (
            (result.website.final_url or result.website.requested_url)
            if result.website is not None
            else result.requested_url
        )

        if not enabled:
            return VisualPaymentResult(
                investigation_id=inv_id,
                source_url=source_url,
                overall_status=VisualPaymentStatus.NOT_RUN,
                qr_status=VisualPaymentStatus.NOT_RUN,
                ocr_status=VisualPaymentStatus.NOT_RUN,
                limitations=list(STANDARD_LIMITATIONS),
            )

        ss_meta = next((ev for ev in result.evidence if ev.artifact_type == "screenshot"), None)
        if ss_meta is None:
            return VisualPaymentResult(
                investigation_id=inv_id,
                source_url=source_url,
                overall_status=VisualPaymentStatus.NO_CONTENT,
                qr_status=VisualPaymentStatus.NO_CONTENT,
                ocr_status=VisualPaymentStatus.NO_CONTENT,
                limitations=list(STANDARD_LIMITATIONS),
            )

        screenshot_verification: VerificationReport | None = None
        if preverified_screenshot_bytes is not None:
            image_bytes = preverified_screenshot_bytes
        else:
            # Verify and read screenshot bytes in a single bounded O_NOFOLLOW open.
            ss_record = EvidenceRecord(
                evidence_id=ss_meta.evidence_id,
                investigation_id=inv_id,
                artifact_type=ArtifactType.SCREENSHOT,
                storage_path=ss_meta.storage_path,
                mime_type="image/png",
                byte_size=ss_meta.byte_size,
                sha256_hash=ss_meta.sha256_hash,
                created_at=ss_meta.collected_at,
                provenance=EvidenceProvenance(
                    collection_method=ss_meta.collection_method,
                    source_url=source_url,
                ),
            )
            ver_report, verified_bytes = verify_and_read_evidence(
                self._store, ss_record, audit_logger=self._audit
            )
            screenshot_verification = ver_report
            if ver_report.status != VerificationStatus.VERIFIED or verified_bytes is None:
                return VisualPaymentResult(
                    investigation_id=inv_id,
                    source_evidence_id=ss_meta.evidence_id,
                    source_evidence_sha256=ss_meta.sha256_hash,
                    source_url=source_url,
                    overall_status=VisualPaymentStatus.FAILED,
                    qr_status=VisualPaymentStatus.NOT_RUN,
                    ocr_status=VisualPaymentStatus.NOT_RUN,
                    source_verification=ver_report,
                    errors=[
                        f"SOURCE_SCREENSHOT_{ver_report.status.value}: "
                        f"{ver_report.reason or 'Integrity check failed.'}"
                    ],
                    limitations=list(STANDARD_LIMITATIONS),
                )
            image_bytes = verified_bytes

        errors: list[str] = []
        qr_batch: QrBatchResult | None = None
        qr_status = VisualPaymentStatus.NOT_RUN
        qr_indicators: list[ExtractedPaymentIndicator] = []

        if run_qr:
            qr_batch = decode_qr_from_bytes(
                investigation_id=inv_id,
                image_bytes=image_bytes,
                source_evidence_id=ss_meta.evidence_id,
            )
            qr_status = _qr_status_to_visual(qr_batch.decode_status)
            for q_err in qr_batch.errors:
                errors.append(f"QR_{q_err.code}: {q_err.message}")
            qr_indicators, qr_parse_errors = _indicators_from_qr(
                qr_batch, source_url=source_url, source_evidence_id=ss_meta.evidence_id
            )
            errors.extend(qr_parse_errors)

        ocr_res: OcrExtractionResult | None = None
        ocr_status = VisualPaymentStatus.NOT_RUN
        ocr_inputs: list[StructuredOcrInput] = []

        if run_ocr:
            ocr_res = extract_text_with_ocr(
                investigation_id=inv_id,
                image_bytes=image_bytes,
                source_evidence_id=ss_meta.evidence_id,
                source_url=source_url,
                configured_tesseract_cmd=self._tesseract_cmd,
                runner=self._ocr_runner,
            )
            ocr_status = _ocr_status_to_visual(ocr_res.extraction_status)
            for o_err in ocr_res.errors:
                errors.append(f"OCR_{o_err.code}: {o_err.message}")
            if ocr_res.extraction_status == OcrStatus.COMPLETED and ocr_res.extracted_text:
                ocr_inputs.append(
                    StructuredOcrInput(
                        evidence_id=ss_meta.evidence_id,
                        text=ocr_res.extracted_text,
                        source_url=source_url,
                    )
                )

        # Never persist prematurely before QR indicators are merged and deduplicated.
        pay_svc = PaymentExtractionService(evidence_store=self._store, audit_logger=self._audit)
        payment_result = pay_svc.extract_from_investigation(
            result,
            enabled=True,
            ocr_inputs=ocr_inputs or None,
            persist_artifact=False,
            verify_source_evidence=(preverified_html_bytes is None),
            preverified_html_bytes=preverified_html_bytes,
        )
        for p_err in payment_result.errors:
            errors.append(f"PAYMENT_{p_err.code}: {p_err.message}")

        combined_indicators, merged = deduplicate_indicators(
            [*payment_result.indicators, *qr_indicators]
        )

        # Build merged summary so persisted JSON matches in-memory VisualPaymentResult.indicators.
        merged_sources = list(payment_result.extraction_summary.sources_inspected)
        if run_qr and qr_batch is not None and "qr_code" not in merged_sources:
            merged_sources.append("qr_code")
        if run_ocr and ocr_res is not None and ocr_inputs and "ocr_text_input" not in merged_sources:
            merged_sources.append("ocr_text_input")

        counts = dict(sorted(Counter(ind.indicator_type.value for ind in combined_indicators).items()))
        merged_summary = payment_result.extraction_summary.model_copy(
            update={
                "total_indicators": len(combined_indicators),
                "counts_by_type": counts,
                "sources_inspected": merged_sources,
                "duplicates_merged": payment_result.extraction_summary.duplicates_merged + merged,
            }
        )
        payment_result = payment_result.model_copy(
            update={
                "indicators": combined_indicators,
                "extraction_summary": merged_summary,
            }
        )
        if persist_payment_artifact:
            payment_result = pay_svc.persist_result(
                payment_result,
                source_url=source_url,
                notes="Merged B2.2+B2.3 payment indicators (HTML, text, QR, OCR) artifact.",
            )
            for p_err in payment_result.errors:
                msg = f"PAYMENT_{p_err.code}: {p_err.message}"
                if msg not in errors:
                    errors.append(msg)

        active_statuses = [s for s in (qr_status, ocr_status) if s != VisualPaymentStatus.NOT_RUN]
        if not active_statuses:
            overall = VisualPaymentStatus.NOT_RUN
        elif all(s == VisualPaymentStatus.COMPLETED for s in active_statuses):
            overall = VisualPaymentStatus.COMPLETED
        elif all(s == VisualPaymentStatus.UNAVAILABLE for s in active_statuses):
            overall = VisualPaymentStatus.UNAVAILABLE
        elif any(s == VisualPaymentStatus.COMPLETED for s in active_statuses):
            overall = VisualPaymentStatus.PARTIAL
        else:
            overall = VisualPaymentStatus.FAILED

        return VisualPaymentResult(
            investigation_id=inv_id,
            source_evidence_id=ss_meta.evidence_id,
            source_evidence_sha256=ss_meta.sha256_hash,
            source_url=source_url,
            overall_status=overall,
            qr_status=qr_status,
            ocr_status=ocr_status,
            qr_result=qr_batch,
            ocr_result=ocr_res,
            payment_result=payment_result,
            indicators=combined_indicators,
            duplicates_merged=payment_result.extraction_summary.duplicates_merged,
            source_verification=screenshot_verification,
            errors=errors,
            limitations=list(STANDARD_LIMITATIONS),
        )
