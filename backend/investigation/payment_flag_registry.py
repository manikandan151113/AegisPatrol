"""Configurable registry and evaluator allowlist for the 16 payment red-flag slots."""

from __future__ import annotations

import hashlib
import json
from datetime import datetime
from types import MappingProxyType
from typing import Any, Literal, Protocol
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_serializer, field_validator

from backend.evidence.models import VerificationReport, VerificationStatus
from backend.investigation.ocr_models import OcrExtractionResult, OcrStatus
from backend.investigation.payment_flag_models import (
    SLOT_IDS,
    FlagAssessmentStatus,
    PaymentFlagConfigBundle,
    PaymentFlagSlot,
    SlotConfigEntry,
    SlotConfigurationStatus,
)
from backend.investigation.payment_models import (
    ExtractedPaymentIndicator,
    ExtractionMethod,
    ExtractionStatus,
    IndicatorType,
    MetadataValue,
    PaymentExtractionResult,
    SourceType,
)
from backend.investigation.qr_models import QrBatchResult, QrDecodeStatus, QrPayloadType
from backend.investigation.visual_payment_service import VisualPaymentResult, VisualPaymentStatus

MAX_CONFIG_BYTES = 262_144


class PaymentFlagConfigError(Exception):
    """Raised when a payment red-flag configuration bundle fails validation."""


class FrozenBoundingBoxInput(BaseModel):
    """Immutable bounding-box snapshot passed to evaluators."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    x: int
    y: int
    width: int
    height: int


class FrozenVerificationReportInput(BaseModel):
    """Immutable verification-report snapshot passed to evaluators."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    evidence_id: UUID
    investigation_id: UUID
    storage_path: str
    expected_sha256: str
    actual_sha256: str | None = None
    status: VerificationStatus
    reason: str | None = None
    verified_at: datetime


class FrozenPaymentErrorInput(BaseModel):
    """Immutable payment extraction error snapshot passed to evaluators."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    code: str
    message: str
    source: str
    evidence_id: UUID | None = None


class FrozenQrErrorInput(BaseModel):
    """Immutable QR error snapshot passed to evaluators."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    code: str
    message: str


class FrozenOcrErrorInput(BaseModel):
    """Immutable OCR error snapshot passed to evaluators."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    code: str
    message: str


class FrozenSlotInput(BaseModel):
    """Deeply immutable slot snapshot passed to evaluators."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    slot_id: str
    configuration_status: SlotConfigurationStatus
    assessment_status: FlagAssessmentStatus
    official_criterion_id: str | None = None
    criterion_name: str | None = None
    criterion_description: str | None = None
    category: str | None = None
    authority_reference: str | None = None
    specification_version: str | None = None
    approval_reference: str | None = None
    approved_by: str | None = None
    approved_at: datetime | None = None
    evaluator_key: str | None = None
    weight: float | None = None
    severity: str | None = None
    evidence_requirements: tuple[str, ...] = Field(default_factory=tuple)
    related_indicator_types: tuple[str, ...] = Field(default_factory=tuple)
    configuration_hash: str | None = None


class FrozenIndicatorInput(BaseModel):
    """Deeply immutable payment indicator snapshot passed to evaluators."""

    model_config = ConfigDict(extra="forbid", frozen=True, arbitrary_types_allowed=True)

    indicator_id: UUID
    indicator_type: IndicatorType
    original_value: str
    normalized_value: str
    source_type: SourceType
    source_types_seen: tuple[SourceType, ...] = Field(default_factory=tuple)
    source_url: str | None = None
    evidence_ids: tuple[UUID, ...] = Field(default_factory=tuple)
    context: str = ""
    extraction_method: ExtractionMethod
    confidence: float
    first_observed_at: datetime
    metadata: MappingProxyType[str, MetadataValue] = Field(
        default_factory=lambda: MappingProxyType({})
    )

    @field_validator("metadata", mode="before")
    @classmethod
    def _freeze_metadata(cls, value: Any) -> MappingProxyType[str, MetadataValue]:
        if isinstance(value, MappingProxyType):
            return MappingProxyType(dict(value))
        return MappingProxyType(dict(value or {}))

    @field_serializer("metadata")
    def _serialize_metadata(
        self, value: MappingProxyType[str, MetadataValue]
    ) -> dict[str, MetadataValue]:
        return dict(value)


class FrozenPaymentSummaryInput(BaseModel):
    """Deeply immutable payment extraction summary snapshot."""

    model_config = ConfigDict(extra="forbid", frozen=True, arbitrary_types_allowed=True)

    total_indicators: int = 0
    counts_by_type: MappingProxyType[str, int] = Field(
        default_factory=lambda: MappingProxyType({})
    )
    sources_inspected: tuple[str, ...] = Field(default_factory=tuple)
    sources_unavailable: tuple[str, ...] = Field(default_factory=tuple)
    duplicates_merged: int = 0
    evidence_artifact_id: UUID | None = None
    evidence_artifact_path: str | None = None
    evidence_artifact_sha256: str | None = None
    evidence_artifact_byte_size: int | None = None
    signature_status: Literal["NOT_CONFIGURED"] = "NOT_CONFIGURED"
    canonical_status_mapping: str = "COMPLETED"
    official_red_flags_status: str = "TBD_NOT_IMPLEMENTED"

    @field_validator("counts_by_type", mode="before")
    @classmethod
    def _freeze_counts(cls, value: Any) -> MappingProxyType[str, int]:
        if isinstance(value, MappingProxyType):
            return MappingProxyType(dict(value))
        return MappingProxyType(dict(value or {}))

    @field_serializer("counts_by_type")
    def _serialize_counts(self, value: MappingProxyType[str, int]) -> dict[str, int]:
        return dict(value)


class FrozenPaymentResultInput(BaseModel):
    """Deeply immutable B2.2 payment result snapshot passed to evaluators."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    investigation_id: UUID
    extraction_status: ExtractionStatus
    indicators: tuple[FrozenIndicatorInput, ...] = Field(default_factory=tuple)
    errors: tuple[FrozenPaymentErrorInput, ...] = Field(default_factory=tuple)
    extraction_summary: FrozenPaymentSummaryInput
    source_verification: FrozenVerificationReportInput | None = None
    limitations: tuple[str, ...] = Field(default_factory=tuple)
    extracted_at: datetime


class FrozenQrResultInput(BaseModel):
    """Deeply immutable decoded QR result snapshot passed to evaluators."""

    model_config = ConfigDict(extra="forbid", frozen=True, arbitrary_types_allowed=True)

    qr_id: UUID
    investigation_id: UUID
    source_evidence_id: UUID | None = None
    payload: str
    payload_type: QrPayloadType
    decode_status: QrDecodeStatus
    bounding_box: FrozenBoundingBoxInput | None = None
    decoder_name: str
    decoder_version: str
    decoded_at: datetime
    metadata: MappingProxyType[str, MetadataValue] = Field(
        default_factory=lambda: MappingProxyType({})
    )
    errors: tuple[FrozenQrErrorInput, ...] = Field(default_factory=tuple)

    @field_validator("metadata", mode="before")
    @classmethod
    def _freeze_metadata(cls, value: Any) -> MappingProxyType[str, MetadataValue]:
        if isinstance(value, MappingProxyType):
            return MappingProxyType(dict(value))
        return MappingProxyType(dict(value or {}))

    @field_serializer("metadata")
    def _serialize_metadata(
        self, value: MappingProxyType[str, MetadataValue]
    ) -> dict[str, MetadataValue]:
        return dict(value)


class FrozenQrBatchInput(BaseModel):
    """Deeply immutable QR batch snapshot passed to evaluators."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    investigation_id: UUID
    source_evidence_id: UUID | None = None
    decode_status: QrDecodeStatus
    results: tuple[FrozenQrResultInput, ...] = Field(default_factory=tuple)
    errors: tuple[FrozenQrErrorInput, ...] = Field(default_factory=tuple)
    decoder_name: str
    decoder_version: str
    decoded_at: datetime


class FrozenOcrSegmentInput(BaseModel):
    """Deeply immutable OCR segment snapshot passed to evaluators."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    text: str
    confidence: float
    bounding_box: FrozenBoundingBoxInput


class FrozenOcrResultInput(BaseModel):
    """Deeply immutable OCR extraction result snapshot passed to evaluators."""

    model_config = ConfigDict(extra="forbid", frozen=True, arbitrary_types_allowed=True)

    ocr_id: UUID
    investigation_id: UUID
    source_evidence_id: UUID | None = None
    source_url: str | None = None
    extraction_status: OcrStatus
    extracted_text: str = ""
    text_segments: tuple[FrozenOcrSegmentInput, ...] = Field(default_factory=tuple)
    average_confidence: float | None = None
    language: str = "eng"
    engine_name: str = "tesseract"
    engine_version: str | None = None
    processing_metadata: MappingProxyType[str, MetadataValue] = Field(
        default_factory=lambda: MappingProxyType({})
    )
    extracted_at: datetime
    errors: tuple[FrozenOcrErrorInput, ...] = Field(default_factory=tuple)

    @field_validator("processing_metadata", mode="before")
    @classmethod
    def _freeze_metadata(cls, value: Any) -> MappingProxyType[str, MetadataValue]:
        if isinstance(value, MappingProxyType):
            return MappingProxyType(dict(value))
        return MappingProxyType(dict(value or {}))

    @field_serializer("processing_metadata")
    def _serialize_metadata(
        self, value: MappingProxyType[str, MetadataValue]
    ) -> dict[str, MetadataValue]:
        return dict(value)


class FrozenVisualResultInput(BaseModel):
    """Deeply immutable B2.3 visual result snapshot passed to evaluators."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    investigation_id: UUID
    source_evidence_id: UUID | None = None
    source_evidence_sha256: str | None = None
    source_url: str | None = None
    overall_status: VisualPaymentStatus
    qr_status: VisualPaymentStatus
    ocr_status: VisualPaymentStatus
    qr_result: FrozenQrBatchInput | None = None
    ocr_result: FrozenOcrResultInput | None = None
    payment_result: FrozenPaymentResultInput | None = None
    indicators: tuple[FrozenIndicatorInput, ...] = Field(default_factory=tuple)
    duplicates_merged: int = 0
    source_verification: FrozenVerificationReportInput | None = None
    errors: tuple[str, ...] = Field(default_factory=tuple)
    limitations: tuple[str, ...] = Field(default_factory=tuple)
    processed_at: datetime


def _freeze_verification(report: VerificationReport | None) -> FrozenVerificationReportInput | None:
    if report is None:
        return None
    return FrozenVerificationReportInput(**report.model_dump())


def freeze_slot(slot: PaymentFlagSlot | FrozenSlotInput) -> FrozenSlotInput:
    """Create a deeply immutable snapshot of a PaymentFlagSlot."""
    if isinstance(slot, FrozenSlotInput):
        return slot
    return FrozenSlotInput(
        **{
            **slot.model_dump(exclude={"evidence_requirements", "related_indicator_types"}),
            "evidence_requirements": tuple(slot.evidence_requirements),
            "related_indicator_types": tuple(slot.related_indicator_types),
        }
    )


def freeze_indicator(ind: ExtractedPaymentIndicator | FrozenIndicatorInput) -> FrozenIndicatorInput:
    """Create a deeply immutable snapshot of an ExtractedPaymentIndicator."""
    if isinstance(ind, FrozenIndicatorInput):
        return ind
    return FrozenIndicatorInput(
        indicator_id=ind.indicator_id,
        indicator_type=ind.indicator_type,
        original_value=ind.original_value,
        normalized_value=ind.normalized_value,
        source_type=ind.source_type,
        source_types_seen=tuple(ind.source_types_seen),
        source_url=ind.source_url,
        evidence_ids=tuple(ind.evidence_ids),
        context=ind.context,
        extraction_method=ind.extraction_method,
        confidence=ind.confidence,
        first_observed_at=ind.first_observed_at,
        metadata=MappingProxyType(dict(ind.metadata)),
    )


def freeze_payment_result(
    result: PaymentExtractionResult | FrozenPaymentResultInput | None,
) -> FrozenPaymentResultInput | None:
    """Create a deeply immutable snapshot of a PaymentExtractionResult."""
    if result is None or isinstance(result, FrozenPaymentResultInput):
        return result
    summary = result.extraction_summary
    frozen_summary = FrozenPaymentSummaryInput(
        total_indicators=summary.total_indicators,
        counts_by_type=MappingProxyType(dict(summary.counts_by_type)),
        sources_inspected=tuple(summary.sources_inspected),
        sources_unavailable=tuple(summary.sources_unavailable),
        duplicates_merged=summary.duplicates_merged,
        evidence_artifact_id=summary.evidence_artifact_id,
        evidence_artifact_path=summary.evidence_artifact_path,
        evidence_artifact_sha256=summary.evidence_artifact_sha256,
        evidence_artifact_byte_size=summary.evidence_artifact_byte_size,
        signature_status=summary.signature_status,
        canonical_status_mapping=summary.canonical_status_mapping,
        official_red_flags_status=summary.official_red_flags_status,
    )
    return FrozenPaymentResultInput(
        investigation_id=result.investigation_id,
        extraction_status=result.extraction_status,
        indicators=tuple(freeze_indicator(i) for i in result.indicators),
        errors=tuple(FrozenPaymentErrorInput(**e.model_dump()) for e in result.errors),
        extraction_summary=frozen_summary,
        source_verification=_freeze_verification(result.source_verification),
        limitations=tuple(result.limitations),
        extracted_at=result.extracted_at,
    )


def _freeze_qr_batch(batch: QrBatchResult | None) -> FrozenQrBatchInput | None:
    if batch is None:
        return None
    return FrozenQrBatchInput(
        investigation_id=batch.investigation_id,
        source_evidence_id=batch.source_evidence_id,
        decode_status=batch.decode_status,
        results=tuple(
            FrozenQrResultInput(
                qr_id=r.qr_id,
                investigation_id=r.investigation_id,
                source_evidence_id=r.source_evidence_id,
                payload=r.payload,
                payload_type=r.payload_type,
                decode_status=r.decode_status,
                bounding_box=(
                    FrozenBoundingBoxInput(**r.bounding_box.model_dump())
                    if r.bounding_box is not None
                    else None
                ),
                decoder_name=r.decoder_name,
                decoder_version=r.decoder_version,
                decoded_at=r.decoded_at,
                metadata=MappingProxyType(dict(r.metadata)),
                errors=tuple(FrozenQrErrorInput(**e.model_dump()) for e in r.errors),
            )
            for r in batch.results
        ),
        errors=tuple(FrozenQrErrorInput(**e.model_dump()) for e in batch.errors),
        decoder_name=batch.decoder_name,
        decoder_version=batch.decoder_version,
        decoded_at=batch.decoded_at,
    )


def _freeze_ocr_result(ocr: OcrExtractionResult | None) -> FrozenOcrResultInput | None:
    if ocr is None:
        return None
    return FrozenOcrResultInput(
        ocr_id=ocr.ocr_id,
        investigation_id=ocr.investigation_id,
        source_evidence_id=ocr.source_evidence_id,
        source_url=ocr.source_url,
        extraction_status=ocr.extraction_status,
        extracted_text=ocr.extracted_text,
        text_segments=tuple(
            FrozenOcrSegmentInput(
                text=s.text,
                confidence=s.confidence,
                bounding_box=FrozenBoundingBoxInput(**s.bounding_box.model_dump()),
            )
            for s in ocr.text_segments
        ),
        average_confidence=ocr.average_confidence,
        language=ocr.language,
        engine_name=ocr.engine_name,
        engine_version=ocr.engine_version,
        processing_metadata=MappingProxyType(dict(ocr.processing_metadata)),
        extracted_at=ocr.extracted_at,
        errors=tuple(FrozenOcrErrorInput(**e.model_dump()) for e in ocr.errors),
    )


def freeze_visual_result(
    result: VisualPaymentResult | FrozenVisualResultInput | None,
) -> FrozenVisualResultInput | None:
    """Create a deeply immutable snapshot of a VisualPaymentResult."""
    if result is None or isinstance(result, FrozenVisualResultInput):
        return result
    return FrozenVisualResultInput(
        investigation_id=result.investigation_id,
        source_evidence_id=result.source_evidence_id,
        source_evidence_sha256=result.source_evidence_sha256,
        source_url=result.source_url,
        overall_status=result.overall_status,
        qr_status=result.qr_status,
        ocr_status=result.ocr_status,
        qr_result=_freeze_qr_batch(result.qr_result),
        ocr_result=_freeze_ocr_result(result.ocr_result),
        payment_result=freeze_payment_result(result.payment_result),
        indicators=tuple(freeze_indicator(i) for i in result.indicators),
        duplicates_merged=result.duplicates_merged,
        source_verification=_freeze_verification(result.source_verification),
        errors=tuple(result.errors),
        limitations=tuple(result.limitations),
        processed_at=result.processed_at,
    )


class PaymentFlagEvaluatorInput(BaseModel):
    """Deeply immutable read-only input snapshot passed to approved evaluators."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    investigation_id: UUID
    slot: FrozenSlotInput
    payment_result: FrozenPaymentResultInput | None = None
    visual_result: FrozenVisualResultInput | None = None
    indicators: tuple[FrozenIndicatorInput, ...] = Field(default_factory=tuple)
    available_evidence_ids: tuple[UUID, ...] = Field(default_factory=tuple)

    @field_validator("slot", mode="before")
    @classmethod
    def _coerce_slot(cls, value: Any) -> Any:
        if isinstance(value, PaymentFlagSlot):
            return freeze_slot(value)
        return value

    @field_validator("payment_result", mode="before")
    @classmethod
    def _coerce_payment_result(cls, value: Any) -> Any:
        if isinstance(value, PaymentExtractionResult):
            return freeze_payment_result(value)
        return value

    @field_validator("visual_result", mode="before")
    @classmethod
    def _coerce_visual_result(cls, value: Any) -> Any:
        if isinstance(value, VisualPaymentResult):
            return freeze_visual_result(value)
        return value

    @field_validator("indicators", mode="before")
    @classmethod
    def _coerce_indicators(cls, value: Any) -> Any:
        if value is None:
            return ()
        return tuple(
            freeze_indicator(item) if isinstance(item, ExtractedPaymentIndicator) else item
            for item in value
        )


class PaymentFlagEvaluatorOutput(BaseModel):
    """Structured result returned by an approved deterministic evaluator."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    status: FlagAssessmentStatus
    reason: str = Field(min_length=1, max_length=128)
    explanation: str = Field(default="", max_length=1024)
    related_indicator_ids: list[UUID] = Field(default_factory=list, max_length=100)
    evidence_ids: list[UUID] = Field(default_factory=list, max_length=100)
    source_types: list[str] = Field(default_factory=list, max_length=16)
    verification_required: bool = False


class PaymentFlagEvaluator(Protocol):
    """Interface for future approved deterministic payment red-flag evaluators."""

    def evaluate(self, data: PaymentFlagEvaluatorInput) -> PaymentFlagEvaluatorOutput:
        """Evaluate one slot read-only without network, shell, or storage mutations."""
        ...


def compute_slot_config_hash(entry: SlotConfigEntry) -> str:
    """Compute SHA-256 of canonical JSON config for integrity tracking (NOT authority proof)."""
    canonical = json.dumps(
        entry.model_dump(mode="json"),
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


def _default_empty_slots() -> dict[str, PaymentFlagSlot]:
    return {
        slot_id: PaymentFlagSlot(
            slot_id=slot_id,
            configuration_status=SlotConfigurationStatus.UNCONFIGURED,
            assessment_status=FlagAssessmentStatus.NOT_ASSESSABLE,
        )
        for slot_id in SLOT_IDS
    }


class PaymentFlagRegistry:
    """Maintains exactly 16 stable slots and an explicit allowlist of evaluators.

    No global mutable state; no dynamic Python imports; no eval/exec.
    """

    def __init__(
        self,
        *,
        evaluators: dict[str, PaymentFlagEvaluator] | None = None,
    ) -> None:
        self._evaluators: dict[str, PaymentFlagEvaluator] = dict(evaluators or {})
        self._slots: dict[str, PaymentFlagSlot] = _default_empty_slots()

    @property
    def registered_evaluator_keys(self) -> tuple[str, ...]:
        """Return sorted allowlisted evaluator keys."""
        return tuple(sorted(self._evaluators.keys()))

    def get_evaluator(self, key: str | None) -> PaymentFlagEvaluator | None:
        """Look up an explicitly allowlisted evaluator."""
        if not key:
            return None
        return self._evaluators.get(key)

    def get_slots(self) -> list[PaymentFlagSlot]:
        """Return all 16 slots in stable deterministic order."""
        return [self._slots[slot_id].model_copy(deep=True) for slot_id in SLOT_IDS]

    def load_config_json(
        self,
        raw_json: str,
        *,
        max_bytes: int = MAX_CONFIG_BYTES,
    ) -> None:
        """Validate and atomically replace slot configurations from a JSON string.

        If any validation check fails, the previous valid registry state is preserved.
        """
        raw_bytes = raw_json.encode("utf-8")
        if len(raw_bytes) > max_bytes:
            raise PaymentFlagConfigError(
                f"Configuration size ({len(raw_bytes)} bytes) exceeds max ({max_bytes} bytes)."
            )

        def _reject_non_finite(token: str) -> object:
            raise ValueError(f"Non-finite JSON constant rejected: {token}")

        try:
            parsed_data = json.loads(raw_json, parse_constant=_reject_non_finite)
        except (json.JSONDecodeError, ValueError) as exc:
            raise PaymentFlagConfigError(f"Malformed or non-finite JSON configuration: {exc}") from exc

        try:
            bundle = PaymentFlagConfigBundle.model_validate(parsed_data)
        except ValidationError as exc:
            raise PaymentFlagConfigError(f"Configuration schema validation failed: {exc}") from exc

        seen_slots: set[str] = set()
        seen_criteria: set[str] = set()
        next_slots = _default_empty_slots()

        for entry in bundle.slots:
            if entry.slot_id in seen_slots:
                raise PaymentFlagConfigError(f"Duplicate slot registration: {entry.slot_id}")
            seen_slots.add(entry.slot_id)

            if entry.official_criterion_id in seen_criteria:
                raise PaymentFlagConfigError(
                    f"Duplicate official_criterion_id: {entry.official_criterion_id}"
                )
            seen_criteria.add(entry.official_criterion_id)

            if entry.evaluator_key not in self._evaluators:
                raise PaymentFlagConfigError(
                    f"Unknown or unregistered evaluator_key: {entry.evaluator_key!r} "
                    f"for slot {entry.slot_id}"
                )

            cfg_status = (
                SlotConfigurationStatus.CONFIGURED
                if entry.enabled
                else SlotConfigurationStatus.DISABLED
            )
            next_slots[entry.slot_id] = PaymentFlagSlot(
                slot_id=entry.slot_id,
                configuration_status=cfg_status,
                assessment_status=FlagAssessmentStatus.NOT_ASSESSABLE,
                official_criterion_id=entry.official_criterion_id,
                criterion_name=entry.criterion_name,
                criterion_description=entry.criterion_description,
                category=entry.category,
                authority_reference=entry.authority_reference,
                specification_version=entry.specification_version,
                approval_reference=entry.approval_reference,
                approved_by=entry.approved_by,
                approved_at=entry.approved_at,
                evaluator_key=entry.evaluator_key,
                weight=entry.weight,
                severity=entry.severity,
                evidence_requirements=list(entry.evidence_requirements),
                related_indicator_types=list(entry.related_indicator_types),
                configuration_hash=compute_slot_config_hash(entry),
            )

        # Atomic swap only after every entry passes validation
        self._slots = next_slots

    def import_config_file(
        self,
        path: Any,
        *,
        max_bytes: int = MAX_CONFIG_BYTES,
        require_all_16_slots: bool = False,
        audit_logger: Any | None = None,
        investigation_id: UUID | None = None,
    ) -> dict[str, object]:
        """Safely import a payment red-flag JSON bundle from disk without partial updates.

        Rejects symlinks, non-files, oversized files, invalid UTF-8, invalid approval metadata,
        non-finite weights, and unknown evaluators. Optionally logs rejected imports when an
        AuditLogger and investigation_id are supplied.
        """
        from pathlib import Path

        from backend.evidence.models import AuditAction

        target = Path(path)

        def _audit_reject(reason: str) -> None:
            if audit_logger is not None and investigation_id is not None:
                try:
                    audit_logger.record_event(
                        investigation_id=investigation_id,
                        action=AuditAction.EVIDENCE_ACCESS_FAILED,
                        actor="payment_flag_registry",
                        details={"reason": reason[:256], "source": "payment_flag_config_import"},
                    )
                except Exception:
                    pass

        if target.is_symlink() or not target.is_file():
            msg = f"Configuration path missing or unsafe symlink: {target}"
            _audit_reject(msg)
            raise PaymentFlagConfigError(msg)
        try:
            raw_bytes = target.read_bytes()
        except OSError as exc:
            msg = f"Failed to read configuration file {target}: {exc}"
            _audit_reject(msg)
            raise PaymentFlagConfigError(msg) from exc
        if len(raw_bytes) > max_bytes:
            msg = f"Configuration file size ({len(raw_bytes)} bytes) exceeds max ({max_bytes} bytes)."
            _audit_reject(msg)
            raise PaymentFlagConfigError(msg)
        try:
            raw_text = raw_bytes.decode("utf-8")
        except UnicodeDecodeError as exc:
            msg = f"Configuration file must be valid UTF-8: {exc}"
            _audit_reject(msg)
            raise PaymentFlagConfigError(msg) from exc

        prev_slots = self._slots
        try:
            self.load_config_json(raw_text, max_bytes=max_bytes)
        except PaymentFlagConfigError as exc:
            self._slots = prev_slots
            _audit_reject(str(exc))
            raise

        report = self.readiness_report()
        if require_all_16_slots and not report["all_16_slots_configured"]:
            self._slots = prev_slots
            msg = (
                f"INCOMPLETE_16_SLOT_CONFIGURATION: {report['unconfigured_count']} "
                "slot(s) remain UNCONFIGURED."
            )
            _audit_reject(msg)
            raise PaymentFlagConfigError(msg)
        return report

    def readiness_report(self) -> dict[str, object]:
        """Report 16-slot configuration completeness without fabricating missing criteria."""
        slots = self.get_slots()
        configured = [
            s.slot_id for s in slots if s.configuration_status == SlotConfigurationStatus.CONFIGURED
        ]
        disabled = [
            s.slot_id for s in slots if s.configuration_status == SlotConfigurationStatus.DISABLED
        ]
        unconfigured = [
            s.slot_id for s in slots if s.configuration_status == SlotConfigurationStatus.UNCONFIGURED
        ]
        invalid = [
            s.slot_id
            for s in slots
            if s.configuration_status == SlotConfigurationStatus.INVALID_CONFIGURATION
        ]
        all_16_ready = len(configured) + len(disabled) == len(SLOT_IDS) and not invalid
        return {
            "total_slots": len(SLOT_IDS),
            "configured_count": len(configured),
            "disabled_count": len(disabled),
            "unconfigured_count": len(unconfigured),
            "invalid_count": len(invalid),
            "configured_slots": configured,
            "disabled_slots": disabled,
            "unconfigured_slots": unconfigured,
            "invalid_slots": invalid,
            "all_16_slots_configured": all_16_ready,
            "official_rules_status": "READY" if all_16_ready else "TBD_NOT_FULLY_CONFIGURED",
        }


def validate_configuration_bundle_json(
    raw_json: str,
    *,
    evaluators: dict[str, PaymentFlagEvaluator] | None = None,
    require_all_16_slots: bool = False,
) -> tuple[bool, list[str], dict[str, object]]:
    """Standalone validator confirming syntax, approval metadata, allowlist, and 16-slot coverage."""
    registry = PaymentFlagRegistry(evaluators=evaluators)
    try:
        registry.load_config_json(raw_json)
    except PaymentFlagConfigError as exc:
        return False, [str(exc)], registry.readiness_report()

    report = registry.readiness_report()
    issues: list[str] = []
    if require_all_16_slots and not report["all_16_slots_configured"]:
        issues.append(
            f"INCOMPLETE_16_SLOT_CONFIGURATION: {report['unconfigured_count']} slot(s) remain UNCONFIGURED."
        )
    return len(issues) == 0, issues, report
