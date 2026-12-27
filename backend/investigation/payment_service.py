"""Orchestration service for Phase B2.2 deterministic payment indicator extraction.

Consumes existing B1 InvestigationResult objects and integrates with B2.1
EvidenceStore, AuditLogger, and verify_evidence_record() without modifying B1.
"""

from __future__ import annotations

import json
from pathlib import Path
from uuid import UUID

from backend.evidence import (
    ArtifactType,
    AuditAction,
    AuditLogger,
    EvidenceConflictError,
    EvidenceProvenance,
    EvidenceRecord,
    EvidenceSecurityError,
    EvidenceSizeError,
    EvidenceStorageError,
    EvidenceStore,
    VerificationStatus,
    verify_and_read_evidence,
)
from backend.investigation.models import InvestigationResult
from backend.investigation.payment_extractor import extract_payment_indicators
from backend.investigation.payment_models import (
    ExtractionStatus,
    PaymentExtractionError,
    PaymentExtractionResult,
    PaymentExtractionSummary,
    StructuredOcrInput,
    utc_now,
)


def map_to_canonical_status(status: ExtractionStatus) -> str:
    """Documented mapping from internal ExtractionStatus to 05_API_CONTRACT.md status."""
    if status == ExtractionStatus.COMPLETED:
        return "COMPLETED"
    if status == ExtractionStatus.PARTIAL:
        return "COMPLETED_PARTIAL"
    if status == ExtractionStatus.NOT_RUN:
        return "PENDING"
    return "FAILED"


class PaymentExtractionService:
    """Runs deterministic payment extraction over B1 investigation outputs."""

    def __init__(
        self,
        *,
        evidence_store: EvidenceStore | None = None,
        audit_logger: AuditLogger | None = None,
    ) -> None:
        self._store = evidence_store
        self._audit = audit_logger

    @property
    def evidence_root(self) -> Path | None:
        """Return configured EvidenceStore root if present."""
        return self._store.root if self._store is not None else None

    def persist_result(
        self,
        result: PaymentExtractionResult,
        *,
        source_url: str | None = None,
        notes: str = "Structured deterministic payment analysis artifact.",
    ) -> PaymentExtractionResult:
        """Persist a PaymentExtractionResult JSON artifact as PAYMENT_ANALYSIS_JSON."""
        if self._store is None:
            return result.model_copy(
                update={
                    "errors": [
                        *result.errors,
                        PaymentExtractionError(
                            code="EVIDENCE_PERSIST_FAILED",
                            message="Cannot persist payment analysis artifact without EvidenceStore.",
                            source="payment_service",
                        ),
                    ]
                }
            )

        summary = result.extraction_summary
        status = result.extraction_status
        combined_errors = list(result.errors)

        payload_bytes = json.dumps(
            result.model_dump(mode="json"),
            sort_keys=True,
            indent=2,
        ).encode("utf-8")
        try:
            record = self._store.store_bytes(
                investigation_id=result.investigation_id,
                artifact_type=ArtifactType.PAYMENT_ANALYSIS_JSON,
                content=payload_bytes,
                extension="json",
                mime_type="application/json",
                provenance=EvidenceProvenance(
                    collection_method="deterministic_payment_extraction",
                    source_url=source_url,
                    collector="backend.investigation.payment_service",
                    notes=notes,
                ),
            )
            if self._audit is not None:
                self._audit.record_event(
                    investigation_id=result.investigation_id,
                    evidence_id=record.evidence_id,
                    action=AuditAction.EVIDENCE_CREATED,
                    actor="payment_service",
                    details={
                        "artifact_type": record.artifact_type.value,
                        "sha256_hash": record.sha256_hash,
                        "total_indicators": summary.total_indicators,
                    },
                )
            summary = summary.model_copy(
                update={
                    "evidence_artifact_id": record.evidence_id,
                    "evidence_artifact_path": record.storage_path,
                    "evidence_artifact_sha256": record.sha256_hash,
                    "evidence_artifact_byte_size": record.byte_size,
                    "signature_status": "NOT_CONFIGURED",
                }
            )
        except (
            EvidenceSecurityError,
            EvidenceConflictError,
            EvidenceSizeError,
            EvidenceStorageError,
        ) as exc:
            combined_errors.append(
                PaymentExtractionError(
                    code="EVIDENCE_PERSIST_FAILED",
                    message=f"Failed to persist extraction artifact: {exc}",
                    source="evidence_store",
                )
            )
            if status == ExtractionStatus.COMPLETED:
                status = ExtractionStatus.PARTIAL
            summary = summary.model_copy(
                update={"canonical_status_mapping": map_to_canonical_status(status)}
            )

        return result.model_copy(
            update={
                "extraction_status": status,
                "errors": combined_errors,
                "extraction_summary": summary,
            }
        )

    def extract_from_investigation(
        self,
        result: InvestigationResult,
        *,
        enabled: bool = True,
        ocr_inputs: list[StructuredOcrInput] | None = None,
        persist_artifact: bool = False,
        verify_source_evidence: bool = False,
        preverified_html_bytes: bytes | None = None,
    ) -> PaymentExtractionResult:
        """Extract payment indicators from an existing B1 InvestigationResult."""
        investigation_id: UUID = result.investigation_id

        if not enabled:
            return PaymentExtractionResult(
                investigation_id=investigation_id,
                extraction_status=ExtractionStatus.NOT_RUN,
                extraction_summary=PaymentExtractionSummary(
                    canonical_status_mapping=map_to_canonical_status(ExtractionStatus.NOT_RUN),
                ),
                limitations=["Payment indicator extraction was not requested (enabled=False)."],
                extracted_at=utc_now(),
            )

        if result.website is None:
            return PaymentExtractionResult(
                investigation_id=investigation_id,
                extraction_status=ExtractionStatus.FAILED,
                errors=[
                    PaymentExtractionError(
                        code="NO_WEBSITE_SNAPSHOT",
                        message="InvestigationResult contains no website snapshot to inspect.",
                        source="investigation_result",
                    )
                ],
                extraction_summary=PaymentExtractionSummary(
                    canonical_status_mapping=map_to_canonical_status(ExtractionStatus.FAILED),
                ),
                extracted_at=utc_now(),
            )

        source_url = result.website.final_url or result.website.requested_url
        html_ev_ids = [
            ev.evidence_id for ev in result.evidence if ev.artifact_type == "html_snapshot"
        ]
        all_ev_ids = [ev.evidence_id for ev in result.evidence]

        pre_errors: list[PaymentExtractionError] = []
        html_content: str | None = None
        html_verification = None

        if preverified_html_bytes is not None:
            html_content = preverified_html_bytes.decode("utf-8", errors="replace")
        elif result.website.html_snapshot_path and self._store is not None:
            html_ev_meta = next(
                (ev for ev in result.evidence if ev.artifact_type == "html_snapshot"),
                None,
            )
            if verify_source_evidence and html_ev_meta is not None:
                rec = EvidenceRecord(
                    evidence_id=html_ev_meta.evidence_id,
                    investigation_id=investigation_id,
                    artifact_type=ArtifactType.HTML_SNAPSHOT,
                    storage_path=html_ev_meta.storage_path,
                    mime_type="text/html",
                    byte_size=html_ev_meta.byte_size,
                    sha256_hash=html_ev_meta.sha256_hash,
                    created_at=html_ev_meta.collected_at,
                    provenance=EvidenceProvenance(
                        collection_method=html_ev_meta.collection_method,
                        source_url=source_url,
                    ),
                )
                # Single-read bounded O_NOFOLLOW verification avoids verify-then-reopen TOCTOU.
                ver, html_bytes = verify_and_read_evidence(self._store, rec, audit_logger=self._audit)
                html_verification = ver
                if ver.status == VerificationStatus.VERIFIED and html_bytes is not None:
                    html_content = html_bytes.decode("utf-8", errors="replace")
                else:
                    pre_errors.append(
                        PaymentExtractionError(
                            code=f"SOURCE_EVIDENCE_{ver.status.value}",
                            message=(
                                f"HTML snapshot verification returned {ver.status.value} "
                                f"({ver.reason})."
                            ),
                            source="evidence_verifier",
                            evidence_id=html_ev_meta.evidence_id,
                        )
                    )
            else:
                try:
                    html_bytes = self._store.read_bytes_safe(result.website.html_snapshot_path)
                    html_content = html_bytes.decode("utf-8", errors="replace")
                except FileNotFoundError:
                    pre_errors.append(
                        PaymentExtractionError(
                            code="HTML_SNAPSHOT_MISSING",
                            message="Referenced HTML snapshot file is missing from EvidenceStore.",
                            source="evidence_store",
                        )
                    )
                except (EvidenceSecurityError, EvidenceSizeError, OSError) as exc:
                    pre_errors.append(
                        PaymentExtractionError(
                            code="HTML_SNAPSHOT_UNREADABLE",
                            message=f"Could not read HTML snapshot: {exc}",
                            source="evidence_store",
                        )
                    )
        elif result.website.html_snapshot_path and self._store is None:
            pre_errors.append(
                PaymentExtractionError(
                    code="EVIDENCE_STORE_NOT_CONFIGURED",
                    message="HTML snapshot path exists but no EvidenceStore was provided.",
                    source="payment_service",
                )
            )

        extraction = extract_payment_indicators(
            investigation_id=investigation_id,
            source_url=source_url,
            visible_text=result.website.visible_text,
            html_content=html_content,
            forms=result.website.forms,
            ocr_inputs=ocr_inputs,
            evidence_ids=all_ev_ids,
            html_evidence_ids=html_ev_ids or all_ev_ids,
        )

        combined_errors = [*pre_errors, *extraction.errors]
        status = extraction.extraction_status
        if pre_errors and status == ExtractionStatus.COMPLETED:
            status = ExtractionStatus.PARTIAL

        summary = extraction.extraction_summary.model_copy(
            update={"canonical_status_mapping": map_to_canonical_status(status)}
        )

        assembled = extraction.model_copy(
            update={
                "extraction_status": status,
                "errors": combined_errors,
                "extraction_summary": summary,
                "source_verification": html_verification,
            }
        )
        if persist_artifact and self._store is not None:
            return self.persist_result(
                assembled,
                source_url=source_url,
                notes="Structured B2.2 extracted indicators artifact.",
            )
        return assembled
