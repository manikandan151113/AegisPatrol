"""Independent read-only SHA-256 verification for stored evidence artifacts."""

from __future__ import annotations

import hashlib
from typing import TYPE_CHECKING

from backend.evidence.models import (
    AuditAction,
    EvidenceRecord,
    VerificationReport,
    VerificationStatus,
    utc_now,
)
from backend.evidence.store import EvidenceSecurityError, EvidenceSizeError, EvidenceStore

if TYPE_CHECKING:
    from backend.evidence.manifest import AuditLogger


def verify_and_read_evidence(
    store: EvidenceStore,
    record: EvidenceRecord,
    *,
    audit_logger: AuditLogger | None = None,
    max_bytes: int | None = None,
) -> tuple[VerificationReport, bytes | None]:
    """Read an artifact once under O_NOFOLLOW/bounds and verify its SHA-256 digest.

    Returns (report, verified_bytes). Verified bytes are returned ONLY when status
    is VerificationStatus.VERIFIED, eliminating verify-then-reopen TOCTOU windows.
    """
    try:
        content = store.read_bytes_safe(record.storage_path, max_bytes=max_bytes)
    except EvidenceSecurityError as exc:
        if audit_logger is not None:
            audit_logger.record_event(
                investigation_id=record.investigation_id,
                evidence_id=record.evidence_id,
                action=AuditAction.EVIDENCE_ACCESS_FAILED,
                details={"reason": f"UNSAFE_PATH: {exc}"},
            )
        return (
            VerificationReport(
                evidence_id=record.evidence_id,
                investigation_id=record.investigation_id,
                storage_path=record.storage_path,
                expected_sha256=record.sha256_hash,
                actual_sha256=None,
                status=VerificationStatus.UNVERIFIED,
                reason=f"UNSAFE_PATH: {exc}",
                verified_at=utc_now(),
            ),
            None,
        )
    except FileNotFoundError:
        if audit_logger is not None:
            audit_logger.record_event(
                investigation_id=record.investigation_id,
                evidence_id=record.evidence_id,
                action=AuditAction.EVIDENCE_ACCESS_FAILED,
                details={"reason": "FILE_MISSING"},
            )
        return (
            VerificationReport(
                evidence_id=record.evidence_id,
                investigation_id=record.investigation_id,
                storage_path=record.storage_path,
                expected_sha256=record.sha256_hash,
                actual_sha256=None,
                status=VerificationStatus.UNVERIFIED,
                reason="FILE_MISSING",
                verified_at=utc_now(),
            ),
            None,
        )
    except EvidenceSizeError as exc:
        if audit_logger is not None:
            audit_logger.record_event(
                investigation_id=record.investigation_id,
                evidence_id=record.evidence_id,
                action=AuditAction.EVIDENCE_ACCESS_FAILED,
                details={"reason": f"ARTIFACT_TOO_LARGE: {exc}"},
            )
        return (
            VerificationReport(
                evidence_id=record.evidence_id,
                investigation_id=record.investigation_id,
                storage_path=record.storage_path,
                expected_sha256=record.sha256_hash,
                actual_sha256=None,
                status=VerificationStatus.UNVERIFIED,
                reason=f"ARTIFACT_TOO_LARGE: {exc}",
                verified_at=utc_now(),
            ),
            None,
        )
    except OSError as exc:
        if audit_logger is not None:
            audit_logger.record_event(
                investigation_id=record.investigation_id,
                evidence_id=record.evidence_id,
                action=AuditAction.EVIDENCE_ACCESS_FAILED,
                details={"reason": f"FILE_UNREADABLE: {exc}"},
            )
        return (
            VerificationReport(
                evidence_id=record.evidence_id,
                investigation_id=record.investigation_id,
                storage_path=record.storage_path,
                expected_sha256=record.sha256_hash,
                actual_sha256=None,
                status=VerificationStatus.UNVERIFIED,
                reason=f"FILE_UNREADABLE: {exc}",
                verified_at=utc_now(),
            ),
            None,
        )

    actual_sha256 = hashlib.sha256(content).hexdigest()
    if actual_sha256 != record.sha256_hash:
        if audit_logger is not None:
            audit_logger.record_event(
                investigation_id=record.investigation_id,
                evidence_id=record.evidence_id,
                action=AuditAction.EVIDENCE_CORRUPTED,
                details={
                    "expected_sha256": record.sha256_hash,
                    "actual_sha256": actual_sha256,
                },
            )
        return (
            VerificationReport(
                evidence_id=record.evidence_id,
                investigation_id=record.investigation_id,
                storage_path=record.storage_path,
                expected_sha256=record.sha256_hash,
                actual_sha256=actual_sha256,
                status=VerificationStatus.CORRUPTED,
                reason="SHA256_MISMATCH",
                verified_at=utc_now(),
            ),
            None,
        )

    if audit_logger is not None:
        audit_logger.record_event(
            investigation_id=record.investigation_id,
            evidence_id=record.evidence_id,
            action=AuditAction.EVIDENCE_VERIFIED,
            details={"sha256_hash": actual_sha256},
        )
    return (
        VerificationReport(
            evidence_id=record.evidence_id,
            investigation_id=record.investigation_id,
            storage_path=record.storage_path,
            expected_sha256=record.sha256_hash,
            actual_sha256=actual_sha256,
            status=VerificationStatus.VERIFIED,
            reason=None,
            verified_at=utc_now(),
        ),
        content,
    )


def verify_evidence_record(
    store: EvidenceStore,
    record: EvidenceRecord,
    *,
    audit_logger: AuditLogger | None = None,
) -> VerificationReport:
    """Independently read an artifact from disk and verify its SHA-256 digest."""
    report, _ = verify_and_read_evidence(store, record, audit_logger=audit_logger)
    return report
