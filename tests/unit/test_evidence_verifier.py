"""Unit tests for backend/evidence/verifier.py (Phase B2.1)."""

from __future__ import annotations

from pathlib import Path
from uuid import uuid4

from backend.evidence.manifest import AuditLogger
from backend.evidence.models import (
    ArtifactType,
    AuditAction,
    EvidenceProvenance,
    VerificationStatus,
)
from backend.evidence.store import EvidenceStore
from backend.evidence.verifier import verify_evidence_record


def _prov() -> EvidenceProvenance:
    return EvidenceProvenance(collection_method="unit_test", source_url="https://example.test/")


def test_verifier_passes_on_unmodified_artifact(tmp_path: Path) -> None:
    store = EvidenceStore(evidence_root=tmp_path)
    audit = AuditLogger(store)
    inv_id = uuid4()
    rec = store.store_bytes(
        investigation_id=inv_id,
        artifact_type=ArtifactType.HTML_SNAPSHOT,
        content=b"<html>verified</html>",
        extension="html",
        mime_type="text/html",
        provenance=_prov(),
    )

    report = verify_evidence_record(store, rec, audit_logger=audit)

    assert report.status == VerificationStatus.VERIFIED
    assert report.actual_sha256 == rec.sha256_hash
    assert report.reason is None

    events = audit.read_events(inv_id)
    assert any(e.action == AuditAction.EVIDENCE_VERIFIED for e in events)


def test_verifier_detects_tampering_without_modifying_file(tmp_path: Path) -> None:
    store = EvidenceStore(evidence_root=tmp_path)
    audit = AuditLogger(store)
    inv_id = uuid4()
    rec = store.store_bytes(
        investigation_id=inv_id,
        artifact_type=ArtifactType.SCREENSHOT,
        content=b"original-bytes",
        extension="png",
        mime_type="image/png",
        provenance=_prov(),
    )

    disk_path = store.resolve_artifact_path(rec.storage_path)
    disk_path.write_bytes(b"tampered-bytes")

    report = verify_evidence_record(store, rec, audit_logger=audit)

    assert report.status == VerificationStatus.CORRUPTED
    assert report.reason == "SHA256_MISMATCH"
    assert report.actual_sha256 != rec.sha256_hash
    assert disk_path.read_bytes() == b"tampered-bytes"

    events = audit.read_events(inv_id)
    assert any(e.action == AuditAction.EVIDENCE_CORRUPTED for e in events)


def test_verifier_marks_missing_file_unverified(tmp_path: Path) -> None:
    store = EvidenceStore(evidence_root=tmp_path)
    audit = AuditLogger(store)
    inv_id = uuid4()
    rec = store.store_bytes(
        investigation_id=inv_id,
        artifact_type=ArtifactType.HTML_SNAPSHOT,
        content=b"<html>ephemeral</html>",
        extension="html",
        mime_type="text/html",
        provenance=_prov(),
    )

    disk_path = store.resolve_artifact_path(rec.storage_path)
    disk_path.unlink()

    report = verify_evidence_record(store, rec, audit_logger=audit)

    assert report.status == VerificationStatus.UNVERIFIED
    assert report.actual_sha256 is None
    assert report.reason == "FILE_MISSING"

    events = audit.read_events(inv_id)
    assert any(e.action == AuditAction.EVIDENCE_ACCESS_FAILED for e in events)


def test_verifier_rejects_unsafe_record_path(tmp_path: Path) -> None:
    store = EvidenceStore(evidence_root=tmp_path)
    inv_id = uuid4()
    rec = store.store_bytes(
        investigation_id=inv_id,
        artifact_type=ArtifactType.HTML_SNAPSHOT,
        content=b"<html>ok</html>",
        extension="html",
        mime_type="text/html",
        provenance=_prov(),
    )
    tampered_rec = rec.model_copy(update={"storage_path": "../outside.html"})

    report = verify_evidence_record(store, tampered_rec)
    assert report.status == VerificationStatus.UNVERIFIED
    assert report.reason is not None and report.reason.startswith("UNSAFE_PATH")


def test_verify_and_read_evidence_returns_bytes_only_when_verified(tmp_path: Path) -> None:
    from backend.evidence.verifier import verify_and_read_evidence

    store = EvidenceStore(evidence_root=tmp_path)
    inv_id = uuid4()
    payload = b"<html>single-read-bytes</html>"
    rec = store.store_bytes(
        investigation_id=inv_id,
        artifact_type=ArtifactType.HTML_SNAPSHOT,
        content=payload,
        extension="html",
        mime_type="text/html",
        provenance=_prov(),
    )

    rep_ok, content_ok = verify_and_read_evidence(store, rec)
    assert rep_ok.status == VerificationStatus.VERIFIED
    assert content_ok == payload

    rep_big, content_big = verify_and_read_evidence(store, rec, max_bytes=4)
    assert rep_big.status == VerificationStatus.UNVERIFIED
    assert rep_big.reason is not None and rep_big.reason.startswith("ARTIFACT_TOO_LARGE")
    assert content_big is None

    store.resolve_artifact_path(rec.storage_path).write_bytes(b"TAMPERED")
    rep_bad, content_bad = verify_and_read_evidence(store, rec)
    assert rep_bad.status == VerificationStatus.CORRUPTED
    assert content_bad is None
