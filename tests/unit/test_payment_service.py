"""Unit and EvidenceStore integration tests for backend/investigation/payment_service.py."""

from __future__ import annotations

import hashlib
from pathlib import Path
from uuid import uuid4

from backend.evidence import ArtifactType, AuditAction, AuditLogger, EvidenceProvenance, EvidenceStore
from backend.investigation.models import (
    CollectionStatus,
    EvidenceMetadata,
    InvestigationResult,
    WebsiteSnapshot,
)
from backend.investigation.payment_models import ExtractionStatus, IndicatorType
from backend.investigation.payment_service import PaymentExtractionService, map_to_canonical_status


def _make_investigation_with_html(
    store: EvidenceStore, html_bytes: bytes, visible_text: str = ""
) -> InvestigationResult:
    inv_id = uuid4()
    rec = store.store_bytes(
        investigation_id=inv_id,
        artifact_type=ArtifactType.HTML_SNAPSHOT,
        content=html_bytes,
        extension="html",
        mime_type="text/html; charset=utf-8",
        provenance=EvidenceProvenance(
            collection_method="headless_render_readonly",
            source_url="https://shop.example.test/pay",
        ),
    )
    return InvestigationResult(
        investigation_id=inv_id,
        indicator_id=uuid4(),
        requested_url="https://shop.example.test/pay",
        collection_status=CollectionStatus.COMPLETED,
        website=WebsiteSnapshot(
            requested_url="https://shop.example.test/pay",
            final_url="https://shop.example.test/pay",
            http_status=200,
            visible_text=visible_text,
            html_snapshot_path=rec.storage_path,
            html_sha256=rec.sha256_hash,
        ),
        evidence=[
            EvidenceMetadata(
                evidence_id=rec.evidence_id,
                investigation_id=inv_id,
                artifact_type="html_snapshot",
                storage_path=rec.storage_path,
                sha256_hash=rec.sha256_hash,
                byte_size=rec.byte_size,
                collected_at=rec.created_at,
                collection_method="headless_render_readonly",
                verification_status="VERIFIED",
            )
        ],
    )


def test_service_extracts_and_persists_verified_artifact(tmp_path: Path) -> None:
    store = EvidenceStore(evidence_root=tmp_path)
    audit = AuditLogger(store)
    inv = _make_investigation_with_html(
        store,
        b"<html><body><p>Pay via UPI: demo@upi</p><a href='/checkout'>Pay</a></body></html>",
        visible_text="Pay via UPI: demo@upi",
    )

    svc = PaymentExtractionService(evidence_store=store, audit_logger=audit)
    res = svc.extract_from_investigation(
        inv,
        persist_artifact=True,
        verify_source_evidence=True,
    )

    assert res.extraction_status == ExtractionStatus.COMPLETED
    assert any(i.indicator_type == IndicatorType.UPI_ID and i.normalized_value == "demo@upi" for i in res.indicators)

    summary = res.extraction_summary
    assert summary.evidence_artifact_id is not None
    assert summary.evidence_artifact_path is not None
    assert summary.evidence_artifact_sha256 is not None
    assert summary.signature_status == "NOT_CONFIGURED"

    artifact_file = store.resolve_artifact_path(summary.evidence_artifact_path)
    assert hashlib.sha256(artifact_file.read_bytes()).hexdigest() == summary.evidence_artifact_sha256

    events = audit.read_events(inv.investigation_id)
    assert any(e.action == AuditAction.EVIDENCE_VERIFIED for e in events)
    assert any(e.action == AuditAction.EVIDENCE_CREATED for e in events)


def test_service_detects_corrupted_source_evidence(tmp_path: Path) -> None:
    store = EvidenceStore(evidence_root=tmp_path)
    inv = _make_investigation_with_html(
        store,
        b"<html><body>Pay demo@upi</body></html>",
        visible_text="Clean text without UPI",
    )
    assert inv.website is not None and inv.website.html_snapshot_path is not None
    disk_path = store.resolve_artifact_path(inv.website.html_snapshot_path)
    disk_path.write_bytes(b"<html><body>TAMPERED evil@okaxis</body></html>")

    svc = PaymentExtractionService(evidence_store=store)
    res = svc.extract_from_investigation(inv, verify_source_evidence=True)

    assert res.extraction_status == ExtractionStatus.PARTIAL
    assert any(e.code == "SOURCE_EVIDENCE_CORRUPTED" for e in res.errors)
    # Tampered HTML was NOT ingested!
    assert not any(i.normalized_value == "evil@okaxis" for i in res.indicators)


def test_service_handles_missing_evidence_and_not_run_and_no_snapshot(tmp_path: Path) -> None:
    store = EvidenceStore(evidence_root=tmp_path)
    svc = PaymentExtractionService(evidence_store=store)

    # Not run
    inv_no_snap = InvestigationResult(
        investigation_id=uuid4(),
        indicator_id=uuid4(),
        requested_url="https://example.test/",
        collection_status=CollectionStatus.BLOCKED,
        website=None,
    )
    not_run = svc.extract_from_investigation(inv_no_snap, enabled=False)
    assert not_run.extraction_status == ExtractionStatus.NOT_RUN
    assert map_to_canonical_status(ExtractionStatus.NOT_RUN) == "PENDING"

    # Missing website snapshot
    failed = svc.extract_from_investigation(inv_no_snap, enabled=True)
    assert failed.extraction_status == ExtractionStatus.FAILED
    assert any(e.code == "NO_WEBSITE_SNAPSHOT" for e in failed.errors)

    # Missing HTML file on disk
    inv_missing = _make_investigation_with_html(store, b"<html><body>x</body></html>", visible_text="hello")
    assert inv_missing.website is not None and inv_missing.website.html_snapshot_path is not None
    store.resolve_artifact_path(inv_missing.website.html_snapshot_path).unlink()

    res_missing = svc.extract_from_investigation(inv_missing, verify_source_evidence=False)
    assert res_missing.extraction_status == ExtractionStatus.PARTIAL
    assert any(e.code == "HTML_SNAPSHOT_MISSING" for e in res_missing.errors)


def test_service_canonical_status_mapping() -> None:
    assert map_to_canonical_status(ExtractionStatus.COMPLETED) == "COMPLETED"
    assert map_to_canonical_status(ExtractionStatus.PARTIAL) == "COMPLETED_PARTIAL"
    assert map_to_canonical_status(ExtractionStatus.FAILED) == "FAILED"
    assert map_to_canonical_status(ExtractionStatus.NOT_RUN) == "PENDING"
