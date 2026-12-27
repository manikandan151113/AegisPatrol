"""Evidence lifecycle, corruption, manifest, and write-once integration tests."""

from __future__ import annotations

import hashlib
from pathlib import Path
from uuid import uuid4

import pytest

from backend.evidence import EvidenceConflictError, EvidenceStore
from backend.evidence.manifest import compute_manifest_sha256
from backend.investigation.models import CollectionStatus, InvestigationRequest
from backend.investigation.person_b_pipeline import PersonBPipeline
from backend.investigation.pipeline_models import PipelineStatus
from tests.integration.test_person_b_pipeline import QR_FIXTURES, _FakeOcrRunner, _FakeWebsiteService


@pytest.mark.asyncio
async def test_manifest_entries_and_independent_sha256_verification(tmp_path: Path) -> None:
    store = EvidenceStore(evidence_root=tmp_path)
    ws = _FakeWebsiteService(
        store,
        html_bytes=b"<html><body>demo@upi</body></html>",
        screenshot_bytes=(QR_FIXTURES / "qr_upi.png").read_bytes(),
        visible_text="demo@upi",
    )
    pipeline = PersonBPipeline(
        evidence_store=store,
        website_service=ws,  # type: ignore[arg-type]
        ocr_runner=_FakeOcrRunner("demo@upi"),
    )

    res = await pipeline.run(InvestigationRequest(target_url="https://example.test/pay"))
    assert res.manifest is not None
    assert res.manifest.hash_scope == "manifest_v2"
    assert res.manifest.manifest_sha256 == compute_manifest_sha256(
        res.manifest.entries,
        manifest_id=res.manifest.manifest_id,
        investigation_id=res.manifest.investigation_id,
        created_at=res.manifest.created_at,
        entry_count=res.manifest.entry_count,
        hash_scope=res.manifest.hash_scope,
    )

    for rec in res.manifest.entries:
        disk_bytes = store.resolve_artifact_path(rec.storage_path).read_bytes()
        assert hashlib.sha256(disk_bytes).hexdigest() == rec.sha256_hash


@pytest.mark.asyncio
async def test_corrupted_screenshot_detected_and_not_trusted(tmp_path: Path) -> None:
    store = EvidenceStore(evidence_root=tmp_path)
    inv_id = uuid4()

    class _TamperingVisualWrapper:
        def __init__(self, inner: object) -> None:
            self._inner = inner

        def process_investigation(self, result: object, **kwargs: object) -> object:
            # Tamper screenshot before visual processing
            ss = next(e for e in result.evidence if e.artifact_type == "screenshot")  # type: ignore[attr-defined]
            store.resolve_artifact_path(ss.storage_path).write_bytes(b"CORRUPTED_BYTES")
            return self._inner.process_investigation(result, **kwargs)  # type: ignore[attr-defined]

    ws = _FakeWebsiteService(
        store,
        html_bytes=b"<html><body>demo@upi</body></html>",
        screenshot_bytes=(QR_FIXTURES / "qr_upi.png").read_bytes(),
        visible_text="demo@upi",
        fixed_inv_id=inv_id,
    )
    base_pipeline = PersonBPipeline(
        evidence_store=store,
        website_service=ws,  # type: ignore[arg-type]
        ocr_runner=_FakeOcrRunner("demo@upi"),
    )
    tampered_pipeline = PersonBPipeline(
        evidence_store=store,
        website_service=ws,  # type: ignore[arg-type]
        visual_service=_TamperingVisualWrapper(base_pipeline._visual_service),  # type: ignore[arg-type]
    )

    res = await tampered_pipeline.run(InvestigationRequest(target_url="https://example.test/pay"))
    assert res.overall_status == PipelineStatus.PARTIAL
    assert res.evidence_verification.corrupted_count == 1
    assert res.evidence_verification.overall_status == "PARTIAL"
    assert any("SOURCE_SCREENSHOT_CORRUPTED" in e for e in res.errors)


@pytest.mark.asyncio
async def test_repeated_invocation_same_investigation_id_preserves_write_once(
    tmp_path: Path,
) -> None:
    store = EvidenceStore(evidence_root=tmp_path)
    inv_id = uuid4()
    ws = _FakeWebsiteService(
        store,
        html_bytes=b"<html><body>demo@upi</body></html>",
        screenshot_bytes=None,
        visible_text="demo@upi",
        fixed_inv_id=inv_id,
        status=CollectionStatus.PARTIAL,
    )
    pipeline = PersonBPipeline(
        evidence_store=store,
        website_service=ws,  # type: ignore[arg-type]
    )

    first = await pipeline.run(InvestigationRequest(target_url="https://example.test/pay"))
    assert len(first.evidence_records) >= 1

    # Second run with identical fixed_inv_id calls store_bytes on deterministic paths
    # OR creates new UUIDs; either way, existing files on disk must remain intact!
    saved_hashes = {
        r.storage_path: store.resolve_artifact_path(r.storage_path).read_bytes()
        for r in first.evidence_records
    }
    second = await pipeline.run(InvestigationRequest(target_url="https://example.test/pay"))
    assert second.investigation_id == inv_id
    for path, orig_bytes in saved_hashes.items():
        assert store.resolve_artifact_path(path).read_bytes() == orig_bytes
    assert isinstance(EvidenceConflictError("x"), Exception)
