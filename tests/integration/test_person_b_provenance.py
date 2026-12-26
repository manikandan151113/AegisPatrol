"""Provenance preservation and UUID-consistency integration tests (Phase B2.5)."""

from __future__ import annotations

from pathlib import Path

import pytest

from backend.evidence import EvidenceStore
from backend.investigation.models import InvestigationRequest
from backend.investigation.person_b_pipeline import PersonBPipeline
from tests.integration.test_person_b_pipeline import QR_FIXTURES, _FakeOcrRunner, _FakeWebsiteService


@pytest.mark.asyncio
async def test_no_duplicate_or_fabricated_evidence_uuids_across_pipeline(tmp_path: Path) -> None:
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

    record_ids = {r.evidence_id for r in res.evidence_records}
    assert len(record_ids) == len(res.evidence_records)

    assert res.website_investigation is not None
    for meta in res.website_investigation.evidence:
        assert meta.evidence_id in record_ids

    assert res.manifest is not None
    assert {e.evidence_id for e in res.manifest.entries} == record_ids

    for ind in res.unified_indicators:
        assert ind.evidence_ids
        assert all(eid in record_ids for eid in ind.evidence_ids)
