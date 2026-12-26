"""Determinism and concurrent-isolation integration tests (Phase B2.5)."""

from __future__ import annotations

import asyncio
from pathlib import Path

import pytest

from backend.evidence import EvidenceStore
from backend.investigation.models import InvestigationRequest
from backend.investigation.payment_flag_models import SLOT_IDS
from backend.investigation.person_b_pipeline import PersonBPipeline
from tests.integration.test_person_b_pipeline import QR_FIXTURES, _FakeOcrRunner, _FakeWebsiteService


@pytest.mark.asyncio
async def test_semantically_deterministic_across_repeated_runs(tmp_path: Path) -> None:
    qr_bytes = (QR_FIXTURES / "qr_upi.png").read_bytes()
    html = b"<html><body><p>Pay demo@upi, IFSC TEST0001234</p></body></html>"

    async def run_once(subdir: str) -> tuple[object, ...]:
        store = EvidenceStore(evidence_root=tmp_path / subdir)
        ws = _FakeWebsiteService(
            store, html_bytes=html, screenshot_bytes=qr_bytes, visible_text="Pay demo@upi"
        )
        pipeline = PersonBPipeline(
            evidence_store=store,
            website_service=ws,  # type: ignore[arg-type]
            ocr_runner=_FakeOcrRunner("demo@upi"),
        )
        res = await pipeline.run(InvestigationRequest(target_url="https://example.test/pay"))
        ind_keys = [(i.indicator_type.value, i.normalized_value) for i in res.unified_indicators]
        assert res.payment_flag_assessments is not None
        slot_ids = [a.slot_id for a in res.payment_flag_assessments.assessments]
        cov = (
            res.payment_flag_assessments.coverage.configuration_coverage,
            res.payment_flag_assessments.coverage.assessment_coverage,
        )
        return (res.overall_status.value, ind_keys, slot_ids, cov, res.evidence_verification.overall_status)

    out1 = await run_once("run1")
    out2 = await run_once("run2")
    assert out1 == out2
    assert out1[2] == list(SLOT_IDS)


@pytest.mark.asyncio
async def test_concurrent_investigations_remain_isolated(tmp_path: Path) -> None:
    qr_bytes = (QR_FIXTURES / "qr_upi.png").read_bytes()

    async def run_inv(label: str, vpa: str) -> object:
        store = EvidenceStore(evidence_root=tmp_path / label)
        ws = _FakeWebsiteService(
            store,
            html_bytes=f"<html><body>Pay {vpa}</body></html>".encode("utf-8"),
            screenshot_bytes=qr_bytes,
            visible_text=f"Pay {vpa}",
        )
        pipeline = PersonBPipeline(
            evidence_store=store,
            website_service=ws,  # type: ignore[arg-type]
            ocr_runner=_FakeOcrRunner(f"Pay {vpa}"),
        )
        return await pipeline.run(InvestigationRequest(target_url=f"https://{label}.example.test/pay"))

    r1, r2 = await asyncio.gather(
        run_inv("case1", "alpha@okaxis"),
        run_inv("case2", "beta@okicici"),
    )

    assert r1.investigation_id != r2.investigation_id  # type: ignore[attr-defined]
    assert {r.evidence_id for r in r1.evidence_records}.isdisjoint(  # type: ignore[attr-defined]
        {r.evidence_id for r in r2.evidence_records}  # type: ignore[attr-defined]
    )
    ind1 = {i.normalized_value for i in r1.unified_indicators}  # type: ignore[attr-defined]
    ind2 = {i.normalized_value for i in r2.unified_indicators}  # type: ignore[attr-defined]
    assert "alpha@okaxis" in ind1 and "beta@okicici" not in ind1
    assert "beta@okicici" in ind2 and "alpha@okaxis" not in ind2
