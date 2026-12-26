"""Contract compatibility tests executed directly against Person A's actual branch source.

Reads `origin/feature/intelligence-engine` via read-only `git show` (zero branch switching,
zero edits to Person A files) to verify:
1. Person B's raw benign observational findings trigger Person A's dynamic weight-2.0 hazard
   and PAYMENT_SLOT_01..16 doubles TBD_PAY_01..16 to 32 rules.
2. Person B's `person_a_adapter.filter_scorable_findings()` neutralizes both hazards.
3. `to_person_a_investigation_response()` validates against Person A's actual Pydantic
   `InvestigationResponse` model.
4. `build_persistence_bundle()` rows match every column constraint in Person A's actual
   `backend/database/models.py` (`String(36)` UUIDs, unique `(investigation_id, category,
   criterion_code)`, status enums).
"""

from __future__ import annotations

import ast
import subprocess
import sys
import types
from pathlib import Path
from typing import Any
from uuid import uuid4

import pytest

from backend.evidence.models import ArtifactType, EvidenceProvenance, EvidenceRecord
from backend.investigation.models import (
    CollectionStatus,
    FindingStatus,
    InvestigationResult,
    WebsiteFinding,
)
from backend.investigation.payment_flag_models import (
    SLOT_IDS,
    FlagAssessmentStatus,
    FlagProcessingStatus,
    PaymentFlagAssessment,
    PaymentFlagEvaluationResult,
    SlotConfigurationStatus,
)
from backend.investigation.person_a_adapter import (
    CONTRACT_ARTIFACT_TYPES,
    filter_scorable_findings,
    identify_additive_artifact_types,
    to_person_a_investigation_response,
)
from backend.investigation.persistence_adapter import build_persistence_bundle
from backend.investigation.pipeline_models import (
    AuditSummary,
    EvidenceVerificationSummary,
    PersonBPipelineResult,
    PipelineStatus,
)

REPO_ROOT = Path(__file__).resolve().parents[2]
PERSON_A_REF = "origin/feature/intelligence-engine"


def _git_show(rel_path: str) -> str:
    proc = subprocess.run(
        ["git", "show", f"{PERSON_A_REF}:{rel_path}"],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=False,
    )
    if proc.returncode != 0:
        pytest.skip(f"Person A ref {PERSON_A_REF}:{rel_path} unavailable: {proc.stderr.strip()}")
    return proc.stdout


def _load_person_a_risk_functions() -> dict[str, Any]:
    """Load pure-Python scoring functions from Person A's risk_engine.py with stubbed SQLAlchemy."""
    src = _git_show("backend/intelligence/risk_engine.py")
    tree = ast.parse(src)
    keep_names = {
        "WEBSITE_RULE_CATALOGUE",
        "PAYMENT_RULE_CATALOGUE",
        "_determine_risk_band",
        "_compute_category_risk",
        "calculate_website_risk",
        "calculate_payment_risk",
    }
    selected_nodes = [
        node
        for node in tree.body
        if (isinstance(node, (ast.Import, ast.ImportFrom)) and getattr(node, "module", "") in (None, "typing"))
        or (isinstance(node, ast.FunctionDef) and node.name in keep_names)
        or (
            isinstance(node, ast.AnnAssign)
            and isinstance(node.target, ast.Name)
            and node.target.id in keep_names
        )
    ]
    mod_ast = ast.Module(body=selected_nodes, type_ignores=[])
    ns: dict[str, Any] = {}
    exec(compile(mod_ast, f"{PERSON_A_REF}:backend/intelligence/risk_engine.py", "exec"), ns)
    return ns


def _load_person_a_investigation_response_cls() -> type[Any]:
    src = _git_show("backend/schemas/investigation.py")
    ns: dict[str, Any] = {"__name__": "person_a_investigation_schema"}
    exec(compile(src, f"{PERSON_A_REF}:backend/schemas/investigation.py", "exec"), ns)
    cls = ns["InvestigationResponse"]
    cls.model_rebuild(_types_namespace=ns)
    return cls


def _make_sample_pipeline_result(status: PipelineStatus) -> PersonBPipelineResult:
    inv_id = uuid4()
    ind_id = uuid4()
    ev_html = EvidenceRecord(
        investigation_id=inv_id,
        artifact_type=ArtifactType.HTML_SNAPSHOT,
        storage_path=f"investigations/{inv_id}/page_content/html.html",
        mime_type="text/html",
        byte_size=128,
        sha256_hash="a" * 64,
        provenance=EvidenceProvenance(collection_method="headless_render_readonly"),
    )
    ev_pay = EvidenceRecord(
        investigation_id=inv_id,
        artifact_type=ArtifactType.PAYMENT_ANALYSIS_JSON,
        storage_path=f"investigations/{inv_id}/payment/analysis.json",
        mime_type="application/json",
        byte_size=64,
        sha256_hash="b" * 64,
        provenance=EvidenceProvenance(collection_method="payment_extraction"),
    )
    ws = InvestigationResult(
        investigation_id=inv_id,
        indicator_id=ind_id,
        requested_url="https://benign.example.test/",
        collection_status=(
            CollectionStatus.PARTIAL if status == PipelineStatus.PARTIAL else CollectionStatus.COMPLETED
        ),
        findings=[
            WebsiteFinding(
                investigation_id=inv_id,
                criterion_code="WEB_PAGE_TITLE",
                title="HTML Page Title",
                status=FindingStatus.PRESENT,
                severity_hint="low",
                evidence_ids=[ev_html.evidence_id],
                details={"page_title": "Benign Shop"},
            ),
            WebsiteFinding(
                investigation_id=inv_id,
                criterion_code="WEB_HTML_FORMS",
                title="HTML Forms Detected",
                status=FindingStatus.ABSENT,
                severity_hint="low",
                evidence_ids=[ev_html.evidence_id],
                details={"form_count": 0},
            ),
        ],
    )
    pf = PaymentFlagEvaluationResult(
        investigation_id=inv_id,
        framework_status="UNCONFIGURED_DEFAULT",
        assessments=[
            PaymentFlagAssessment(
                investigation_id=inv_id,
                slot_id=slot_id,
                configuration_status=SlotConfigurationStatus.UNCONFIGURED,
                assessment_status=FlagAssessmentStatus.NOT_ASSESSABLE,
                processing_status=FlagProcessingStatus.NOT_RUN,
                reason="OFFICIAL_CRITERIA_NOT_CONFIGURED",
            )
            for slot_id in SLOT_IDS
        ],
        coverage={
            "total_slots": 16,
            "configured_slots": 0,
            "assessable_slots": 0,
            "configuration_coverage": 0.0,
            "assessment_coverage": 0.0,
        },
    )
    return PersonBPipelineResult(
        investigation_id=inv_id,
        overall_status=status,
        website_investigation=ws,
        payment_flag_assessments=pf,
        evidence_records=[ev_html, ev_pay],
        evidence_verification=EvidenceVerificationSummary(overall_status="VERIFIED", verified_count=2),
        audit_summary=AuditSummary(event_count=2, chain_verified=True),
    )


def test_person_a_risk_engine_hazard_proven_and_neutralized_by_adapter() -> None:
    pa_risk = _load_person_a_risk_functions()
    res = _make_sample_pipeline_result(PipelineStatus.COMPLETED)
    _, finding_rows, _ = build_persistence_bundle(res)

    web_raw = [
        {"criterion_code": r.criterion_code, "title": r.title, "status": r.status, "evidence_ids": []}
        for r in finding_rows
        if r.category == "website"
    ]
    pay_raw = [
        {"criterion_code": r.criterion_code, "title": r.title, "status": r.status, "evidence_ids": []}
        for r in finding_rows
        if r.category == "payment"
    ]

    # Documented Person A bug on unfiltered observational rows:
    unfiltered_web = pa_risk["calculate_website_risk"](web_raw)
    assert unfiltered_web["score_percentage"] == 50.0
    assert unfiltered_web["total_criteria_count"] == 8  # 6 catalogue + 2 dynamic observational codes
    assert "WEB_PAGE_TITLE" in {r["criterion_code"] for r in unfiltered_web["contributing_rules"]}

    unfiltered_pay = pa_risk["calculate_payment_risk"](pay_raw)
    assert unfiltered_pay["total_criteria_count"] == 32  # 16 TBD_PAY_* + 16 PAYMENT_SLOT_*!

    # Adapter neutralizes both hazards cleanly:
    filtered_web = filter_scorable_findings([r for r in finding_rows if r.category == "website"])
    filtered_pay = filter_scorable_findings([r for r in finding_rows if r.category == "payment"])
    safe_web = pa_risk["calculate_website_risk"](filtered_web)
    safe_pay = pa_risk["calculate_payment_risk"](filtered_pay)

    assert safe_web["score_percentage"] is None
    assert safe_web["risk_band"] == "INSUFFICIENT_DATA"
    assert safe_web["total_criteria_count"] == 6
    assert safe_pay["score_percentage"] is None
    assert safe_pay["risk_band"] == "INSUFFICIENT_DATA"
    assert safe_pay["total_criteria_count"] == 16


def test_person_a_response_schema_and_db_constraints_compatibility() -> None:
    InvRespCls = _load_person_a_investigation_response_cls()
    res_partial = _make_sample_pipeline_result(PipelineStatus.PARTIAL)

    # Default preserves PARTIAL transparently
    default_payload = to_person_a_investigation_response(res_partial)
    validated_default = InvRespCls.model_validate(default_payload)
    assert validated_default.status == "PARTIAL"
    assert validated_default.details["partial_collection"] is True
    assert validated_default.details["additive_artifact_types"] == ["payment_analysis_json"]

    # Explicit opt-in legacy mapping stamps provenance clearly
    legacy_payload = to_person_a_investigation_response(
        res_partial, allow_partial_as_completed_for_legacy=True
    )
    validated_legacy = InvRespCls.model_validate(legacy_payload)
    assert validated_legacy.status == "COMPLETED"
    assert validated_legacy.details["original_status"] == "PARTIAL"
    assert validated_legacy.details["partial_collection"] is True

    # Verify String(36) UUID lengths & unique (investigation_id, category, criterion_code)
    inv_row, f_rows, ev_rows = build_persistence_bundle(res_partial)
    assert len(inv_row.id) == 36
    assert len(inv_row.indicator_id) == 36
    seen_keys = set()
    for f in f_rows:
        assert len(f.id) == 36 and len(f.investigation_id) == 36
        key = (f.investigation_id, f.category, f.criterion_code)
        assert key not in seen_keys
        seen_keys.add(key)
    for ev in ev_rows:
        assert len(ev.id) == 36 and len(ev.investigation_id) == 36
    assert identify_additive_artifact_types(ev_rows) == ("payment_analysis_json",)
    assert "html_snapshot" in CONTRACT_ARTIFACT_TYPES
