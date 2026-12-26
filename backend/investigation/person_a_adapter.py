"""Backward-compatible Person A contract adapter (lives strictly in Person B scope).

Addresses concrete incompatibilities found by read-only inspection of Person A's
`origin/feature/intelligence-engine` branch (`da2ebe0`):
1. UUID vs string IDs (`String(36)` in Person A SQLAlchemy models & schemas).
2. `PARTIAL` status rejected by Person A `RiskScoringService` (`status != "COMPLETED"` -> 409).
3. Nested findings/evidence vs Person A's flat `InvestigationResponse.details`.
4. Additive `payment_analysis_json` artifact type vs 05_API_CONTRACT.md / 06_DATABASE_SCHEMA.md.
5. Critical risk-scoring hazard: Person A's `_compute_category_risk()` assigns placeholder
   weight `2.0` to ANY unknown finding code, so benign observational findings
   (`WEB_PAGE_TITLE`, `INFRA_DNS_RESOLUTION`, `INFRA_TLS_CERTIFICATE`) inflate website risk
   to 100% CRITICAL, and `PAYMENT_SLOT_01..16` doubles `TBD_PAY_01..16` to 32 rules.

Never modifies Person A code; callers opt into compatibility transformations explicitly.
"""

from __future__ import annotations

from typing import Any
from uuid import UUID

from backend.investigation.payment_flag_models import SLOT_IDS
from backend.investigation.persistence_adapter import (
    DbEvidenceRow,
    DbFindingRow,
    build_persistence_bundle,
    map_collection_status_to_contract,
)
from backend.investigation.pipeline_models import PersonBPipelineResult

CONTRACT_ARTIFACT_TYPES: frozenset[str] = frozenset(
    {
        "html_snapshot",
        "http_headers",
        "tls_certificate",
        "dns_record",
        "whois_record",
        "screenshot",
        "payment_page_dom",
        "redirect_chain",
    }
)

OBSERVATIONAL_CRITERIA: frozenset[str] = frozenset(
    {
        "WEB_PAGE_TITLE",
        "WEB_HTML_FORMS",
        "WEB_REDIRECT_CHAIN",
        "WEB_HTML_SNAPSHOT",
        "WEB_SCREENSHOT_CAPTURE",
        "INFRA_DNS_RESOLUTION",
        "INFRA_TLS_CERTIFICATE",
        "INFRA_RDAP_REGISTRATION",
    }
)

UNCONFIGURED_PAYMENT_SLOTS: frozenset[str] = frozenset(SLOT_IDS)


def identify_additive_artifact_types(evidence_rows: list[DbEvidenceRow]) -> tuple[str, ...]:
    """Return sorted artifact types not yet present in 05_API_CONTRACT.md / 06_DATABASE_SCHEMA.md."""
    return tuple(
        sorted({row.artifact_type for row in evidence_rows if row.artifact_type not in CONTRACT_ARTIFACT_TYPES})
    )


def filter_scorable_findings(
    findings: list[dict[str, Any] | DbFindingRow],
    *,
    approved_rule_codes: frozenset[str] | None = None,
) -> list[dict[str, Any]]:
    """Exclude observational-only and unconfigured placeholder criteria from risk scoring.

    Prevents Person A's `risk_engine.py` dynamic weight-2.0 fallback from scoring benign
    page metadata or unconfigured `PAYMENT_SLOT_01..16` placeholders as fraud signals.
    """
    scorable: list[dict[str, Any]] = []
    for item in findings:
        if isinstance(item, DbFindingRow):
            code = item.criterion_code
            entry: dict[str, Any] = {
                "criterion_code": item.criterion_code,
                "title": item.title,
                "status": item.status,
                "not_assessable_reason": item.not_assessable_reason,
                "evidence_ids": [],
                "details": {},
            }
            import json

            try:
                entry["evidence_ids"] = json.loads(item.evidence_ids_json or "[]")
            except ValueError:
                entry["evidence_ids"] = []
            try:
                entry["details"] = json.loads(item.details_json or "{}")
            except ValueError:
                entry["details"] = {}
        else:
            code = str(item.get("criterion_code", ""))
            entry = dict(item)

        if approved_rule_codes is not None:
            if code not in approved_rule_codes:
                continue
        else:
            if code in OBSERVATIONAL_CRITERIA or code in UNCONFIGURED_PAYMENT_SLOTS:
                continue
        scorable.append(entry)
    return scorable


def to_person_a_investigation_response(
    result: PersonBPipelineResult,
    *,
    indicator_id: UUID | None = None,
    allow_partial_as_completed_for_legacy: bool = False,
) -> dict[str, Any]:
    """Adapt PersonBPipelineResult into Person A's InvestigationResponse schema shape.

    By default preserves `PARTIAL` transparently. If a caller explicitly opts into
    `allow_partial_as_completed_for_legacy=True` for compatibility with Person A's
    current `status != "COMPLETED"` gate, `details.partial_collection=True` and
    `details.original_status="PARTIAL"` are stamped explicitly so nothing is hidden.
    """
    inv_row, finding_rows, evidence_rows = build_persistence_bundle(
        result, indicator_id=indicator_id
    )
    original_status = map_collection_status_to_contract(result.overall_status.value)
    mapped_status = original_status
    partial_flag = original_status == "PARTIAL"
    if partial_flag and allow_partial_as_completed_for_legacy:
        mapped_status = "COMPLETED"

    additive_types = identify_additive_artifact_types(evidence_rows)
    return {
        "investigation_id": inv_row.id,
        "indicator_id": inv_row.indicator_id,
        "target_url": inv_row.target_url,
        "status": mapped_status,
        "started_at": inv_row.started_at,
        "completed_at": inv_row.completed_at,
        "details": {
            "original_status": original_status,
            "partial_collection": partial_flag,
            "failure_reason": inv_row.failure_reason,
            "website_findings_count": sum(1 for f in finding_rows if f.category == "website"),
            "infrastructure_findings_count": sum(
                1 for f in finding_rows if f.category == "infrastructure"
            ),
            "payment_findings_count": sum(1 for f in finding_rows if f.category == "payment"),
            "scorable_findings_count": len(filter_scorable_findings(finding_rows)),
            "evidence_count": len(evidence_rows),
            "additive_artifact_types": list(additive_types),
            "verification_status": result.evidence_verification.overall_status,
            "manifest_sha256": result.manifest.manifest_sha256 if result.manifest else None,
            "signature_status": (
                result.manifest.signature_status if result.manifest else "NOT_CONFIGURED"
            ),
            "errors": list(result.errors),
            "limitations": list(result.limitations),
        },
    }
