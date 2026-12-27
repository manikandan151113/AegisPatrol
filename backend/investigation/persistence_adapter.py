"""Database integration seam & contract mapping between Person B and Person A SQLite ORM.

Person B owns file-based evidence storage (EvidenceStore) and does NOT modify Person A's
backend/database/ models. This adapter converts Person B pipeline outputs into contract-
aligned persistence records and validates database write/verification outcomes strictly
(DB failures never produce false success responses).
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any, Callable, Protocol
from uuid import UUID

from backend.evidence.models import EvidenceRecord, VerificationReport
from backend.investigation.models import CollectionStatus
from backend.investigation.pipeline_models import PersonBPipelineResult


class PersistenceError(Exception):
    """Raised when persisting Person B investigation/evidence records fails."""


def map_collection_status_to_contract(status: CollectionStatus | str) -> str:
    """Map internal Person B CollectionStatus to 05_API_CONTRACT.md / 06_DATABASE_SCHEMA.md.

    Note: PARTIAL is preserved transparently as 'PARTIAL' (recommended additive enum
    value for 05_API_CONTRACT.md / 06_DATABASE_SCHEMA.md; Person A RiskScoringService
    must be coordinated before treating PARTIAL as scoreable).
    """
    val = status.value if isinstance(status, CollectionStatus) else str(status)
    if val == "RUNNING":
        return "IN_PROGRESS"
    return val


@dataclass(frozen=True)
class DbInvestigationRow:
    """Serializable row matching 06_DATABASE_SCHEMA.md `investigations`."""

    id: str
    indicator_id: str
    target_url: str
    status: str
    failure_reason: str | None
    started_at: str
    completed_at: str | None


@dataclass(frozen=True)
class DbFindingRow:
    """Serializable row matching 06_DATABASE_SCHEMA.md `findings`."""

    id: str
    investigation_id: str
    category: str
    criterion_code: str
    title: str
    status: str
    not_assessable_reason: str | None
    severity_hint: str
    evidence_ids_json: str
    details_json: str
    created_at: str


@dataclass(frozen=True)
class DbEvidenceRow:
    """Serializable row matching 06_DATABASE_SCHEMA.md `evidence`."""

    id: str
    investigation_id: str
    artifact_type: str
    storage_path: str
    sha256_hash: str
    byte_size: int
    collection_method: str
    verification_status: str
    collected_at: str


def build_persistence_bundle(
    result: PersonBPipelineResult,
    *,
    indicator_id: UUID | None = None,
) -> tuple[DbInvestigationRow, list[DbFindingRow], list[DbEvidenceRow]]:
    """Convert PersonBPipelineResult into immutable DB rows preserving exact UUIDs & hashes."""
    inv_id = str(result.investigation_id)
    ind_id = (
        str(indicator_id)
        if indicator_id is not None
        else (
            str(result.website_investigation.indicator_id)
            if result.website_investigation is not None
            else inv_id
        )
    )
    target_url = (
        result.website_investigation.requested_url
        if result.website_investigation is not None
        else (
            result.infrastructure.target_url or result.infrastructure.target_hostname
            if result.infrastructure is not None
            else ""
        )
    )
    failure_reason = result.errors[0][:512] if result.errors else None
    inv_row = DbInvestigationRow(
        id=inv_id,
        indicator_id=ind_id,
        target_url=target_url,
        status=map_collection_status_to_contract(result.overall_status.value),
        failure_reason=failure_reason,
        started_at=result.started_at.isoformat(),
        completed_at=result.completed_at.isoformat(),
    )

    verification_by_id: dict[UUID, VerificationReport] = {
        r.evidence_id: r for r in result.evidence_verification.reports
    }

    finding_rows: list[DbFindingRow] = []
    if result.website_investigation is not None:
        for wf in result.website_investigation.findings:
            finding_rows.append(
                DbFindingRow(
                    id=str(wf.finding_id),
                    investigation_id=inv_id,
                    category="website",
                    criterion_code=wf.criterion_code,
                    title=wf.title,
                    status=wf.status.value,
                    not_assessable_reason=wf.not_assessable_reason,
                    severity_hint=wf.severity_hint,
                    evidence_ids_json=json.dumps([str(e) for e in wf.evidence_ids]),
                    details_json=json.dumps(wf.details, sort_keys=True, default=str),
                    created_at=result.completed_at.isoformat(),
                )
            )
    if result.infrastructure is not None:
        for inf in result.infrastructure.findings:
            finding_rows.append(
                DbFindingRow(
                    id=str(inf.finding_id),
                    investigation_id=inv_id,
                    category="infrastructure",
                    criterion_code=inf.criterion_code,
                    title=inf.title,
                    status=inf.status.value,
                    not_assessable_reason=inf.not_assessable_reason,
                    severity_hint=inf.severity_hint,
                    evidence_ids_json=json.dumps([str(e) for e in inf.evidence_ids]),
                    details_json=json.dumps(inf.details, sort_keys=True, default=str),
                    created_at=result.completed_at.isoformat(),
                )
            )
    if result.payment_flag_assessments is not None:
        for pf in result.payment_flag_assessments.assessments:
            finding_rows.append(
                DbFindingRow(
                    id=str(pf.assessment_id),
                    investigation_id=inv_id,
                    category="payment",
                    criterion_code=pf.slot_id,
                    title=f"Payment Flag Slot {pf.slot_id}",
                    status=pf.assessment_status.value,
                    not_assessable_reason=(
                        pf.reason if pf.assessment_status.value == "NOT_ASSESSABLE" else None
                    ),
                    severity_hint="unknown",
                    evidence_ids_json=json.dumps([str(e) for e in pf.evidence_ids]),
                    details_json=json.dumps(
                        {
                            "configuration_status": pf.configuration_status.value,
                            "processing_status": pf.processing_status.value,
                            "reason": pf.reason,
                            "explanation": pf.explanation,
                            "verification_required": pf.verification_required,
                        },
                        sort_keys=True,
                    ),
                    created_at=pf.assessed_at.isoformat(),
                )
            )

    evidence_rows: list[DbEvidenceRow] = []
    for rec in result.evidence_records:
        ver_rep = verification_by_id.get(rec.evidence_id)
        ver_status = ver_rep.status.value if ver_rep is not None else "UNVERIFIED"
        evidence_rows.append(
            DbEvidenceRow(
                id=str(rec.evidence_id),
                investigation_id=inv_id,
                artifact_type=rec.artifact_type.value,
                storage_path=rec.storage_path,
                sha256_hash=rec.sha256_hash,
                byte_size=rec.byte_size,
                collection_method=rec.provenance.collection_method,
                verification_status=ver_status,
                collected_at=rec.created_at.isoformat(),
            )
        )

    return inv_row, finding_rows, evidence_rows


class InvestigationPersistenceProtocol(Protocol):
    """Port implemented by Person A/C SQLAlchemy adapter without coupling Person B to ORM."""

    def persist_bundle(
        self,
        investigation: DbInvestigationRow,
        findings: list[DbFindingRow],
        evidence: list[DbEvidenceRow],
    ) -> None: ...

    def get_investigation(self, investigation_id: str) -> dict[str, Any] | None: ...


class SqlAlchemySessionAdapter:
    """Generic SQLAlchemy adapter accepting Person A ORM classes via dependency injection.

    Rolls back the entire transaction on any error and raises PersistenceError rather
    than returning partial/fake success.
    """

    def __init__(
        self,
        session_factory: Callable[[], Any],
        *,
        investigation_model: Any,
        finding_model: Any,
        evidence_model: Any,
    ) -> None:
        self._session_factory = session_factory
        self._inv_model = investigation_model
        self._finding_model = finding_model
        self._evidence_model = evidence_model

    def persist_bundle(
        self,
        investigation: DbInvestigationRow,
        findings: list[DbFindingRow],
        evidence: list[DbEvidenceRow],
    ) -> None:
        session = self._session_factory()
        try:
            session.add(
                self._inv_model(
                    id=investigation.id,
                    indicator_id=investigation.indicator_id,
                    target_url=investigation.target_url,
                    status=investigation.status,
                    failure_reason=investigation.failure_reason,
                    started_at=investigation.started_at,
                    completed_at=investigation.completed_at,
                )
            )
            for row in evidence:
                session.add(
                    self._evidence_model(
                        id=row.id,
                        investigation_id=row.investigation_id,
                        artifact_type=row.artifact_type,
                        storage_path=row.storage_path,
                        sha256_hash=row.sha256_hash,
                        byte_size=row.byte_size,
                        collection_method=row.collection_method,
                        verification_status=row.verification_status,
                        collected_at=row.collected_at,
                    )
                )
            for frow in findings:
                session.add(
                    self._finding_model(
                        id=frow.id,
                        investigation_id=frow.investigation_id,
                        category=frow.category,
                        criterion_code=frow.criterion_code,
                        title=frow.title,
                        status=frow.status,
                        not_assessable_reason=frow.not_assessable_reason,
                        severity_hint=frow.severity_hint,
                        evidence_ids_json=frow.evidence_ids_json,
                        details_json=frow.details_json,
                        created_at=frow.created_at,
                    )
                )
            session.commit()
        except Exception as exc:
            try:
                session.rollback()
            except Exception:
                pass
            raise PersistenceError(f"Failed to persist investigation bundle: {exc}") from exc
        finally:
            try:
                session.close()
            except Exception:
                pass

    def get_investigation(self, investigation_id: str) -> dict[str, Any] | None:
        session = self._session_factory()
        try:
            inv = (
                session.query(self._inv_model)
                .filter(self._inv_model.id == investigation_id)
                .first()
            )
            if inv is None:
                return None
            ev_rows = (
                session.query(self._evidence_model)
                .filter(self._evidence_model.investigation_id == investigation_id)
                .all()
            )
            f_rows = (
                session.query(self._finding_model)
                .filter(self._finding_model.investigation_id == investigation_id)
                .all()
            )
            return {
                "investigation_id": inv.id,
                "indicator_id": inv.indicator_id,
                "target_url": inv.target_url,
                "status": inv.status,
                "started_at": inv.started_at,
                "completed_at": inv.completed_at,
                "website_findings": [
                    f.criterion_code for f in f_rows if f.category == "website"
                ],
                "infrastructure_findings": [
                    f.criterion_code for f in f_rows if f.category == "infrastructure"
                ],
                "payment_findings": [
                    f.criterion_code for f in f_rows if f.category == "payment"
                ],
                "evidence_ids": [e.id for e in ev_rows],
            }
        finally:
            try:
                session.close()
            except Exception:
                pass


CONTRACT_COMPATIBILITY_NOTES: dict[str, str] = {
    "status_enum": "Internal RUNNING maps to IN_PROGRESS; PARTIAL requires approval in 05_API_CONTRACT.md / 06_DATABASE_SCHEMA.md.",
    "artifact_type_payment_analysis": "ArtifactType.PAYMENT_ANALYSIS_JSON ('payment_analysis_json') is additive internal; propose adding to shared contract.",
    "manifest_hash_scope": "EvidenceManifest.hash_scope ('manifest_v2') and Ed25519 signature metadata fields are additive internal.",
    "criterion_codes": "Person B emits observational WEB_*, INFRA_*, and PAYMENT_SLOT_01..16 codes; Person A risk_engine.py MUST NOT apply placeholder risk weight 2.0 to observational findings.",
    "storage_path_layout": "Person B stores artifacts under investigations/{investigation_id}/{subdir}/{evidence_id}.{ext} relative to evidence_root.",
}
