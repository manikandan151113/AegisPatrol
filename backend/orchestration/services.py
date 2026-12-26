"""Builds the shared service objects (Person B pipeline + controller, evidence store).

Kept in one place so tests can inject a pipeline that never touches the network.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Callable

from backend.database.connection import SessionLocal
from backend.database.models import Evidence, Finding, Investigation
from backend.evidence import EvidenceStore
from backend.investigation.api_adapter import InvestigationApiController
from backend.investigation.infra_service import InfrastructureInvestigationService
from backend.investigation.person_b_pipeline import PersonBPipeline
from backend.investigation.persistence_adapter import SqlAlchemySessionAdapter
from backend.orchestration.settings import OrchestrationSettings


@dataclass
class OrchestrationServices:
    settings: OrchestrationSettings
    evidence_store: EvidenceStore
    pipeline: PersonBPipeline
    controller: InvestigationApiController
    session_factory: Callable


def build_services(
    settings: OrchestrationSettings,
    *,
    pipeline: PersonBPipeline | None = None,
    evidence_store: EvidenceStore | None = None,
    session_factory: Callable = SessionLocal,
) -> OrchestrationServices:
    settings.evidence_root.mkdir(parents=True, exist_ok=True)
    store = evidence_store or EvidenceStore(evidence_root=settings.evidence_root)
    if pipeline is None:
        infra = InfrastructureInvestigationService(evidence_store=store)
        pipeline = PersonBPipeline(evidence_store=store, infra_service=infra, max_concurrent_investigations=2)
    persistence = SqlAlchemySessionAdapter(
        session_factory,
        investigation_model=Investigation,
        finding_model=Finding,
        evidence_model=Evidence,
    )
    controller = InvestigationApiController(
        pipeline,
        persistence=persistence,
        overall_timeout_seconds=float(settings.investigation_timeout_seconds) * 3,
    )
    return OrchestrationServices(
        settings=settings,
        evidence_store=store,
        pipeline=pipeline,
        controller=controller,
        session_factory=session_factory,
    )
