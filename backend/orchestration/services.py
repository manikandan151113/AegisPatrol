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
from backend.investigation.infra_models import RdapRecord
from backend.investigation.infra_rdap import DEFAULT_IP_RDAP_BASE, RdapClient
from backend.investigation.infra_service import InfrastructureInvestigationService
from backend.investigation.person_b_pipeline import PersonBPipeline
from backend.investigation.persistence_adapter import SqlAlchemySessionAdapter
from backend.orchestration.auth import OfficerAuth
from backend.orchestration.llm import LocalLlm, build_llm
from backend.orchestration.planner import registered_domain
from backend.orchestration.settings import OrchestrationSettings


# Asked directly first: it answers or refers to the right registry. rdap.org is the fallback.
IP_RDAP_BASES = ("https://rdap.arin.net/registry/ip/", DEFAULT_IP_RDAP_BASE)


class RegisteredDomainRdapClient(RdapClient):
    """Registries only hold registered domains, so www.example.com is looked up as example.com."""

    async def lookup_domain(self, domain: str) -> RdapRecord:
        return await super().lookup_domain(registered_domain(domain))


@dataclass
class OrchestrationServices:
    settings: OrchestrationSettings
    evidence_store: EvidenceStore
    pipeline: PersonBPipeline
    controller: InvestigationApiController
    session_factory: Callable
    auth: OfficerAuth | None = None  # set only when AUTH_REQUIRED=true
    llm: LocalLlm | None = None  # local model; None means advisory steps are skipped


def build_services(
    settings: OrchestrationSettings,
    *,
    pipeline: PersonBPipeline | None = None,
    evidence_store: EvidenceStore | None = None,
    session_factory: Callable = SessionLocal,
    llm: LocalLlm | None | str = "from-env",
) -> OrchestrationServices:
    settings.evidence_root.mkdir(parents=True, exist_ok=True)
    store = evidence_store or EvidenceStore(evidence_root=settings.evidence_root)
    if pipeline is None:
        infra = InfrastructureInvestigationService(
            evidence_store=store, rdap_client=RegisteredDomainRdapClient(ip_base_urls=IP_RDAP_BASES)
        )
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
    auth = (
        OfficerAuth(settings.auth_secret, settings.officers_file, session_seconds=settings.session_hours * 3600)
        if settings.auth_required
        else None
    )  # raises AuthConfigError (app refuses to start) if enabled but misconfigured
    return OrchestrationServices(
        settings=settings,
        evidence_store=store,
        pipeline=pipeline,
        controller=controller,
        session_factory=session_factory,
        auth=auth,
        llm=build_llm() if llm == "from-env" else llm,  # type: ignore[arg-type]
    )
