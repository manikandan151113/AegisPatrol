"""FastAPI-ready integration adapter & lazy router for Person B (05_API_CONTRACT.md).

Matches endpoints without modifying Person A's backend/main.py:
- POST /api/v1/investigations
- GET  /api/v1/investigations/{investigation_id}

FastAPI is imported lazily inside build_investigation_router() so standalone Person B
installations do not require installing Person A/C web dependencies.
"""

from __future__ import annotations

import asyncio
from collections import OrderedDict
from datetime import datetime, timezone
from typing import Any
from uuid import UUID, uuid4

from pydantic import BaseModel, ConfigDict, Field, ValidationError

from backend.investigation.models import InvestigationOptions, InvestigationRequest
from backend.investigation.persistence_adapter import (
    InvestigationPersistenceProtocol,
    PersistenceError,
    build_persistence_bundle,
    map_collection_status_to_contract,
)
from backend.investigation.person_b_pipeline import PersonBPipeline
from backend.investigation.pipeline_models import PersonBPipelineResult, PipelineStatus


def _utc_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def format_contract_error(
    code: str,
    message: str,
    *,
    details: list[dict[str, str]] | None = None,
) -> dict[str, Any]:
    """Build standard error envelope aligned with 05_API_CONTRACT.md §1.1."""
    return {
        "error": {
            "code": code,
            "message": message,
            "details": details or [],
            "request_id": str(uuid4()),
            "timestamp": _utc_iso(),
        }
    }


class ApiCreateInvestigationResponse(BaseModel):
    """Contract-aligned response for POST /api/v1/investigations."""

    model_config = ConfigDict(extra="forbid")

    investigation_id: UUID
    indicator_id: UUID
    target_url: str
    status: str
    started_at: datetime
    completed_at: datetime | None = None
    errors: list[str] = Field(default_factory=list)


class ApiInvestigationDetailResponse(BaseModel):
    """Contract-aligned response for GET /api/v1/investigations/{investigation_id}."""

    model_config = ConfigDict(extra="forbid")

    investigation_id: UUID
    indicator_id: UUID
    target_url: str
    status: str
    website_findings: list[dict[str, Any]] = Field(default_factory=list)
    infrastructure_findings: list[dict[str, Any]] = Field(default_factory=list)
    payment_findings: list[dict[str, Any]] = Field(default_factory=list)
    evidence: list[dict[str, Any]] = Field(default_factory=list)
    verification_status: str = "NOT_AVAILABLE"
    manifest_sha256: str | None = None
    signature_status: str = "NOT_CONFIGURED"
    errors: list[str] = Field(default_factory=list)
    limitations: list[str] = Field(default_factory=list)
    started_at: datetime
    completed_at: datetime


def _pipeline_result_to_detail(result: PersonBPipelineResult) -> ApiInvestigationDetailResponse:
    ind_id = (
        result.website_investigation.indicator_id
        if result.website_investigation is not None
        else result.investigation_id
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
    ver_by_id = {r.evidence_id: r.status.value for r in result.evidence_verification.reports}
    web_findings = (
        [f.model_dump(mode="json") for f in result.website_investigation.findings]
        if result.website_investigation is not None
        else []
    )
    infra_findings = (
        [f.model_dump(mode="json") for f in result.infrastructure.findings]
        if result.infrastructure is not None
        else []
    )
    pay_findings = (
        [a.model_dump(mode="json") for a in result.payment_flag_assessments.assessments]
        if result.payment_flag_assessments is not None
        else []
    )
    ev_items = [
        {
            **rec.model_dump(mode="json"),
            "verification_status": ver_by_id.get(rec.evidence_id, "UNVERIFIED"),
        }
        for rec in result.evidence_records
    ]
    return ApiInvestigationDetailResponse(
        investigation_id=result.investigation_id,
        indicator_id=ind_id,
        target_url=target_url,
        status=map_collection_status_to_contract(result.overall_status.value),
        website_findings=web_findings,
        infrastructure_findings=infra_findings,
        payment_findings=pay_findings,
        evidence=ev_items,
        verification_status=result.evidence_verification.overall_status,
        manifest_sha256=result.manifest.manifest_sha256 if result.manifest is not None else None,
        signature_status=(
            result.manifest.signature_status if result.manifest is not None else "NOT_CONFIGURED"
        ),
        errors=list(result.errors),
        limitations=list(result.limitations),
        started_at=result.started_at,
        completed_at=result.completed_at,
    )


class InvestigationApiController:
    """Framework-agnostic controller enforcing bounds, validation, timeouts, and error mapping."""

    def __init__(
        self,
        pipeline: PersonBPipeline,
        *,
        persistence: InvestigationPersistenceProtocol | None = None,
        max_cache_entries: int = 128,
        overall_timeout_seconds: float = 90.0,
    ) -> None:
        self._pipeline = pipeline
        self._persistence = persistence
        self._max_cache = max(1, max_cache_entries)
        self._overall_timeout = max(1.0, overall_timeout_seconds)
        self._results: OrderedDict[UUID, PersonBPipelineResult] = OrderedDict()

    def _store_cached(self, res: PersonBPipelineResult) -> None:
        self._results[res.investigation_id] = res
        self._results.move_to_end(res.investigation_id)
        while len(self._results) > self._max_cache:
            self._results.popitem(last=False)

    async def create_investigation(
        self,
        payload: dict[str, Any],
        *,
        run_infrastructure: bool = True,
    ) -> tuple[int, dict[str, Any]]:
        """Handle POST /api/v1/investigations with strict contract validation."""
        try:
            # Accept optional nested options aligned with 05_API_CONTRACT.md.
            req = InvestigationRequest.model_validate(payload)
        except ValidationError as exc:
            details = [
                {"field": ".".join(str(x) for x in err["loc"]), "reason": err["msg"]}
                for err in exc.errors()
            ]
            return 422, format_contract_error(
                "VALIDATION_ERROR", "Invalid investigation request.", details=details
            )

        try:
            result = await asyncio.wait_for(
                self._pipeline.run(req, run_infrastructure=run_infrastructure),
                timeout=self._overall_timeout,
            )
        except asyncio.TimeoutError:
            return 504, format_contract_error(
                "INVESTIGATION_TIMEOUT",
                f"Investigation exceeded overall timeout ({self._overall_timeout}s).",
            )
        except Exception as exc:
            return 500, format_contract_error(
                "INTERNAL_ERROR",
                f"Investigation execution failed: {type(exc).__name__}",
            )

        if self._persistence is not None:
            try:
                inv_row, f_rows, ev_rows = build_persistence_bundle(
                    result, indicator_id=req.indicator_id
                )
                self._persistence.persist_bundle(inv_row, f_rows, ev_rows)
            except PersistenceError as exc:
                return 500, format_contract_error(
                    "INTERNAL_ERROR", f"Evidence/investigation persistence failed: {exc}"
                )

        self._store_cached(result)

        if result.overall_status == PipelineStatus.BLOCKED:
            return 403, format_contract_error(
                "SSRF_BLOCKED",
                result.errors[0] if result.errors else "Target blocked by SSRF policy.",
            )

        resp = ApiCreateInvestigationResponse(
            investigation_id=result.investigation_id,
            indicator_id=req.indicator_id,
            target_url=req.target_url,
            status=map_collection_status_to_contract(result.overall_status.value),
            started_at=result.started_at,
            completed_at=result.completed_at,
            errors=list(result.errors),
        )
        return 200, resp.model_dump(mode="json")

    async def get_investigation(self, investigation_id_raw: str) -> tuple[int, dict[str, Any]]:
        """Handle GET /api/v1/investigations/{investigation_id}."""
        try:
            inv_uuid = UUID(investigation_id_raw)
        except ValueError:
            return 422, format_contract_error(
                "VALIDATION_ERROR", f"Invalid UUID: {investigation_id_raw!r}."
            )

        cached = self._results.get(inv_uuid)
        if cached is not None:
            return 200, _pipeline_result_to_detail(cached).model_dump(mode="json")

        if self._persistence is not None:
            row = self._persistence.get_investigation(str(inv_uuid))
            if row is not None:
                return 200, row

        return 404, format_contract_error(
            "NOT_FOUND", f"Investigation '{inv_uuid}' not found."
        )


def build_investigation_router(controller: InvestigationApiController) -> Any:
    """Create a FastAPI APIRouter mounting /investigations endpoints (lazy import)."""
    from fastapi import APIRouter, Request
    from fastapi.responses import JSONResponse

    router = APIRouter(tags=["Investigations"])

    async def post_investigation(request: Request) -> JSONResponse:
        body = await request.body()
        if len(body) > 65_536:
            return JSONResponse(
                status_code=422,
                content=format_contract_error("VALIDATION_ERROR", "Request payload too large."),
            )
        try:
            import json

            payload = json.loads(body.decode("utf-8"))
        except (UnicodeDecodeError, ValueError):
            return JSONResponse(
                status_code=422,
                content=format_contract_error("VALIDATION_ERROR", "Malformed JSON request body."),
            )
        if not isinstance(payload, dict):
            return JSONResponse(
                status_code=422,
                content=format_contract_error("VALIDATION_ERROR", "JSON body must be an object."),
            )
        status_code, content = await controller.create_investigation(payload)
        return JSONResponse(status_code=status_code, content=content)

    # Resolve lazy-imported FastAPI annotations BEFORE route registration despite
    # module-level `from __future__ import annotations`.
    post_investigation.__annotations__ = {"request": Request, "return": JSONResponse}
    router.post("/investigations")(post_investigation)

    async def get_investigation(investigation_id: str) -> JSONResponse:
        status_code, content = await controller.get_investigation(investigation_id)
        return JSONResponse(status_code=status_code, content=content)

    get_investigation.__annotations__ = {"investigation_id": str, "return": JSONResponse}
    router.get("/investigations/{investigation_id}")(get_investigation)

    return router
