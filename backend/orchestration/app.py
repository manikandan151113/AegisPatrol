"""Integrated AegisPatrol API (Person C composition root).

Run locally (binds to loopback only):

    .venv\\Scripts\\python -m uvicorn backend.orchestration.app:app --host 127.0.0.1 --port 8000

Composition, with zero edits to Person A or Person B files:
- Person A routers: complaints, intelligence, risk  (backend/api/*)
- Person B router:  POST/GET /investigations          (backend/investigation/api_adapter.py)
- Person C routers: orchestration, evidence, reviews  (backend/orchestration/routes.py)
- Person A's error-envelope handlers (backend/main.py) for a single error contract.
"""

from __future__ import annotations

import asyncio
import logging
import uuid
from contextlib import asynccontextmanager, suppress

from fastapi import FastAPI, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from sqlalchemy.exc import IntegrityError

from backend import main as core
from backend.api import complaints, intelligence, risk
from backend.database.connection import init_db
from backend.database.models import utc_now_iso
from backend.investigation.api_adapter import build_investigation_router
from backend.orchestration.auth_routes import PUBLIC_PATHS
from backend.orchestration.auth_routes import router as auth_router
from backend.orchestration.monitoring import run_forever
from backend.orchestration.officer_routes import router as officer_router
from backend.orchestration.routes import router as orchestration_router
from backend.orchestration.services import OrchestrationServices, build_services
from backend.orchestration.settings import load_settings

logger = logging.getLogger("aegispatrol.orchestration")
API_PREFIX = "/api/v1"


def _error(status: int, code: str, message: str) -> JSONResponse:
    return JSONResponse(
        status_code=status,
        content={
            "error": {
                "code": code,
                "message": message,
                "details": [],
                "request_id": str(uuid.uuid4()),
                "timestamp": utc_now_iso(),
            }
        },
    )


def create_app(services: OrchestrationServices | None = None) -> FastAPI:
    services = services or build_services(load_settings())
    settings = services.settings

    @asynccontextmanager
    async def lifespan(_: FastAPI):
        init_db()
        task = asyncio.create_task(run_forever(services)) if settings.monitoring_enabled else None
        try:
            yield
        finally:
            if task is not None:
                task.cancel()
                with suppress(asyncio.CancelledError):
                    await task

    app = FastAPI(
        title="AegisPatrol",
        version="0.1.0",
        description="Integrated local-first cyber patrolling API (Person A + Person B + Person C).",
        lifespan=lifespan,
        # With sign-in on, don't publish the interactive API explorer to anyone who can reach the port.
        docs_url=None if services.auth else "/docs",
        redoc_url=None if services.auth else "/redoc",
        openapi_url=None if services.auth else "/openapi.json",
    )
    app.state.services = services
    public = {f"{API_PREFIX}{p}" for p in PUBLIC_PATHS}

    # Registered before the limits middleware, so it runs inside it (size limits apply first).
    @app.middleware("http")
    async def _require_officer(request: Request, call_next):
        auth = services.auth
        if auth is None or request.method == "OPTIONS" or request.url.path in public:
            return await call_next(request)
        header = request.headers.get("authorization", "")
        token = header[7:].strip() if header[:7].lower() == "bearer " else ""
        session = auth.verify_token(token) if token else None
        if session is None:
            return _error(401, "SIGN_IN_REQUIRED", "Sign in to continue. Your session may have expired.")
        request.state.officer_id = session.officer_id
        return await call_next(request)

    app.add_exception_handler(HTTPException, core.http_exception_handler)
    app.add_exception_handler(RequestValidationError, core.validation_exception_handler)

    @app.exception_handler(IntegrityError)
    async def _duplicate(request: Request, exc: IntegrityError):
        # Two requests raced to insert the same record (e.g. a double-submitted upload). The
        # database constraint kept the data correct; report it as a conflict, not a crash.
        logger.warning("Integrity conflict on %s %s", request.method, request.url.path)
        return _error(409, "DUPLICATE_RECORD", "This record was already saved by another request. Refresh to see it.")

    @app.exception_handler(Exception)
    async def _unhandled(request: Request, exc: Exception):  # never expose stack traces
        logger.exception("Unhandled error on %s %s", request.method, request.url.path)
        return _error(500, "INTERNAL_ERROR", "Unexpected server error.")

    @app.middleware("http")
    async def _limits_and_headers(request: Request, call_next):
        if request.method in ("POST", "PUT", "PATCH"):
            length = request.headers.get("content-length")
            if length is None and request.headers.get("transfer-encoding", "").lower() == "chunked":
                return _error(411, "LENGTH_REQUIRED", "Request body must declare Content-Length.")
            if length is not None:
                try:
                    if int(length) > settings.max_upload_bytes:
                        return _error(413, "PAYLOAD_TOO_LARGE", f"Request body exceeds {settings.max_upload_bytes} bytes.")
                except ValueError:
                    return _error(400, "INVALID_REQUEST", "Invalid Content-Length header.")
        response = await call_next(request)
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("Referrer-Policy", "no-referrer")
        return response

    app.add_middleware(
        CORSMiddleware,
        allow_origins=list(settings.allowed_origins),
        allow_methods=["GET", "POST"],
        allow_headers=["Content-Type", "Authorization"],
        expose_headers=["Content-Disposition"],
        allow_credentials=False,
    )

    for r in (complaints.router, intelligence.router, risk.router):
        app.include_router(r, prefix=API_PREFIX)
    app.include_router(build_investigation_router(services.controller), prefix=API_PREFIX)
    app.include_router(orchestration_router, prefix=API_PREFIX)
    app.include_router(officer_router, prefix=API_PREFIX)
    app.include_router(auth_router, prefix=API_PREFIX)
    app.add_api_route(f"{API_PREFIX}/health", core.health_check, methods=["GET"], tags=["Health"])
    return app


app = create_app()
