"""Sign-in endpoints. Work whether or not AUTH_REQUIRED is on, so the dashboard can ask."""

from __future__ import annotations

from fastapi import APIRouter, Depends, Request
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy.orm import Session

from backend.database.connection import get_db
from backend.database.repositories import AuditLogRepository
from backend.orchestration.errors import api_error
from backend.orchestration.routes import get_services
from backend.orchestration.services import OrchestrationServices

router = APIRouter(tags=["Officer sign-in"])
PUBLIC_PATHS = ("/health", "/auth/config", "/auth/login")


class LoginRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    officer_id: str = Field(min_length=1, max_length=128)
    password: str = Field(min_length=1, max_length=1024)


@router.get("/auth/config")
def auth_config(services: OrchestrationServices = Depends(get_services)):
    return {"auth_required": services.auth is not None}


@router.post("/auth/login")
def login(body: LoginRequest, db: Session = Depends(get_db), services: OrchestrationServices = Depends(get_services)):
    auth = services.auth
    if auth is None:
        raise api_error(404, "AUTH_DISABLED", "Sign-in is turned off on this server.")
    officer_id = body.officer_id.strip()
    wait = auth.locked_for(officer_id)
    if wait:
        raise api_error(429, "TOO_MANY_ATTEMPTS", f"Too many wrong passwords. Try again in {wait} seconds.")
    result = auth.login(officer_id, body.password)
    audit = AuditLogRepository(db)
    if result is None:
        audit.log_event(actor_type="officer", actor_id=officer_id[:128], action="SIGN_IN_FAILED")
        raise api_error(401, "INVALID_CREDENTIALS", "Officer ID or password is wrong.")
    token, expires_at = result
    audit.log_event(actor_type="officer", actor_id=officer_id, action="SIGNED_IN")
    return {"token": token, "officer_id": officer_id, "expires_at": expires_at}


@router.get("/auth/me")
def me(request: Request, services: OrchestrationServices = Depends(get_services)):
    return {"auth_required": services.auth is not None, "officer_id": getattr(request.state, "officer_id", None)}
