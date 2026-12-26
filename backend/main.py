import uuid
from fastapi import FastAPI, Request, HTTPException
from fastapi.responses import JSONResponse
from fastapi.exceptions import RequestValidationError
from backend.database.connection import init_db
from backend.database.models import utc_now_iso
from backend.api import complaints, intelligence, risk

app = FastAPI(
    title="AegisPatrol Core Intelligence Engine",
    version="0.1.0",
    description="Person A - Complaint Ingestion, Indicator Extraction, Historical Correlation & Deterministic Risk Engine",
)

@app.on_event("startup")
def on_startup():
    init_db()

# Standard Error Contract Envelope (per 05_API_CONTRACT.md)
@app.exception_handler(HTTPException)
async def http_exception_handler(request: Request, exc: HTTPException):
    detail = exc.detail if isinstance(exc.detail, dict) else {"code": "HTTP_ERROR", "message": str(exc.detail)}
    return JSONResponse(
        status_code=exc.status_code,
        content={
            "error": {
                "code": detail.get("code", "HTTP_ERROR"),
                "message": detail.get("message", "Request failed."),
                "details": detail.get("details", []),
                "request_id": str(uuid.uuid4()),
                "timestamp": utc_now_iso(),
            }
        },
    )

@app.exception_handler(RequestValidationError)
async def validation_exception_handler(request: Request, exc: RequestValidationError):
    details = [
        {"field": ".".join(str(x) for x in err["loc"]), "reason": err["msg"]}
        for err in exc.errors()
    ]
    return JSONResponse(
        status_code=422,
        content={
            "error": {
                "code": "VALIDATION_ERROR",
                "message": "Request validation failed.",
                "details": details,
                "request_id": str(uuid.uuid4()),
                "timestamp": utc_now_iso(),
            }
        },
    )

# Mount routers under both /api/v1 (contract) and /api (assignment convenience)
for prefix in ("/api/v1", "/api"):
    app.include_router(complaints.router, prefix=prefix)
    app.include_router(intelligence.router, prefix=prefix)
    app.include_router(risk.router, prefix=prefix)

@app.get("/api/v1/health", tags=["Health"])
@app.get("/api/health", tags=["Health"])
def health_check():
    return {
        "status": "healthy",
        "service": "aegispatrol-core-intelligence-engine",
        "timestamp": utc_now_iso(),
    }
