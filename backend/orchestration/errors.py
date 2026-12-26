"""Helpers that raise errors in the shared 05_API_CONTRACT.md §1.1 envelope.

Person A's `backend/main.py` exception handler turns these HTTPException details into
`{"error": {code, message, details, request_id, timestamp}}`.
"""

from __future__ import annotations

from fastapi import HTTPException


def api_error(status_code: int, code: str, message: str, details: list[dict[str, str]] | None = None) -> HTTPException:
    return HTTPException(
        status_code=status_code,
        detail={"code": code, "message": message, "details": details or []},
    )


def not_found(what: str, ident: str) -> HTTPException:
    return api_error(404, "NOT_FOUND", f"{what} '{ident}' not found.")


def conflict(message: str) -> HTTPException:
    return api_error(409, "CONFLICT", message)


def validation(field: str, reason: str) -> HTTPException:
    return api_error(422, "VALIDATION_ERROR", "Request validation failed.", [{"field": field, "reason": reason}])
