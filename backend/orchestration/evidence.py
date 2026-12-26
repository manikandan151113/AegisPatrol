"""Read-only evidence integrity checks for the officer review step.

Uses Person B's `EvidenceStore.read_bytes_safe` (path validation, no symlinks, size bound)
and recomputes SHA-256 against the hash recorded at capture time. Never modifies evidence.
"""

from __future__ import annotations

import hashlib
from typing import Any

from sqlalchemy.orm import Session

from backend.database.models import Evidence
from backend.evidence import EvidenceSecurityError, EvidenceSizeError, EvidenceStore


def verify_evidence_row(store: EvidenceStore, row: Evidence) -> dict[str, Any]:
    status = "UNVERIFIED"
    reason: str | None = None
    actual: str | None = None
    try:
        content = store.read_bytes_safe(row.storage_path)
        actual = hashlib.sha256(content).hexdigest()
        if actual == (row.sha256_hash or "").lower():
            status = "VERIFIED"
        else:
            status = "CORRUPTED"
            reason = "SHA256_MISMATCH"
    except FileNotFoundError:
        reason = "FILE_MISSING"
    except EvidenceSecurityError:
        reason = "UNSAFE_PATH"
    except EvidenceSizeError:
        reason = "FILE_TOO_LARGE"
    except OSError as exc:
        reason = f"READ_ERROR:{type(exc).__name__}"
    return {
        "evidence_id": row.id,
        "artifact_type": row.artifact_type,
        "expected_sha256": row.sha256_hash,
        "actual_sha256": actual,
        "status": status,
        "reason": reason,
    }


def verify_investigation_evidence(db: Session, store: EvidenceStore, investigation_id: str) -> dict[str, Any]:
    rows = db.query(Evidence).filter(Evidence.investigation_id == investigation_id).all()
    reports = [verify_evidence_row(store, r) for r in rows]
    counts = {s: sum(1 for r in reports if r["status"] == s) for s in ("VERIFIED", "CORRUPTED", "UNVERIFIED")}
    if not reports:
        overall = "NOT_AVAILABLE"
    elif counts["CORRUPTED"]:
        overall = "CORRUPTED"
    elif counts["UNVERIFIED"]:
        overall = "PARTIAL" if counts["VERIFIED"] else "UNVERIFIED"
    else:
        overall = "VERIFIED"
    return {"investigation_id": investigation_id, "overall_status": overall, "counts": counts, "reports": reports}
