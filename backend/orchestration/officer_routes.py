"""Officer tools: classification, consolidated records, notices, intelligence lists and monitoring."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Literal
from urllib.parse import urlsplit

from fastapi import APIRouter, Depends, File, Form, Query, Request, UploadFile
from fastapi.responses import Response
from pydantic import BaseModel, ConfigDict, Field, field_validator
from sqlalchemy import func
from sqlalchemy.orm import Session

from backend.database.connection import get_db
from backend.database.models import Evidence, Indicator, Investigation, RiskAssessment, generate_uuid, utc_now_iso
from backend.database.repositories import AuditLogRepository
from backend.orchestration import intel, monitoring, notices, records
from backend.orchestration.criteria import payment_overview
from backend.orchestration.errors import api_error, conflict, not_found, validation
from backend.orchestration.facts import host_of, load_facts, mail_servers
from backend.orchestration.models import ClassificationReview, IntelEntry, MonitorAlert, MonitoredSite
from backend.orchestration.routes import REVIEWER_ID_RE, get_services
from backend.orchestration.rules_config import RulesConfig, RulesConfigError, load_rules
from backend.orchestration.scoring import SCORABLE_INVESTIGATION_STATUSES
from backend.orchestration.services import OrchestrationServices

router = APIRouter(prefix="/orchestration")
DOCX = "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
XLSX = "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"


def get_rules() -> RulesConfig:
    try:
        return load_rules()
    except RulesConfigError as exc:
        raise api_error(500, "RULES_FILE_INVALID", str(exc)) from None


def _officer(request: Request, services: OrchestrationServices, claimed: str) -> str:
    claimed = claimed.strip()
    if services.auth is not None and claimed != getattr(request.state, "officer_id", None):
        raise api_error(403, "REVIEWER_MISMATCH", "This is recorded under the signed-in officer only.")
    if not REVIEWER_ID_RE.match(claimed):
        raise validation("officer_id", "May contain only letters, digits and . _ @ - (max 128).")
    return claimed


def _audit(db: Session, officer: str, action: str, kind: str, entity_id: str, details: dict[str, Any]) -> None:
    AuditLogRepository(db).log_event(
        actor_type="officer", actor_id=officer, action=action, entity_type=kind, entity_id=entity_id, details=details)


def _investigation(db: Session, investigation_id: str) -> Investigation:
    inv = db.get(Investigation, investigation_id)
    if inv is None:
        raise not_found("Investigation", investigation_id)
    return inv


def _download(content: bytes, media: str, name: str) -> Response:
    return Response(content, media_type=media, headers={
        "Content-Disposition": f'attachment; filename="{name}"', "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff"})


# ------------------------------------------------------------ rules and insights


@router.get("/rules", tags=["Risk Scoring"])
def rules_summary(rules: RulesConfig = Depends(get_rules)):
    return {
        "version": rules.version, "fingerprint": rules.fingerprint, "approval": rules.approval.model_dump(),
        "bands": [{"from": b.from_, "level": b.level} for b in rules.bands], "categories": rules.categories,
        "website_rules": rules.catalogue("website"), "payment_rules": rules.catalogue("payment"),
    }


def _class_dict(r: ClassificationReview) -> dict[str, Any]:
    return {
        "id": r.id, "reviewer_id": r.reviewer_id, "action": r.action, "ai_category": r.ai_category, "final_category": r.final_category,
        "remarks": r.remarks, "evidence_ids": json.loads(r.evidence_ids_json), "flag_verdicts": json.loads(r.flag_verdicts_json),
        "reviewed_at": r.reviewed_at,
    }


def _latest_breakdown(db: Session, investigation_id: str) -> dict[str, Any]:
    row = (
        db.query(RiskAssessment).filter(RiskAssessment.investigation_id == investigation_id)
        .order_by(RiskAssessment.assessed_at.desc()).first()
    )
    return json.loads(row.breakdown_json or "{}") if row else {}


@router.get("/investigations/{investigation_id}/insights", tags=["Orchestration"])
def insights(
    investigation_id: str, db: Session = Depends(get_db), services: OrchestrationServices = Depends(get_services),
    rules: RulesConfig = Depends(get_rules),
):
    """Payment table, blacklist status, hosting details, linked sites and classification history."""
    inv = _investigation(db, investigation_id)
    facts = load_facts(db, services.evidence_store, inv)
    breakdown = _latest_breakdown(db, investigation_id)
    flags = {r["criterion_code"]: r["status"] for r in breakdown.get("payment_risk", {}).get("contributing_rules", [])}
    own = db.query(Indicator.complaint_id).filter(Indicator.id == inv.indicator_id).scalar()
    history = (
        db.query(ClassificationReview).filter(ClassificationReview.investigation_id == investigation_id)
        .order_by(ClassificationReview.reviewed_at.desc()).all()
    )
    dns, rdap, tls = facts.dns or {}, facts.rdap or {}, facts.tls or {}
    site = db.query(MonitoredSite).filter(MonitoredSite.target_url == inv.target_url, MonitoredSite.active == 1).first()
    return {
        "categories": rules.categories,
        "ai_category": records.ai_category(breakdown, rules),
        "verification": records.verification_state(history[0] if history else None),
        "classifications": [_class_dict(r) for r in history],
        "payment": payment_overview(facts, rules, flags),
        "intelligence": intel.site_intelligence(db, host_of(inv.target_url), host_of(facts.final_url), exclude_complaint=own),
        "related_sites": intel.related_sites(db, investigation_id),
        "infrastructure": {
            "ips": dns.get("A", []) + dns.get("AAAA", []), "nameservers": dns.get("NS", []), "mail_servers": mail_servers(facts),
            "registrar": rdap.get("registrar"), "registered_at": rdap.get("registered_at"), "expires_at": rdap.get("expires_at"),
            "domain_age_days": intel.domain_age_days(rdap.get("registered_at")),
            "hosting": sorted({a["organization"] for a in facts.asns if a.get("organization")}),
            "asn": sorted({a["asn"] for a in facts.asns if a.get("asn") not in (None, "UNKNOWN")}),
            "abuse_contacts": facts.abuse_contacts, "certificate_issuer": tls.get("issuer"), "certificate_expires": tls.get("valid_until"),
        },
        "monitored": site is not None,
    }


# ------------------------------------------------------------------ classification


class ClassificationAction(str, Enum):
    ACCEPT = "ACCEPT"
    REJECT = "REJECT"
    MODIFY = "MODIFY"
    FURTHER_EXAMINATION = "FURTHER_EXAMINATION"
    BENIGN = "BENIGN"


class ClassificationCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    officer_id: str = Field(min_length=1, max_length=128)
    action: ClassificationAction
    category: str | None = Field(default=None, max_length=64)
    remarks: str = Field(min_length=1, max_length=4000)
    evidence_ids: list[str] = Field(default=[], max_length=100)
    flag_verdicts: dict[str, Literal["CONFIRMED", "REJECTED"]] = Field(default={}, max_length=200)

    @field_validator("remarks")
    @classmethod
    def _remarks(cls, v: str) -> str:
        if not v.strip():
            raise ValueError("Remarks must not be empty.")
        return v.strip()


@router.post("/investigations/{investigation_id}/classification", status_code=201, tags=["Officer Review"])
def classify(
    investigation_id: str, body: ClassificationCreate, request: Request, db: Session = Depends(get_db),
    services: OrchestrationServices = Depends(get_services), rules: RulesConfig = Depends(get_rules),
):
    officer = _officer(request, services, body.officer_id)
    inv = _investigation(db, investigation_id)
    if inv.status not in SCORABLE_INVESTIGATION_STATUSES:
        raise conflict(f"Cannot classify an investigation with status {inv.status}.")
    breakdown = _latest_breakdown(db, investigation_id)
    suggested = records.ai_category(breakdown, rules)
    final = None
    if body.action == ClassificationAction.ACCEPT:
        if suggested is None:
            raise conflict("There is no AI classification to accept. Choose a category instead.")
        final = suggested
    elif body.action == ClassificationAction.MODIFY:
        if body.category not in rules.categories:
            raise validation("category", "Choose one of the listed website categories.")
        final = body.category
    elif body.action == ClassificationAction.BENIGN:
        final = "BENIGN"
    known = {e.id for e in db.query(Evidence.id).filter(Evidence.investigation_id == inv.id)}
    if set(body.evidence_ids) - known:
        raise validation("evidence_ids", "Some evidence doesn't belong to this check.")
    present = {r["criterion_code"] for part in ("website_risk", "payment_risk")
               for r in breakdown.get(part, {}).get("contributing_rules", []) if r["status"] == "PRESENT"}
    if set(body.flag_verdicts) - present:
        raise validation("flag_verdicts", "Only red flags raised on this check can be confirmed or rejected.")
    row = ClassificationReview(
        id=generate_uuid(), investigation_id=inv.id, reviewer_id=officer, action=body.action.value, ai_category=suggested,
        final_category=final, remarks=body.remarks, evidence_ids_json=json.dumps(sorted(set(body.evidence_ids))),
        flag_verdicts_json=json.dumps(body.flag_verdicts, sort_keys=True), reviewed_at=utc_now_iso(),
    )
    db.add(row)
    db.commit()
    _audit(db, officer, "CLASSIFICATION_REVIEWED", "classification_reviews", row.id,
           {"investigation_id": inv.id, "action": row.action, "ai_category": suggested, "final_category": final})
    return _class_dict(row)


# ------------------------------------------------------------- records and notices


@router.get("/records", tags=["Records"])
def list_records(
    db: Session = Depends(get_db), services: OrchestrationServices = Depends(get_services), rules: RulesConfig = Depends(get_rules),
):
    return {"columns": records.COLUMNS, "records": records.list_records(db, services.evidence_store, rules)}


@router.get("/records/export", tags=["Records"])
def export_records(
    request: Request, format: Literal["csv", "xlsx"] = "xlsx", db: Session = Depends(get_db),
    services: OrchestrationServices = Depends(get_services), rules: RulesConfig = Depends(get_rules),
):
    rows = [list(r["values"].values()) for r in records.list_records(db, services.evidence_store, rules)]
    _audit(db, getattr(request.state, "officer_id", None) or "local", "RECORDS_EXPORTED", "records", format, {"rows": len(rows)})
    name = f"aegispatrol-records-{datetime.now(timezone.utc):%Y%m%d-%H%M}.{format}"
    if format == "csv":
        return _download(records.to_csv(records.COLUMNS, rows), "text/csv; charset=utf-8", name)
    return _download(records.to_xlsx(records.COLUMNS, rows, "Records"), XLSX, name)


@router.get("/investigations/{investigation_id}/notice", tags=["Records"])
async def draft_notice(
    investigation_id: str, request: Request, format: Literal["docx", "pdf"] = "docx", db: Session = Depends(get_db),
    services: OrchestrationServices = Depends(get_services), rules: RulesConfig = Depends(get_rules),
):
    inv = _investigation(db, investigation_id)
    try:
        blocks = notices.build_notice(db, services.evidence_store, rules, inv)
    except notices.NoticeNotAllowed as exc:
        raise conflict(str(exc)) from None
    try:
        content = await notices.to_pdf(blocks) if format == "pdf" else notices.to_docx(blocks)
    except Exception:
        raise api_error(503, "NOTICE_NOT_CREATED", "The PDF couldn't be created. Try the Word version.") from None
    _audit(db, getattr(request.state, "officer_id", None) or "local", "NOTICE_DRAFTED", "investigations", inv.id, {"format": format})
    return _download(content, DOCX if format == "docx" else "application/pdf", f"DRAFT-notice-{inv.id[:8]}.{format}")


# --------------------------------------------------------------- intelligence lists


@router.post("/intel/import", status_code=201, tags=["Intelligence"])
async def import_intel(
    request: Request, file: UploadFile = File(...), source: str = Form(min_length=2, max_length=120),
    officer_id: str = Form(min_length=1, max_length=128), list_type: str = Form("BLACKLISTED"),
    db: Session = Depends(get_db), services: OrchestrationServices = Depends(get_services),
):
    officer = _officer(request, services, officer_id)
    if list_type not in intel.LIST_TYPES:
        raise validation("list_type", f"Choose one of: {', '.join(intel.LIST_TYPES)}.")
    if not source.strip():
        raise validation("source", "Say where this list came from.")
    try:
        result = intel.import_list(db, filename=file.filename or "", content=await file.read(), source=source.strip(),
                                   imported_by=officer, default_type=list_type)
    except intel.IntelImportError as exc:
        raise validation("file", str(exc)) from None
    _audit(db, officer, "INTEL_LIST_IMPORTED", "intel_entries", result["source"][:64], {k: v for k, v in result.items() if k != "rejected"})
    return result


@router.get("/intel", tags=["Intelligence"])
def intel_sources(db: Session = Depends(get_db)):
    rows = (
        db.query(IntelEntry.source, IntelEntry.list_type, func.count(IntelEntry.id), func.max(IntelEntry.imported_at))
        .group_by(IntelEntry.source, IntelEntry.list_type).order_by(IntelEntry.source).all()
    )
    return [{"source": s, "list_type": t, "domains": n, "imported_at": at} for s, t, n, at in rows]


@router.get("/intel/lookup", tags=["Intelligence"])
def intel_lookup(domain: str = Query(min_length=3, max_length=253), db: Session = Depends(get_db)):
    return intel.domain_intelligence(db, domain)


# ---------------------------------------------------------------------- monitoring


class MonitorCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    investigation_id: str = Field(min_length=1, max_length=64)
    officer_id: str = Field(min_length=1, max_length=128)
    interval_hours: int = Field(default=24, ge=1, le=720)


class OfficerOnly(BaseModel):
    model_config = ConfigDict(extra="forbid")

    officer_id: str = Field(min_length=1, max_length=128)


def _site_dict(s: MonitoredSite) -> dict[str, Any]:
    return {"id": s.id, "target_url": s.target_url, "interval_hours": s.interval_hours, "active": bool(s.active), "added_by": s.added_by,
            "last_investigation_id": s.last_investigation_id, "last_checked_at": s.last_checked_at, "last_error": s.last_error,
            "next_check_at": s.next_check_at}


def _alert_dict(a: MonitorAlert, url: str) -> dict[str, Any]:
    return {"id": a.id, "site_id": a.site_id, "target_url": url, "investigation_id": a.investigation_id, "change_type": a.change_type,
            "old_value": a.old_value, "new_value": a.new_value, "created_at": a.created_at,
            "acknowledged_by": a.acknowledged_by, "acknowledged_at": a.acknowledged_at}


def _alerts(db: Session, limit: int) -> list[dict[str, Any]]:
    rows = (
        db.query(MonitorAlert, MonitoredSite.target_url).join(MonitoredSite, MonitoredSite.id == MonitorAlert.site_id)
        .order_by(MonitorAlert.created_at.desc()).limit(limit).all()
    )
    return [_alert_dict(a, url) for a, url in rows]


@router.get("/monitoring", tags=["Monitoring"])
def monitoring_overview(db: Session = Depends(get_db), services: OrchestrationServices = Depends(get_services)):
    sites = db.query(MonitoredSite).filter(MonitoredSite.active == 1).order_by(MonitoredSite.added_at.desc()).all()
    return {"scheduler_enabled": services.settings.monitoring_enabled, "sites": [_site_dict(s) for s in sites], "alerts": _alerts(db, 200)}


@router.post("/monitoring", status_code=201, tags=["Monitoring"])
def monitor_site(
    body: MonitorCreate, request: Request, db: Session = Depends(get_db), services: OrchestrationServices = Depends(get_services),
):
    officer = _officer(request, services, body.officer_id)
    inv = _investigation(db, body.investigation_id)
    if inv.status not in SCORABLE_INVESTIGATION_STATUSES or urlsplit(inv.target_url).scheme not in ("http", "https"):
        raise conflict("Only a site that was checked successfully can be monitored.")
    site = db.query(MonitoredSite).filter(MonitoredSite.target_url == inv.target_url).first()
    if site is None:
        site = MonitoredSite(id=generate_uuid(), indicator_id=inv.indicator_id, target_url=inv.target_url, added_by=officer,
                             last_investigation_id=inv.id, last_checked_at=inv.completed_at)
        db.add(site)
    site.active, site.interval_hours = 1, body.interval_hours
    site.next_check_at = monitoring._in_hours(body.interval_hours)
    db.commit()
    _audit(db, officer, "MONITORING_STARTED", "monitored_sites", site.id, {"interval_hours": body.interval_hours})
    return _site_dict(site)


def _site(db: Session, site_id: str) -> MonitoredSite:
    site = db.get(MonitoredSite, site_id)
    if site is None or not site.active:
        raise not_found("Monitored site", site_id)
    return site


@router.post("/monitoring/{site_id}/stop", tags=["Monitoring"])
def stop_monitoring(
    site_id: str, body: OfficerOnly, request: Request, db: Session = Depends(get_db), services: OrchestrationServices = Depends(get_services),
):
    officer = _officer(request, services, body.officer_id)
    site = _site(db, site_id)
    site.active = 0
    db.commit()
    _audit(db, officer, "MONITORING_STOPPED", "monitored_sites", site.id, {})
    return _site_dict(site)


@router.post("/monitoring/{site_id}/check", tags=["Monitoring"])
async def check_now(site_id: str, db: Session = Depends(get_db), services: OrchestrationServices = Depends(get_services)):
    _site(db, site_id)
    db.close()  # the check opens its own sessions
    return await monitoring.check_site(services, site_id)


@router.post("/monitoring/alerts/{alert_id}/acknowledge", tags=["Monitoring"])
def acknowledge(
    alert_id: str, body: OfficerOnly, request: Request, db: Session = Depends(get_db), services: OrchestrationServices = Depends(get_services),
):
    officer = _officer(request, services, body.officer_id)
    alert = db.get(MonitorAlert, alert_id)
    if alert is None:
        raise not_found("Alert", alert_id)
    if alert.acknowledged_at is None:
        alert.acknowledged_by, alert.acknowledged_at = officer, utc_now_iso()
        db.commit()
        _audit(db, officer, "ALERT_ACKNOWLEDGED", "monitor_alerts", alert.id, {"change_type": alert.change_type})
    return _alert_dict(alert, db.get(MonitoredSite, alert.site_id).target_url)


@router.get("/monitoring/alerts/export", tags=["Monitoring"])
def export_alerts(format: Literal["csv", "xlsx"] = "xlsx", db: Session = Depends(get_db)):
    keys = ["created_at", "target_url", "change_type", "old_value", "new_value", "acknowledged_by", "acknowledged_at", "investigation_id"]
    columns = ["When", "URL", "What changed", "Before", "After", "Acknowledged by", "Acknowledged at", "Check ID"]
    rows = [[a[k] for k in keys] for a in _alerts(db, 10_000)]
    name = f"aegispatrol-alerts-{datetime.now(timezone.utc):%Y%m%d-%H%M}.{format}"
    if format == "csv":
        return _download(records.to_csv(columns, rows), "text/csv; charset=utf-8", name)
    return _download(records.to_xlsx(columns, rows, "Alerts"), XLSX, name)
