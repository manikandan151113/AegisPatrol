"""Repeat checks of sites an officer chose to watch, with an alert when something changes.

Each repeat is an ordinary passive check with the same safety limits, evidence and scoring. One runs
at a time. Nothing is watched until an officer adds it.
"""

from __future__ import annotations

import asyncio
import json
import logging
from datetime import datetime, timedelta, timezone
from typing import Any

from backend.database.models import Investigation, generate_uuid, utc_now_iso
from backend.database.repositories import AuditLogRepository
from backend.orchestration.facts import load_facts, record_observation
from backend.orchestration.intel import domain_intelligence
from backend.orchestration.models import MonitorAlert, MonitoredSite, SiteObservation
from backend.orchestration.rules_config import RulesConfigError, load_rules
from backend.orchestration.scoring import SCORABLE_INVESTIGATION_STATUSES, ScoringConflict, score_investigation
from backend.orchestration.services import OrchestrationServices

logger = logging.getLogger("aegispatrol.monitoring")
POLL_SECONDS = 60
_LOCK = asyncio.Lock()
_FIELDS = {
    "ips": "IP address", "nameservers": "Nameservers", "mx": "Mail servers", "hosting": "Hosting provider", "registrar": "Registrar",
    "certificate": "TLS certificate", "content_hash": "Page content", "gateways": "Payment gateway", "payees": "Payment identifiers",
    "access_state": "Availability", "final_domain": "Redirect destination", "blacklist_status": "Blacklist status",
    "related_domains": "Related domains",
}


def _in_hours(hours: int) -> str:
    return (datetime.now(timezone.utc) + timedelta(hours=hours)).isoformat()


def _show(value: Any) -> str:
    return (", ".join(str(v) for v in value) if isinstance(value, list) else str(value))[:500]


def compare(old: dict[str, Any], new: dict[str, Any]) -> list[tuple[str, str, str]]:
    """What changed. A value missing on either side means it wasn't collected, so it isn't a change."""
    changes = []
    for key, label in _FIELDS.items():
        before, after = old.get(key), new.get(key)
        # A payee or related domain appearing for the first time matters even though the old list was empty.
        first_seen = key in ("payees", "related_domains") and before == [] and after
        if key in ("content_hash", "payees", "gateways") and "UNAVAILABLE" in (old.get("access_state"), new.get("access_state")):
            continue
        if key == "ips" and set(before or []) & set(after or []):
            continue  # large hosts rotate addresses; only a full move counts
        if (before and after and before != after) or first_seen:
            changes.append((label, _show(before) if before else "None", _show(after)))
    return changes


def _snapshot(db: Any, investigation_id: str) -> dict[str, Any] | None:
    from backend.orchestration.intel import related_sites

    row = db.get(SiteObservation, investigation_id)
    if row is None:
        return None
    data = json.loads(row.data_json)
    extra = data.get("monitor") or {
        "blacklist_status": domain_intelligence(db, row.domain)["blacklist_status"],
        "related_domains": [r["domain"] for r in related_sites(db, investigation_id) if r["strength"] != "weak"],
    }
    if "monitor" not in data:  # kept, so the next check compares with what was true at this one
        row.data_json = json.dumps({**data, "monitor": extra}, sort_keys=True)
        db.commit()
    return {**data, **extra}


async def check_site(services: OrchestrationServices, site_id: str) -> dict[str, Any]:
    """Run one repeat check now and record any changes."""
    async with _LOCK:
        db = services.session_factory()
        try:
            site = db.get(MonitoredSite, site_id)
            indicator_id, url, previous = site.indicator_id, site.target_url, site.last_investigation_id
            if previous:
                _snapshot(db, previous)
        finally:
            db.close()
        status, content = await services.controller.create_investigation({
            "indicator_id": indicator_id,
            "target_url": url,
            "options": {"capture_screenshot": True, "max_redirects": services.settings.max_redirects,
                        "timeout_seconds": services.settings.investigation_timeout_seconds},
        })
        db = services.session_factory()
        try:
            site = db.get(MonitoredSite, site_id)
            site.last_checked_at, site.next_check_at = utc_now_iso(), _in_hours(site.interval_hours)
            if "error" in content or content.get("status") not in SCORABLE_INVESTIGATION_STATUSES:
                site.last_error = content["error"]["message"] if "error" in content else f"The check ended as {content.get('status')}."
                db.commit()
                return {"status": "FAILED", "error": site.last_error, "changes": []}
            new_id = content["investigation_id"]
            error = None
            try:
                score_investigation(db, new_id, rules_profile=services.settings.risk_rules_profile, evidence_store=services.evidence_store)
            except ScoringConflict as exc:
                error = str(exc)
            inv = db.get(Investigation, new_id)
            record_observation(db, load_facts(db, services.evidence_store, inv), load_rules().gateways)
            before, after = (_snapshot(db, previous) if previous else None), _snapshot(db, new_id)
            changes = compare(before, after) if before and after else []
            for label, old, new in changes:
                db.add(MonitorAlert(id=generate_uuid(), site_id=site_id, investigation_id=new_id, change_type=label, old_value=old, new_value=new))
            site = db.get(MonitoredSite, site_id)
            site.last_investigation_id, site.last_error = new_id, error
            db.commit()
            AuditLogRepository(db).log_event(
                actor_type="system", actor_id="monitoring", action="MONITOR_CHECK_COMPLETED", entity_type="monitored_sites",
                entity_id=site_id, details={"investigation_id": new_id, "changes": [c[0] for c in changes]},
            )
            return {"status": content["status"], "investigation_id": new_id, "error": error,
                    "changes": [{"change_type": c, "old_value": o, "new_value": n} for c, o, n in changes]}
        finally:
            db.close()


def due_sites(services: OrchestrationServices) -> list[str]:
    db = services.session_factory()
    try:
        rows = db.query(MonitoredSite).filter(MonitoredSite.active == 1).all()
        now = datetime.now(timezone.utc)
        return [r.id for r in rows if datetime.fromisoformat(r.next_check_at.replace("Z", "+00:00")) <= now]
    finally:
        db.close()


async def run_forever(services: OrchestrationServices, poll_seconds: float = POLL_SECONDS) -> None:
    while True:
        await asyncio.sleep(poll_seconds)
        try:
            for site_id in due_sites(services):
                try:
                    await check_site(services, site_id)
                except Exception as exc:
                    logger.exception("Monitoring check failed for %s", site_id)
                    _postpone(services, site_id, exc)
        except Exception:
            logger.exception("Monitoring round failed")


def _postpone(services: OrchestrationServices, site_id: str, exc: Exception) -> None:
    """Wait for the next slot after a crash, rather than retrying every minute."""
    db = services.session_factory()
    try:
        site = db.get(MonitoredSite, site_id)
        if site is not None:
            message = str(exc) if isinstance(exc, RulesConfigError) else "The check stopped unexpectedly. See the backend log."
            site.last_error, site.next_check_at = message, _in_hours(site.interval_hours)
            db.commit()
    finally:
        db.close()
