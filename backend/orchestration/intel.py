"""Local intelligence: imported lists, blacklist status and links between sites.

Lists come only from files an officer imports, each under a named source. A match is a lead for
the officer, never proof of fraud on its own.
"""

from __future__ import annotations

import csv
import io
import ipaddress
import json
import re
from datetime import datetime, timezone
from typing import Any

import pandas as pd
from sqlalchemy import func
from sqlalchemy.orm import Session

from backend.database.models import (
    Complaint, DomainRecord, Indicator, Investigation, OfficerReview, generate_uuid, utc_now_iso,
)
from backend.intelligence.normalization import normalize_domain
from backend.orchestration.models import IntelEntry, SiteObservation
from backend.orchestration.planner import registered_domain
from backend.orchestration.provisional_rules import site_domain

LIST_TYPES = ("BLACKLISTED", "SUSPECTED", "UNDER_MONITORING", "PREVIOUSLY_ACTIONED", "WHITELISTED")
RELIABILITY = ("HIGH", "MEDIUM", "LOW", "UNKNOWN")
MAX_ROWS = 100_000
_DOMAIN = re.compile(r"^(?=.{4,253}$)(?:[a-z0-9_](?:[a-z0-9\-_]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9\-]{1,62}$")
_COLUMNS = {
    "domain": ("domain", "domain_name", "url", "website", "host", "hostname", "indicator"),
    "list_type": ("list_type", "status", "type", "list"),
    "reason": ("reason", "category", "threat", "description", "remarks"),
    "reliability": ("reliability", "confidence"),
    "listed_at": ("listed_at", "date", "date_added", "added", "reported_at"),
}
# Many unrelated sites share these, so a common address or nameserver says little.
_SHARED = re.compile(
    r"cloudflare|akamai|fastly|cloudfront|amazon|awsdns|google|domaincontrol|registrar-servers|hostinger|dns-parking|azure|"
    r"microsoft|vercel|netlify|wixdns|namecheap|bluehost|hostgator|godaddy|squarespace|shopify", re.I,
)


class IntelImportError(Exception):
    pass


def _rows(filename: str, content: bytes) -> list[dict[str, str]]:
    name = filename.lower()
    try:
        if name.endswith(".txt"):
            lines = content.decode("utf-8-sig").splitlines()
            return [{"domain": ln.split("#")[0].strip()} for ln in lines if ln.split("#")[0].strip()]
        if name.endswith(".csv"):
            return [{k.strip().lower(): (v or "").strip() for k, v in r.items() if k}
                    for r in csv.DictReader(io.StringIO(content.decode("utf-8-sig")), restval="")]
        if name.endswith(".xlsx"):
            frame = pd.read_excel(io.BytesIO(content), dtype=str).fillna("")
            return [{str(k).strip().lower(): str(v).strip() for k, v in r.items()} for r in frame.to_dict("records")]
    except Exception as exc:
        raise IntelImportError(f"The file couldn't be read: {type(exc).__name__}.") from exc
    raise IntelImportError("Use a .csv, .xlsx or .txt file.")


def _pick(row: dict[str, str], field: str) -> str:
    return next((row[c] for c in _COLUMNS[field] if row.get(c)), "")


def import_list(
    db: Session, *, filename: str, content: bytes, source: str, imported_by: str, default_type: str = "BLACKLISTED"
) -> dict[str, Any]:
    """Add or update entries. Bad rows are counted and reported, not guessed at."""
    rows = _rows(filename, content)
    if not rows:
        raise IntelImportError("The file has no rows.")
    if len(rows) > MAX_ROWS:
        raise IntelImportError(f"The file has more than {MAX_ROWS:,} rows.")
    if not any(_pick(r, "domain") for r in rows):
        raise IntelImportError("No domain column was found. Name it 'domain', 'url' or 'website'.")
    existing = {(e.domain, e.list_type): e for e in db.query(IntelEntry).filter(IntelEntry.source == source)}
    added = updated = 0
    rejected: list[str] = []
    touched: set[str] = set()
    for n, row in enumerate(rows, start=1):
        domain = normalize_domain(_pick(row, "domain")).split("/")[0]
        kind = _pick(row, "list_type").upper().replace(" ", "_") or default_type
        if not _DOMAIN.match(domain) or kind not in LIST_TYPES:
            rejected.append(f"Row {n}: {'unknown list type' if _DOMAIN.match(domain) else 'not a valid domain'}")
            continue
        reliability = _pick(row, "reliability").upper()
        values = {
            "reason": _pick(row, "reason")[:500] or None,
            "reliability": reliability if reliability in RELIABILITY else "UNKNOWN",
            "listed_at": _pick(row, "listed_at")[:40] or None,
            "imported_at": utc_now_iso(),
            "imported_by": imported_by,
        }
        entry = existing.get((domain, kind))
        if entry is None:
            entry = IntelEntry(id=generate_uuid(), domain=domain, list_type=kind, source=source, **values)
            db.add(entry)
            existing[(domain, kind)] = entry
            added += 1
        else:
            for key, value in values.items():
                setattr(entry, key, value)
            updated += 1
        touched.add(domain)
    db.flush()
    _sync_domain_records(db, touched)
    db.commit()
    return {"source": source, "rows": len(rows), "added": added, "updated": updated,
            "rejected_count": len(rejected), "rejected": rejected[:20]}


_PRIORITY = ("BLACKLISTED", "PREVIOUSLY_ACTIONED", "UNDER_MONITORING", "WHITELISTED")


def _sync_domain_records(db: Session, domains: set[str]) -> None:
    """Keep Person A's domain table in step, so its history check sees the imported status."""
    for domain in domains:
        entries = {e.list_type: e for e in db.query(IntelEntry).filter(IntelEntry.domain == domain)}
        kind = next((k for k in _PRIORITY if k in entries), None)
        if kind is None:
            continue
        record = db.query(DomainRecord).filter(DomainRecord.domain_name == domain).first()
        if record is None:
            db.add(DomainRecord(domain_name=domain, root_domain=registered_domain(domain), status=kind, source=entries[kind].source))
        else:
            record.status, record.source, record.last_seen_at = kind, entries[kind].source, utc_now_iso()


def _entry(e: IntelEntry) -> dict[str, Any]:
    return {"domain": e.domain, "list_type": e.list_type, "source": e.source, "reason": e.reason,
            "reliability": e.reliability, "listed_at": e.listed_at, "imported_at": e.imported_at}


def domain_intelligence(db: Session, host: str, *, exclude_complaint: str | None = None) -> dict[str, Any]:
    """Everything the local sources say about one domain."""
    host = normalize_domain(host)
    names = {host, site_domain(host)}
    entries = db.query(IntelEntry).filter(IntelEntry.domain.in_(names)).all()
    kinds = {e.list_type for e in entries}
    named = (
        db.query(Indicator.id, Indicator.complaint_id)
        .filter(Indicator.indicator_type.in_(("domain", "subdomain")), Indicator.normalized_value.in_(names))
        .all()
    )
    complaints = {row.complaint_id for row in named} - {exclude_complaint}
    actions = (
        db.query(OfficerReview.reviewed_at, OfficerReview.reviewer_id)
        .join(Investigation, Investigation.id == OfficerReview.investigation_id)
        .join(SiteObservation, SiteObservation.investigation_id == Investigation.id)
        .filter(SiteObservation.domain == site_domain(host), OfficerReview.approved_official_action == 1)
        .all()
    )
    if "BLACKLISTED" in kinds:
        status = "CONFIRMED_BLACKLISTED"
    elif "SUSPECTED" in kinds:
        status = "SUSPECTED"
    elif complaints:
        status = "REPORTED"
    elif db.query(IntelEntry.id).filter(IntelEntry.list_type == "BLACKLISTED").first() is None:
        status = "UNKNOWN"  # no blacklist has been imported, so "not found" would mislead
    else:
        status = "NOT_FOUND"
    related = [
        _entry(e) for e in db.query(IntelEntry).filter(
            IntelEntry.list_type == "BLACKLISTED", IntelEntry.domain.like(f"%.{site_domain(host)}")).limit(20)
        if e.domain not in names
    ]
    return {
        "domain": host,
        "blacklist_status": status,
        "entries": [_entry(e) for e in entries],
        "whitelisted": "WHITELISTED" in kinds,
        "other_complaint_count": len(complaints),
        "other_complaints": [
            c.external_reference_id or c.id for c in db.query(Complaint).filter(Complaint.id.in_(complaints)).limit(20)
        ] if complaints else [],
        "previous_actions": [{"at": a.reviewed_at, "by": a.reviewer_id} for a in actions]
        + [{"at": e.listed_at or e.imported_at, "by": e.source} for e in entries if e.list_type == "PREVIOUSLY_ACTIONED"],
        "related_blacklisted": related,
        "note": "A list match is a lead to check, not proof of fraud.",
    }


_SEVERITY = ("CONFIRMED_BLACKLISTED", "SUSPECTED", "REPORTED", "NOT_FOUND", "UNKNOWN")


def site_intelligence(db: Session, target_host: str, final_host: str, *, exclude_complaint: str | None = None) -> dict[str, Any]:
    """Sources for the reported host and, if it redirected elsewhere, the host it ended on. The worse one is returned."""
    found = [domain_intelligence(db, h, exclude_complaint=exclude_complaint) for h in dict.fromkeys((target_host, final_host)) if h]
    return min(found, key=lambda i: _SEVERITY.index(i["blacklist_status"]))


def _network(ip: str) -> str:
    try:
        return "" if not ipaddress.ip_address(ip).is_global else ip
    except ValueError:
        return ""


def related_sites(db: Session, investigation_id: str) -> list[dict[str, Any]]:
    """Other checked sites that share something with this one, strongest links first."""
    own = db.get(SiteObservation, investigation_id)
    if own is None:
        return []
    me = json.loads(own.data_json)
    shared_host = any(_SHARED.search(h) for h in me["hosting"] + me["nameservers"])
    found: dict[str, dict[str, Any]] = {}
    rows = db.query(SiteObservation).filter(SiteObservation.domain != own.domain).order_by(SiteObservation.observed_at.desc())
    for row in rows.limit(5000):
        other = json.loads(row.data_json)
        links: list[dict[str, str]] = []

        def add(kind: str, values: Any, strength: str) -> None:
            links.extend({"type": kind, "value": str(v), "strength": strength} for v in sorted(values))

        add("payment_identifier", set(me["payees"]) & set(other["payees"]), "strong")
        if me["certificate"] and me["certificate"] == other["certificate"]:
            add("tls_certificate", [me["certificate"]], "strong")
        if me["content_hash"] and me["content_hash"] == other["content_hash"] and me["content_length"] >= 200:
            add("identical_content", [me["content_hash"][:16]], "strong")
        if other["final_domain"] == own.domain or me["final_domain"] == row.domain:
            add("redirect", [f"{row.domain} / {own.domain}"], "strong")
        both_shared = shared_host or any(_SHARED.search(h) for h in other["hosting"])
        add("ip_address", {i for i in set(me["ips"]) & set(other["ips"]) if _network(i)}, "weak" if both_shared else "medium")
        names = set(me["nameservers"]) & set(other["nameservers"])
        add("nameserver", {n for n in names if _SHARED.search(n)}, "weak")
        add("nameserver", {n for n in names if not _SHARED.search(n)}, "medium")
        if links:
            slot = found.setdefault(row.domain, {"domain": row.domain, "investigation_id": row.investigation_id, "links": []})
            slot["links"].extend(link for link in links if link not in slot["links"])
    order = {"strong": 0, "medium": 1, "weak": 2}
    for item in found.values():
        item["links"].sort(key=lambda link: order[link["strength"]])
        item["strength"] = item["links"][0]["strength"]
        item["blacklist_status"] = domain_intelligence(db, item["domain"])["blacklist_status"]
        item["previously_actioned"] = bool(domain_intelligence(db, item["domain"])["previous_actions"])
    return sorted(found.values(), key=lambda i: (order[i["strength"]], i["domain"]))


def blacklisted_names(db: Session, domain: str, limit: int = 5000) -> list[str]:
    """Blacklisted domains of about the same length, to compare for look-alikes."""
    size = func.length(IntelEntry.domain)
    rows = db.query(IntelEntry.domain).filter(
        IntelEntry.list_type == "BLACKLISTED", IntelEntry.domain != domain, size.between(len(domain) - 3, len(domain) + 3))
    return sorted({r.domain for r in rows.limit(limit)})


def earlier_observation(db: Session, investigation_id: str) -> dict[str, Any] | None:
    own = db.get(SiteObservation, investigation_id)
    if own is None:
        return None
    row = (
        db.query(SiteObservation)
        .filter(SiteObservation.domain == own.domain, SiteObservation.observed_at < own.observed_at)
        .order_by(SiteObservation.observed_at.desc())
        .first()
    )
    return json.loads(row.data_json) if row else None


def domain_age_days(registered_at: str | None, now: datetime | None = None) -> int | None:
    try:
        then = datetime.fromisoformat(str(registered_at).replace("Z", "+00:00"))
    except ValueError:
        return None
    then = then if then.tzinfo else then.replace(tzinfo=timezone.utc)
    return max(0, ((now or datetime.now(timezone.utc)) - then).days)
