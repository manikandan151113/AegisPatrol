"""Reads what one check recorded, from evidence that still matches its hash.

Scoring, the consolidated record, infrastructure links and monitoring all use this one view, so
they can't disagree about what was seen. Anything missing or altered is None, never a guess.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit

from sqlalchemy.orm import Session

from backend.database.models import Evidence, Finding, Investigation
from backend.evidence import EvidenceStore
from backend.orchestration.classifier import html_to_text
from backend.orchestration.evidence import verify_evidence_row
from backend.orchestration.models import SiteObservation
from backend.orchestration.provisional_rules import site_domain

PAYEE_TYPES = {"upi_id": "UPI", "bank_account_candidate": "Bank transfer", "crypto_wallet_candidate": "Cryptocurrency"}


def host_of(url: str | None) -> str:
    try:
        return (urlsplit(url or "").hostname or "").lower().removeprefix("www.")
    except ValueError:
        return ""


@dataclass
class Facts:
    investigation_id: str
    target_url: str
    checked_at: str
    findings: dict[str, dict[str, Any]] = field(default_factory=dict)
    readable: bool | None = None  # None: checked before this was recorded
    access_state: str | None = None
    http_status: int | None = None
    final_url: str = ""
    title: str | None = None
    text: str | None = None
    text_evidence_id: str | None = None
    payment: list[dict[str, Any]] | None = None
    payment_evidence_id: str | None = None
    dns: dict[str, list[str]] | None = None
    dns_evidence_id: str | None = None
    rdap: dict[str, Any] | None = None
    rdap_evidence_id: str | None = None
    asns: list[dict[str, Any]] = field(default_factory=list)
    tls: dict[str, Any] | None = None
    abuse_contacts: list[str] = field(default_factory=list)

    @property
    def domain(self) -> str:
        return site_domain(host_of(self.final_url or self.target_url))

    @property
    def target_domain(self) -> str:
        return site_domain(host_of(self.target_url))

    def payees(self, *types: str) -> list[str]:
        wanted = types or tuple(PAYEE_TYPES)
        return sorted({str(i["normalized_value"]) for i in self.payment or [] if i.get("indicator_type") in wanted})

    def of_type(self, kind: str) -> list[dict[str, Any]]:
        return [i for i in self.payment or [] if i.get("indicator_type") == kind]


def _loads(raw: str | bytes | None, default: Any) -> Any:
    try:
        return json.loads(raw) if raw else default
    except ValueError:
        return default


def load_facts(db: Session, store: EvidenceStore | None, inv: Investigation) -> Facts:
    facts = Facts(inv.id, inv.target_url, inv.started_at, final_url=inv.target_url)
    for f in db.query(Finding).filter(Finding.investigation_id == inv.id).all():
        facts.findings[f.criterion_code] = {"status": f.status, "details": _loads(f.details_json, {}) or {}}
    details = lambda code: (facts.findings.get(code) or {}).get("details") or {}  # noqa: E731
    facts.title = details("WEB_PAGE_TITLE").get("page_title")
    access = facts.findings.get("WEB_PAGE_ACCESS")
    if access:
        facts.readable = access["status"] == "PRESENT"
        facts.access_state, facts.http_status = access["details"].get("access_state"), access["details"].get("http_status")
    hops = details("WEB_REDIRECT_CHAIN").get("hops") or []
    facts.final_url = access and access["details"].get("final_url") or (hops[-1].get("to_url") if hops else None) or inv.target_url

    if store is None:
        return facts
    content: dict[str, tuple[bytes, str]] = {}
    for row in db.query(Evidence).filter(Evidence.investigation_id == inv.id).all():
        if row.artifact_type not in content and row.artifact_type != "screenshot":
            if verify_evidence_row(store, row)["status"] == "VERIFIED":
                content[row.artifact_type] = (store.read_bytes_safe(row.storage_path), row.id)
    if "html_snapshot" in content:
        raw, facts.text_evidence_id = content["html_snapshot"]
        facts.text = html_to_text(raw)
    if "payment_analysis_json" in content:
        raw, evidence_id = content["payment_analysis_json"]
        indicators = _loads(raw, {})
        if isinstance(indicators, dict) and isinstance(indicators.get("indicators"), list):
            facts.payment, facts.payment_evidence_id = indicators["indicators"], evidence_id
    if "dns_record" in content:
        raw, facts.dns_evidence_id = content["dns_record"]
        facts.dns = {
            r["record_type"]: sorted(v.lower().rstrip(".") for v in r.get("values") or [])
            for r in _loads(raw, {}).get("records", []) if r.get("status") == "COMPLETED"
        }
    if "whois_record" in content:
        raw, facts.rdap_evidence_id = content["whois_record"]
        data = _loads(raw, {})
        facts.asns = data.get("asn_records") or []
        # Hosting (IP) contacts first: the host can take a page down fastest.
        rows = sorted(data.get("rdap_records", []), key=lambda r: r.get("target_type") != "ip")
        facts.abuse_contacts = list(dict.fromkeys(e for r in rows for e in r.get("abuse_contacts") or []))
        facts.rdap = next(
            (r for r in data.get("rdap_records", []) if r.get("target_type") == "domain" and r.get("status") == "COMPLETED"), None
        )
    if "tls_certificate" in content:
        facts.tls = _loads(content["tls_certificate"][0], None)
    return facts


def mail_servers(facts: Facts) -> list[str]:
    """MX hosts without the "0 ." record that means a domain takes no mail."""
    return [m for m in (facts.dns or {}).get("MX", []) if "." in m]


def gateways_named(facts: Facts, known: dict[str, list[str]]) -> list[str]:
    return sorted({str(i["normalized_value"]).lower() for i in facts.of_type("payment_provider_ref")} & set(known))


def summary(facts: Facts, known_gateways: dict[str, list[str]]) -> dict[str, Any]:
    dns, rdap, tls = facts.dns or {}, facts.rdap or {}, facts.tls or {}
    text = " ".join((facts.text or "").lower().split())
    return {
        "ips": sorted(dns.get("A", []) + dns.get("AAAA", [])),
        "nameservers": dns.get("NS", []),
        "mx": mail_servers(facts),
        "registrar": rdap.get("registrar"),
        "hosting": sorted({a["organization"] for a in facts.asns if a.get("organization")}),
        "asn": sorted({a["asn"] for a in facts.asns if a.get("asn") not in (None, "UNKNOWN")}),
        "certificate": tls.get("sha256_fingerprint"),
        "gateways": gateways_named(facts, known_gateways),
        "payees": facts.payees(),
        "title": facts.title,
        "content_hash": hashlib.sha256(text.encode()).hexdigest() if text and facts.readable is not False else None,
        "content_length": len(text),
        "access_state": facts.access_state,
        "final_domain": facts.domain,
    }


def record_observation(db: Session, facts: Facts, known_gateways: dict[str, list[str]]) -> dict[str, Any]:
    """Store the comparison summary for this check once; later calls return the stored one."""
    row = db.get(SiteObservation, facts.investigation_id)
    if row is None:
        data = summary(facts, known_gateways)
        db.add(SiteObservation(investigation_id=facts.investigation_id, domain=facts.target_domain,
                               observed_at=facts.checked_at, data_json=json.dumps(data, sort_keys=True)))
        db.commit()
        return data
    return json.loads(row.data_json)
