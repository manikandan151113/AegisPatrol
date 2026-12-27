"""One consolidated row per website check, for the table and the CSV/XLSX export."""

from __future__ import annotations

import csv
import io
import json
from typing import Any

from openpyxl import Workbook
from openpyxl.styles import Font
from sqlalchemy.orm import Session

from backend.database.models import Complaint, Evidence, Indicator, Investigation, OfficerReview, RiskAssessment
from backend.evidence import EvidenceStore
from backend.orchestration.criteria import payment_overview
from backend.orchestration.facts import host_of, load_facts
from backend.orchestration.intel import domain_age_days, site_intelligence
from backend.orchestration.models import ClassificationReview
from backend.orchestration.rules_config import RulesConfig

COLUMNS = [
    "Complaint ID", "URL", "Final URL", "Domain", "Website Type", "Fraud Type", "Blacklist Status", "Blacklist Source",
    "Domain Age (days)", "Hosting/IP", "Payment Mode", "Payment Gateway", "Anonymous Transfer", "Suspicious Payment Indicator",
    "Payment Red Flags", "Website Red Flags", "Red-Flag Percentage", "Risk Score", "Risk Level", "Scoring Status", "AI Confidence",
    "Evidence Available", "Human Verification", "Reviewer Remarks", "Action Recommended", "Date/Time",
]


def latest_classification(db: Session, investigation_id: str) -> ClassificationReview | None:
    return (
        db.query(ClassificationReview)
        .filter(ClassificationReview.investigation_id == investigation_id)
        .order_by(ClassificationReview.reviewed_at.desc())
        .first()
    )


def ai_category(breakdown: dict[str, Any], rules: RulesConfig) -> str | None:
    """The model's fraud type as one of the document's website categories."""
    view = breakdown.get("model_classification")
    if not view or view.get("status") != "OK":
        return None
    category = rules.ai_category_map.get(str(view.get("fraud_type")), "SUSPICIOUS")
    unread = (breakdown.get("page_access") or {}).get("readable") is False
    # Nobody saw the real page, so calling it benign would be a guess.
    return "SUSPICIOUS" if unread and category == "BENIGN" else category


def verification_state(review: ClassificationReview | None) -> str:
    if review is None or review.action == "FURTHER_EXAMINATION":
        return "Pending"
    return "Rejected" if review.action == "REJECT" else "Confirmed"


def recommended_action(review: ClassificationReview | None, decision: OfficerReview | None, level: str | None, blacklist: str) -> str:
    """A suggestion only. Blocking and notices are never suggested before an officer has confirmed the type."""
    state = verification_state(review)
    if state == "Rejected" or (review is not None and review.final_category == "BENIGN"):
        return "Other: no action"
    if state == "Pending":
        return "Verify" if level in ("MEDIUM", "HIGH", "CRITICAL") or blacklist != "NOT_FOUND" else "Monitor"
    if level in ("HIGH", "CRITICAL"):
        return "Block" if decision is not None and decision.approved_official_action else "Notice"
    return "Monitor"


def build_record(
    db: Session, store: EvidenceStore | None, rules: RulesConfig, inv: Investigation, complaint: Complaint
) -> dict[str, Any]:
    facts = load_facts(db, store, inv)
    row = (
        db.query(RiskAssessment).filter(RiskAssessment.investigation_id == inv.id)
        .order_by(RiskAssessment.assessed_at.desc()).first()
    )
    breakdown = json.loads(row.breakdown_json or "{}") if row else {}
    flags = {part: breakdown.get(part, {}).get("contributing_rules", []) for part in ("website_risk", "payment_risk")}
    present = {part: [r["title"] for r in rs if r["status"] == "PRESENT"] for part, rs in flags.items()}
    status = {r["criterion_code"]: r["status"] for r in flags["payment_risk"]}
    overall = breakdown.get("overall") or {}
    pay = payment_overview(facts, rules, status)
    intel = site_intelligence(db, host_of(inv.target_url), host_of(facts.final_url), exclude_complaint=complaint.id)
    review = latest_classification(db, inv.id)
    decision = (
        db.query(OfficerReview).filter(OfficerReview.investigation_id == inv.id)
        .order_by(OfficerReview.reviewed_at.desc()).first()
    )
    view = breakdown.get("model_classification")
    category = review.final_category if review and review.final_category else ai_category(breakdown, rules)
    label = rules.categories.get(category or "", "Not classified")
    if category and verification_state(review) != "Confirmed":
        label += " (AI suggestion)"
    dns, hosting = facts.dns or {}, sorted({a["organization"] for a in facts.asns if a.get("organization")})
    provisional = breakdown.get("configuration_status")
    values = [
        complaint.external_reference_id or complaint.id, inv.target_url, facts.final_url, facts.target_domain, label,
        (view or {}).get("fraud_type"), intel["blacklist_status"],
        ", ".join(sorted({e["source"] for e in intel["entries"] if e["list_type"] in ("BLACKLISTED", "SUSPECTED")})),
        domain_age_days((facts.rdap or {}).get("registered_at")), "; ".join(hosting + dns.get("A", [])),
        ", ".join(pay["payment_modes"]), ", ".join(pay["payment_gateway"]), pay["anonymous_payment"], pay["suspicious_payment"],
        "; ".join(present["payment_risk"]), "; ".join(present["website_risk"]), overall.get("red_flag_percentage"),
        overall.get("score_percentage"), overall.get("risk_level"), provisional, row.model_confidence if row else None,
        "Yes" if db.query(Evidence.id).filter(Evidence.investigation_id == inv.id).first() else "No",
        verification_state(review), review.remarks if review else None,
        recommended_action(review, decision, overall.get("risk_level"), intel["blacklist_status"]), inv.started_at,
    ]
    return {"investigation_id": inv.id, "complaint_id": complaint.id, "values": dict(zip(COLUMNS, values, strict=True))}


def list_records(db: Session, store: EvidenceStore | None, rules: RulesConfig, *, limit: int = 1000) -> list[dict[str, Any]]:
    rows = (
        db.query(Investigation, Complaint)
        .join(Indicator, Indicator.id == Investigation.indicator_id)
        .join(Complaint, Complaint.id == Indicator.complaint_id)
        .order_by(Investigation.started_at.desc())
        .limit(limit)
        .all()
    )
    return [build_record(db, store, rules, inv, complaint) for inv, complaint in rows]


def safe_cell(value: Any) -> Any:
    """Scam-site text must never run as a spreadsheet formula."""
    if isinstance(value, str):
        value = "".join(c for c in value if c >= " " or c == "\n")[:32000]
        if value.lstrip()[:1] in ("=", "+", "-", "@"):
            return "'" + value
    return "" if value is None else value


def to_csv(columns: list[str], rows: list[list[Any]]) -> bytes:
    out = io.StringIO()
    writer = csv.writer(out)
    writer.writerow(columns)
    writer.writerows([safe_cell(v) for v in row] for row in rows)
    return out.getvalue().encode("utf-8-sig")


def to_xlsx(columns: list[str], rows: list[list[Any]], title: str) -> bytes:
    book = Workbook()
    sheet = book.active
    sheet.title = title
    sheet.append(columns)
    for cell in sheet[1]:
        cell.font = Font(bold=True)
        sheet.column_dimensions[cell.column_letter].width = max(14, len(str(cell.value)) + 2)
    for row in rows:
        sheet.append([safe_cell(v) for v in row])
    sheet.freeze_panes = "A2"
    out = io.BytesIO()
    book.save(out)
    return out.getvalue()
