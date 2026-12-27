"""Draft notices under section 79(3)(b) of the IT Act, as DOCX or PDF.

A draft needs an officer's confirmed website type and evidence that still matches its hashes. The
AI's suggestion alone is never enough. Everything an authorised officer must decide or sign is left
as a [bracketed] blank, and every page says DRAFT. The app never sends a notice.
"""

from __future__ import annotations

import html
import io
import json
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from xml.sax.saxutils import escape

from sqlalchemy.orm import Session

from backend.database.models import Complaint, Evidence, Indicator, Investigation, RiskAssessment
from backend.evidence import EvidenceStore
from backend.orchestration.evidence import verify_investigation_evidence
from backend.orchestration.facts import load_facts
from backend.orchestration.records import latest_classification, verification_state
from backend.orchestration.rules_config import RulesConfig

TEMPLATES_FILE = Path(__file__).resolve().parents[2] / "config" / "notice_templates.json"
BANNER = "DRAFT - NOT ISSUED - FOR REVIEW BY AN AUTHORISED OFFICER"
Block = tuple[str, Any]  # ("h", text), ("p", text), ("li", [text]), ("table", [[cell]])


class NoticeNotAllowed(Exception):
    """The check isn't ready for a notice. The message says why."""


def _clean(value: Any) -> str:
    return "".join(c for c in str(value if value is not None else "") if c >= " " or c == "\n")[:3000]


def _when(value: str) -> str:
    try:
        return f"{datetime.fromisoformat(value.replace('Z', '+00:00')).astimezone(timezone.utc):%Y-%m-%d %H:%M} UTC"
    except ValueError:
        return value


def build_notice(db: Session, store: EvidenceStore, rules: RulesConfig, inv: Investigation) -> list[Block]:
    review = latest_classification(db, inv.id)
    if verification_state(review) != "Confirmed":
        raise NoticeNotAllowed("An officer must confirm the website type before a notice can be drafted.")
    config = json.loads(TEMPLATES_FILE.read_text(encoding="utf-8"))
    template = config["templates"].get(review.final_category)
    if template is None:
        raise NoticeNotAllowed(f"There is no notice template for {rules.categories.get(review.final_category, review.final_category)}.")
    report = verify_investigation_evidence(db, store, inv.id)
    if report["overall_status"] != "VERIFIED":
        raise NoticeNotAllowed("The evidence files don't all match their recorded hashes, so a notice can't be drafted.")

    facts = load_facts(db, store, inv)
    complaint = (
        db.query(Complaint).join(Indicator, Indicator.complaint_id == Complaint.id).filter(Indicator.id == inv.indicator_id).first()
    )
    row = (
        db.query(RiskAssessment).filter(RiskAssessment.investigation_id == inv.id).order_by(RiskAssessment.assessed_at.desc()).first()
    )
    breakdown = json.loads(row.breakdown_json or "{}") if row else {}
    verdicts = json.loads(review.flag_verdicts_json or "{}")
    # Only flags the officer confirmed one by one are stated as reasons.
    confirmed = [
        f"{r['title']}: {r['reason']}"
        for part in ("website_risk", "payment_risk") for r in breakdown.get(part, {}).get("contributing_rules", [])
        if r["status"] == "PRESENT" and verdicts.get(r["criterion_code"]) == "CONFIRMED"
    ]
    cited = set(json.loads(review.evidence_ids_json or "[]"))
    evidence = db.query(Evidence).filter(Evidence.investigation_id == inv.id).order_by(Evidence.collected_at).all()
    evidence = [e for e in evidence if e.id in cited] or evidence
    dns, rdap = facts.dns or {}, facts.rdap or {}
    hosting = ", ".join(sorted({a["organization"] for a in facts.asns if a.get("organization")}))
    urls = [inv.target_url] + ([facts.final_url] if facts.final_url.rstrip("/") != inv.target_url.rstrip("/") else [])
    category = rules.categories[review.final_category]
    blocks: list[Block] = [
        ("title", "Notice under section 79(3)(b) of the Information Technology Act, 2000"),
        ("p", "Read with rule 3(1)(d) of the Information Technology (Intermediary Guidelines and Digital Media Ethics Code) Rules, 2021"),
        ("p", "Notice number: [to be assigned]\nDate of issue: [to be filled in]"),
        ("p", f"To: [Grievance or nodal officer]\n{hosting or rdap.get('registrar') or '[Name of intermediary]'}\n"
              f"Contact found in public registration records: {', '.join(facts.abuse_contacts) or '[to be filled in]'}"),
        ("h", "1. Content this notice is about"),
        ("table", [["Item", "Detail"], *[["Exact URL", u] for u in urls], ["Domain", facts.target_domain],
                   ["IP address", ", ".join(dns.get("A", []) + dns.get("AAAA", [])) or "Not recorded"],
                   ["Hosting provider", hosting or "Not recorded"], ["Registrar", rdap.get("registrar") or "Not recorded"],
                   ["Checked on", _when(inv.started_at)], ["Complaint reference", (complaint.external_reference_id or complaint.id) if complaint else ""]]),
        ("h", "2. Unlawful act"),
        ("p", f"The website was examined and classified by an officer as: {category}. It appears to be used for {template['act']}."),
        ("p", "Reasons confirmed by the officer:"),
        ("li", confirmed or ["[No individual red flags were confirmed. State the reasons here.]"]),
        ("p", f"Officer's remarks: {review.remarks}"),
        ("h", "3. Legal basis"),
        ("p", "Suggested provisions, to be confirmed by a legal officer:"),
        ("li", template["laws"]),
        ("h", "4. Action requested"),
        ("p", "Remove or disable access to the URLs listed in section 1 within [compliance period under the rules in force], "
              "without vitiating the evidence in any manner. Preserve the related records and confirm compliance in writing."),
        ("h", "5. Evidence held"),
        ("table", [["Item", "Collected", "SHA-256"], *[[e.artifact_type.replace("_", " "), _when(e.collected_at), e.sha256_hash] for e in evidence]]),
        ("h", "6. Issuing authority"),
        ("p", "Name: [to be filled in]\nRank and designation: [to be filled in]\nAuthorisation reference: [to be filled in]\nSignature and seal:"),
        ("h", "Checks before issue"),
        ("li", config["common_checks"]),
        ("p", f"Website type confirmed by {review.reviewer_id} on {_when(review.reviewed_at)}. "
              f"Draft generated {datetime.now(timezone.utc):%Y-%m-%d %H:%M} UTC from check {inv.id}."),
    ]
    return blocks


def to_html(blocks: list[Block]) -> str:
    esc = lambda v: html.escape(_clean(v)).replace("\n", "<br>")  # noqa: E731
    body = [f'<p class="banner">{BANNER}</p>']
    for kind, value in blocks:
        if kind == "li":
            body.append("<ul>" + "".join(f"<li>{esc(v)}</li>" for v in value) + "</ul>")
        elif kind == "table":
            rows = "".join("<tr>" + "".join(f"<{'th' if n == 0 else 'td'}>{esc(c)}</{'th' if n == 0 else 'td'}>" for c in r) + "</tr>"
                           for n, r in enumerate(value))
            body.append(f"<table>{rows}</table>")
        else:
            tag = {"title": "h1", "h": "h2"}.get(kind, "p")
            body.append(f"<{tag}>{esc(value)}</{tag}>")
    return (
        '<!DOCTYPE html><html><head><meta charset="utf-8"><title>Draft notice</title><style>'
        "body{font:11pt/1.45 'Times New Roman',serif;color:#000}h1{font-size:15pt;text-align:center}h2{font-size:12pt;margin:14pt 0 4pt;break-after:avoid}"
        ".banner{border:1.5pt solid #000;padding:4pt;text-align:center;font-weight:bold}table{width:100%;border-collapse:collapse}"
        "tr{break-inside:avoid}th,td{border:.5pt solid #444;padding:3pt 5pt;text-align:left;vertical-align:top;overflow-wrap:anywhere}"
        "th:first-child,td:first-child{width:26%}</style></head><body>" + "".join(body) + "</body></html>"
    )


async def to_pdf(blocks: list[Block]) -> bytes:
    """Printed by the Chromium the app already uses, offline and with scripts off."""
    from playwright.async_api import async_playwright

    async with async_playwright() as p:
        browser = await p.chromium.launch(headless=True)
        try:
            context = await browser.new_context(java_script_enabled=False, offline=True)
            page = await context.new_page()
            await page.set_content(to_html(blocks), wait_until="load")
            footer = f'<div style="font-size:8px;width:100%;text-align:center">{BANNER} - page <span class="pageNumber"></span> of <span class="totalPages"></span></div>'
            return await page.pdf(
                format="A4", display_header_footer=True, header_template="<span></span>", footer_template=footer,
                margin={"top": "18mm", "bottom": "20mm", "left": "20mm", "right": "20mm"},
            )
        finally:
            await browser.close()


_W = 'xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"'
_R = "http://schemas.openxmlformats.org/officeDocument/2006/relationships"
_XML = '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'


def _para(text: Any, *, bold: bool = False, size: int = 22, center: bool = False, bullet: bool = False, heading: int = 0) -> str:
    props = (f'<w:pStyle w:val="Heading{heading}"/>' if heading else "") + ("<w:keepNext/>" if heading else "")
    props += '<w:spacing w:after="100"/>' + ('<w:ind w:left="360" w:hanging="200"/>' if bullet else "") + ('<w:jc w:val="center"/>' if center else "")
    run = ("<w:b/>" if bold else "") + f'<w:sz w:val="{size}"/>'
    lines = _clean(("\u2022 " if bullet else "") + str(text if text is not None else "")).split("\n")
    body = "<w:br/>".join(f'<w:t xml:space="preserve">{escape(line)}</w:t>' for line in lines)
    return f"<w:p><w:pPr>{props}</w:pPr><w:r><w:rPr>{run}</w:rPr>{body}</w:r></w:p>"


def _table(rows: list[list[Any]]) -> str:
    total = 9000
    first = 2300
    widths = [first] + [(total - first) // (len(rows[0]) - 1)] * (len(rows[0]) - 1)
    border = "".join(f'<w:{s} w:val="single" w:sz="4" w:space="0" w:color="444444"/>' for s in ("top", "left", "bottom", "right", "insideH", "insideV"))
    out = f'<w:tbl><w:tblPr><w:tblW w:w="{total}" w:type="dxa"/><w:tblBorders>{border}</w:tblBorders><w:tblLayout w:type="fixed"/></w:tblPr><w:tblGrid>'
    out += "".join(f'<w:gridCol w:w="{w}"/>' for w in widths) + "</w:tblGrid>"
    for n, row in enumerate(rows):
        cells = "".join(f'<w:tc><w:tcPr><w:tcW w:w="{w}" w:type="dxa"/></w:tcPr>{_para(c, bold=n == 0, size=19)}</w:tc>' for w, c in zip(widths, row, strict=True))
        out += f"<w:tr><w:trPr><w:cantSplit/></w:trPr>{cells}</w:tr>"
    return out + "</w:tbl>" + _para("")


def to_docx(blocks: list[Block]) -> bytes:
    """A plain Word document written directly, so no extra package is needed."""
    body = [_para(BANNER, bold=True, center=True)]
    for kind, value in blocks:
        if kind == "li":
            body.extend(_para(v, bullet=True) for v in value)
        elif kind == "table":
            body.append(_table(value))
        elif kind in ("title", "h"):
            body.append(_para(value, bold=True, size=28 if kind == "title" else 24, center=kind == "title", heading=1 if kind == "title" else 2))
        else:
            body.append(_para(value))
    section = ('<w:sectPr><w:headerReference w:type="default" r:id="rId1"/><w:pgSz w:w="11906" w:h="16838"/>'
               '<w:pgMar w:top="1300" w:right="1300" w:bottom="1300" w:left="1300" w:header="600" w:footer="600" w:gutter="0"/></w:sectPr>')
    ct = "application/vnd.openxmlformats-officedocument.wordprocessingml"
    styles = "".join(f'<w:style w:type="paragraph" w:styleId="Heading{n}"><w:name w:val="heading {n}"/><w:basedOn w:val="Normal"/><w:pPr><w:outlineLvl w:val="{n - 1}"/></w:pPr></w:style>' for n in (1, 2))
    files = {
        "[Content_Types].xml": f'{_XML}<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Override PartName="/word/document.xml" ContentType="{ct}.document.main+xml"/><Override PartName="/word/styles.xml" ContentType="{ct}.styles+xml"/><Override PartName="/word/header1.xml" ContentType="{ct}.header+xml"/></Types>',
        "_rels/.rels": f'{_XML}<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="{_R}/officeDocument" Target="word/document.xml"/></Relationships>',
        "word/_rels/document.xml.rels": f'{_XML}<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="{_R}/header" Target="header1.xml"/><Relationship Id="rId2" Type="{_R}/styles" Target="styles.xml"/></Relationships>',
        "word/styles.xml": f'{_XML}<w:styles {_W}><w:docDefaults><w:rPrDefault><w:rPr><w:rFonts w:ascii="Times New Roman" w:hAnsi="Times New Roman" w:cs="Times New Roman"/></w:rPr></w:rPrDefault></w:docDefaults><w:style w:type="paragraph" w:default="1" w:styleId="Normal"><w:name w:val="Normal"/></w:style>{styles}</w:styles>',
        "word/header1.xml": f"{_XML}<w:hdr {_W}>{_para(BANNER, size=16, center=True)}</w:hdr>",
        "word/document.xml": f'{_XML}<w:document {_W} xmlns:r="{_R}"><w:body>{"".join(body)}{section}</w:body></w:document>',
    }
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
        for name, content in files.items():
            z.writestr(name, content)
    return out.getvalue()
