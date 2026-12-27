"""Red flags, classification, records, notices, intelligence lists and monitoring. Synthetic data only."""

from __future__ import annotations

import csv
import dataclasses
import io
import json
import zipfile

import pytest
from openpyxl import load_workbook
from PIL import Image

from backend.evidence import AuditLogger
from backend.investigation.infra_rdap import _abuse_contacts
from backend.investigation.person_b_pipeline import PersonBPipeline
from backend.orchestration import monitoring, notices, records
from backend.orchestration.criteria import payment_flags
from backend.orchestration.facts import Facts
from backend.orchestration.intel import domain_age_days
from backend.orchestration.models import MonitoredSite, SiteObservation
from backend.orchestration.rules_config import DEFAULT_RULES_FILE, RulesConfigError, load_rules
from tests.integration.test_person_b_pipeline import _FakeOcrRunner, _FakeWebsiteService
from tests.integration.test_person_c_end_to_end import SYNTH_URL, _run, _upload, env  # noqa: F401

API = "/api/v1/orchestration"
SCAM = (
    "Guaranteed 30% weekly returns on your deposit. Pay now, your account will be blocked within 2 hours. "
    "Enter your Aadhaar number and OTP to continue. Pay Rs 1,499 processing fee first to release your money. "
    "Send a Google Play gift card code or pay 9876543210@ybl or quickgain@upi. "
    "Customer care helpline 98765 43210. This page is a harmless test fixture for automated checks."
)
SAFE = "Opening hours, membership details and events for children. Ask at the front desk for help with borrowing books. " * 3


def _blank_png() -> bytes:
    out = io.BytesIO()
    Image.new("RGB", (64, 64), "white").save(out, "PNG")
    return out.getvalue()


BLANK_PNG = _blank_png()  # no QR code in it


def _set_page(env, text, title="QuickGain Invest"):
    """Point the fake collector at a synthetic page. Nothing touches the network."""
    page = f"<html><head><title>{title}</title></head><body><p>{text}</p></body></html>".encode()
    services, store = env["services"], env["store"]
    services.controller._pipeline = PersonBPipeline(
        evidence_store=store, audit_logger=AuditLogger(store),
        website_service=_FakeWebsiteService(store, html_bytes=page, screenshot_bytes=BLANK_PNG, visible_text=text),
        ocr_runner=_FakeOcrRunner("Welcome"),
    )
    services.settings = dataclasses.replace(services.settings, risk_rules_profile="provisional")


def _check(env, text=SCAM, ref="SYN-1", url=SYNTH_URL, title="QuickGain Invest"):
    _set_page(env, text, title)
    cid = _upload(env["client"], f"Victim used {url}", ref)
    inv_id = _run(env["client"], cid)["investigations"][0]["investigation_id"]
    return cid, inv_id


def _risk(env, inv_id):
    return env["client"].get(f"{API}/investigations/{inv_id}").json()["risk_assessments"][0]


def _flags(risk, part, status="PRESENT"):
    return {r["criterion_code"] for r in risk[part]["contributing_rules"] if r["status"] == status}


def _classify(env, inv_id, **kw):
    body = {"officer_id": "officer.test", "action": "MODIFY", "category": "FAKE_INVESTMENT", "remarks": "Checked by hand."} | kw
    return env["client"].post(f"{API}/investigations/{inv_id}/classification", json=body)


# ------------------------------------------------------------------ scoring


def test_scam_page_scores_high_and_plain_page_scores_low(env):
    _, scam = _check(env)
    risk = _risk(env, scam)
    assert {"WEB_09_UNREALISTIC_OFFER", "WEB_10_URGENT_DEMAND", "WEB_11_SENSITIVE_REQUEST", "WEB_17_FAKE_SUPPORT"} <= _flags(risk, "website_risk")
    assert {"PAY_01_ANONYMOUS_TRANSFER", "PAY_02_PERSONAL_ACCOUNT", "PAY_05_MULTIPLE_PAYEES", "PAY_12_GIFT_CARD",
            "PROV_PAY_01_SECRET_REQUEST", "PROV_PAY_03_ADVANCE_FEE"} <= _flags(risk, "payment_risk")
    overall = risk["overall"]
    assert overall["risk_level"] in ("HIGH", "CRITICAL"), overall
    assert overall["red_flag_count"] == len(_flags(risk, "website_risk") | _flags(risk, "payment_risk"))
    assert risk["configuration_status"] == "PROVISIONAL" and "provisional" in risk["scoring_version"]

    _, safe = _check(env, SAFE, "SYN-2", "https://town-library.example.org/", "Town Library")
    risk = _risk(env, safe)
    assert not _flags(risk, "website_risk") and not _flags(risk, "payment_risk"), risk
    assert risk["overall"]["risk_level"] == "LOW"


def test_safety_advice_is_not_a_red_flag(env):
    text = "Never share your OTP, CVV or UPI PIN. We will not ask you to pay by gift card. Beware of guaranteed returns. " * 3
    _, inv = _check(env, text, "SYN-ADVICE", "https://town-library.example.org/", "Town Library")
    risk = _risk(env, inv)
    assert not _flags(risk, "website_risk") and not _flags(risk, "payment_risk")


def _facts(payment, **kw):
    base = {"text": "Pay here.", "title": "Rose Garden Florist", "final_url": "https://rosegarden.example/"}
    return Facts("i", "https://rosegarden.example/", "2026-01-01T00:00:00+00:00", payment=payment, payment_evidence_id="ev", **(base | kw))


def _ind(kind, value, source="html", **meta):
    return {"indicator_type": kind, "normalized_value": value, "source_type": source, "metadata": meta}


@pytest.mark.parametrize(
    ("payment", "extra", "code", "want"),
    [
        ([_ind("crypto_wallet_candidate", "bc1q")], {}, "PAY_11_CRYPTO_ONLY", "PRESENT"),
        ([_ind("crypto_wallet_candidate", "bc1q"), _ind("upi_id", "a@upi")], {}, "PAY_11_CRYPTO_ONLY", "ABSENT"),
        ([_ind("upi_id", "rosegarden@upi")], {}, "PAY_04_UPI_MISMATCH", "ABSENT"),
        ([_ind("upi_id", "zenith@upi")], {}, "PAY_04_UPI_MISMATCH", "PRESENT"),
        ([_ind("upi_uri", "upi://pay", pn="Zenith Traders")], {}, "PAY_03_THIRD_PARTY_ACCOUNT", "PRESENT"),
        ([_ind("upi_uri", "upi://pay", pn="Rose Garden")], {}, "PAY_03_THIRD_PARTY_ACCOUNT", "ABSENT"),
        ([_ind("upi_uri", "upi://pay", "qr_code")], {}, "PAY_13_QR_NO_NAME", "PRESENT"),
        ([_ind("payment_url", "https://razorpay.com/x")], {}, "PAY_06_LINK_TO_OTHER_DOMAIN", "ABSENT"),
        ([_ind("payment_url", "https://odd-pay.example.net/x")], {}, "PAY_06_LINK_TO_OTHER_DOMAIN", "PRESENT"),
        ([_ind("payment_provider_ref", "razorpay"), _ind("payment_url", "https://odd-pay.net/x")], {}, "PAY_09_GATEWAY_MISMATCH", "PRESENT"),
        ([_ind("payment_provider_ref", "razorpay"), _ind("payment_url", "https://rzp.io/x")], {}, "PAY_09_GATEWAY_MISMATCH", "ABSENT"),
        ([_ind("upi_id", "a@upi")], {"final_url": "https://other.example.net/pay"}, "PAY_10_PAGE_ON_OTHER_DOMAIN", "PRESENT"),
        ([_ind("upi_id", "a@upi")], {}, "PAY_08_UNAUTHORISED_GATEWAY", "NOT_ASSESSABLE"),
        ([], {}, "PAY_16_DETAILS_IN_TEXT", "NOT_ASSESSABLE"),
        (None, {"text": None}, "PAY_12_GIFT_CARD", "NOT_ASSESSABLE"),
    ],
)
def test_payment_flags(payment, extra, code, want):
    result = payment_flags(_facts(payment, **extra), load_rules(), None)
    assert len(result) == 16 and result[code][0] == want, result[code]


def test_changed_payee_is_flagged():
    facts = _facts([_ind("upi_id", "new@upi")])
    assert payment_flags(facts, load_rules(), {"payees": ["old@upi"]})["PAY_15_CHANGING_PAYEE"][0] == "PRESENT"
    assert payment_flags(facts, load_rules(), {"payees": ["new@upi"]})["PAY_15_CHANGING_PAYEE"][0] == "ABSENT"


def _rules_file(tmp_path, monkeypatch, **changes):
    data = json.loads(DEFAULT_RULES_FILE.read_text(encoding="utf-8")) | changes
    path = tmp_path / "rules.json"
    path.write_text(json.dumps(data), encoding="utf-8")
    monkeypatch.setenv("RISK_RULES_FILE", str(path))
    return path


def test_new_rule_needs_no_code_and_rescores_reused_checks(env, tmp_path, monkeypatch):
    cid, inv = _check(env, SAFE, "SYN-CFG")
    assert not _flags(_risk(env, inv), "website_risk")
    _rules_file(tmp_path, monkeypatch, custom_phrase_rules=[
        {"code": "WEB_90_BOOKS", "title": "Mentions books", "weight": 1, "category": "website", "phrases": ["borrowing books"]}])
    again = _run(env["client"], cid)
    assert again["investigations"][0]["reused"] and not again["assessments"][0]["reused"]
    assert _flags(_risk(env, inv), "website_risk") == {"WEB_90_BOOKS"}


def test_broken_or_unsigned_rules_are_refused(env, tmp_path, monkeypatch):
    _, inv = _check(env, SAFE, "SYN-BAD")
    path = _rules_file(tmp_path, monkeypatch, approval={"status": "APPROVED"})
    with pytest.raises(RulesConfigError, match="who approved"):
        load_rules()
    path.write_text("{", encoding="utf-8")
    res = env["client"].post(f"{API}/investigations/{inv}/score")
    assert res.status_code == 409 and "valid JSON" in res.json()["error"]["message"]
    assert env["client"].get(f"{API}/rules").status_code == 500


# ----------------------------------------------------------- classification, records, notices


def test_classification_rules(env):
    _, inv = _check(env)
    assert _classify(env, inv, action="ACCEPT").status_code == 409  # no model view to accept
    assert _classify(env, inv, category="NOT_REAL").status_code == 422
    assert _classify(env, inv, remarks="  ").status_code == 422
    assert _classify(env, inv, evidence_ids=["other"]).status_code == 422
    assert _classify(env, inv, flag_verdicts={"PAY_11_CRYPTO_ONLY": "CONFIRMED"}).status_code == 422  # wasn't raised
    ok = _classify(env, inv, flag_verdicts={"PAY_12_GIFT_CARD": "CONFIRMED"})
    assert ok.status_code == 201 and ok.json()["final_category"] == "FAKE_INVESTMENT"
    _classify(env, inv, action="FURTHER_EXAMINATION", category=None)
    out = env["client"].get(f"{API}/investigations/{inv}/insights").json()
    assert out["verification"] == "Pending" and len(out["classifications"]) == 2


def test_notice_needs_a_confirmed_type_and_intact_evidence(env):
    _, inv = _check(env)
    get = lambda fmt="docx": env["client"].get(f"{API}/investigations/{inv}/notice?format={fmt}")  # noqa: E731
    assert get().status_code == 409
    for action in ("REJECT", "FURTHER_EXAMINATION", "BENIGN"):
        _classify(env, inv, action=action, category=None)
        assert get().status_code == 409, action
    _classify(env, inv, flag_verdicts={"PAY_12_GIFT_CARD": "CONFIRMED", "WEB_10_URGENT_DEMAND": "REJECTED"}, remarks="Seen <b>& checked</b>")
    res = get()
    assert res.status_code == 200 and "DRAFT" in res.headers["content-disposition"]
    with zipfile.ZipFile(io.BytesIO(res.content)) as z:
        text = z.read("word/document.xml").decode()
    assert "DRAFT" in text and SYNTH_URL in text and "gift card" in text and "Urgent payment" not in text
    assert "Seen &lt;b&gt;&amp; checked&lt;/b&gt;" in text and "[to be filled in]" in text
    db = env["Session"]()
    try:
        from backend.database.models import Evidence
        ev = db.query(Evidence).filter(Evidence.investigation_id == inv).first()
        env["store"].resolve_artifact_path(ev.storage_path).write_bytes(b"tampered")
    finally:
        db.close()
    assert get().status_code == 409


@pytest.mark.asyncio
async def test_pdf_notice_is_created():
    try:
        pdf = await notices.to_pdf([("title", "Notice"), ("li", ["<script>x</script>"]), ("table", [["A", "B"], ["1", "2"]])])
    except Exception as exc:
        if "Executable doesn't exist" in str(exc):
            pytest.skip("Chromium isn't installed.")
        raise
    assert pdf.startswith(b"%PDF")


def test_records_and_exports(env):
    cid, inv = _check(env)
    row = env["client"].get(f"{API}/records").json()["records"][0]["values"]
    assert list(row) == records.COLUMNS
    assert row["Complaint ID"] == "SYN-1" and row["Human Verification"] == "Pending" and row["Action Recommended"] == "Verify"
    assert row["Anonymous Transfer"] == "Yes" and row["Risk Level"] in ("HIGH", "CRITICAL")
    _classify(env, inv, remarks="=HYPERLINK(1)")
    res = env["client"].get(f"{API}/records/export?format=csv")
    first = next(csv.DictReader(io.StringIO(res.content.decode("utf-8-sig"))))
    assert first["Reviewer Remarks"] == "'=HYPERLINK(1)" and first["Human Verification"] == "Confirmed"
    assert first["Website Type"] == "Fake investment/trading website" and first["Action Recommended"] == "Notice"
    sheet = load_workbook(io.BytesIO(env["client"].get(f"{API}/records/export?format=xlsx").content)).active
    cells = {c.value: sheet.cell(2, c.column) for c in sheet[1]}
    assert cells["Reviewer Remarks"].data_type == "s" and cells["Domain"].value == "example.test"


# ----------------------------------------------------------------- intelligence


def _import(env, body, name="list.csv", **form):
    data = {"source": "Synthetic feed", "officer_id": "officer.test"} | form
    return env["client"].post(f"{API}/intel/import", files={"file": (name, body.encode())}, data=data)


def _status(env, domain):
    return env["client"].get(f"{API}/intel/lookup", params={"domain": domain}).json()["blacklist_status"]


def test_import_and_the_five_blacklist_states(env):
    assert _status(env, "bad.example.com") == "UNKNOWN"
    res = _import(env, "domain,status,reason,confidence\nhttps://bad-site.com/x,Blacklisted,phishing,high\nodd-site.com,suspected,,\nnot a domain,,,\n")
    assert res.status_code == 201 and (res.json()["added"], res.json()["rejected_count"]) == (2, 1)
    assert _status(env, "www.bad-site.com") == "CONFIRMED_BLACKLISTED"
    assert _status(env, "odd-site.com") == "SUSPECTED"
    assert _status(env, "fine-site.com") == "NOT_FOUND"
    _upload(env["client"], "Victim used https://reported-site.com/", "SYN-REP")
    _run(env["client"], env["client"].get("/api/v1/complaints").json()[0]["complaint_id"], run_investigations=False)
    assert _status(env, "reported-site.com") == "REPORTED"
    assert _import(env, "bad-site.com\n", "again.txt").json()["updated"] == 1
    assert _import(env, "x", "list.exe").status_code == 422
    assert _import(env, "name\nfoo\n").status_code == 422


def test_blacklist_match_reaches_the_score_and_the_case(env):
    _import(env, "synthetic-pay.example.test\n", "list.txt")
    cid, inv = _check(env, SAFE, "SYN-BL")
    risk = _risk(env, inv)
    assert "WEB_08_BLACKLIST_MATCH" in _flags(risk, "website_risk")
    assert env["client"].get(f"{API}/records").json()["records"][0]["values"]["Blacklist Status"] == "CONFIRMED_BLACKLISTED"


def test_sites_on_a_shared_platform_are_not_mixed_up(env):
    _import(env, "evil.github.io\n", "list.txt")
    assert _status(env, "evil.github.io") == "CONFIRMED_BLACKLISTED"
    assert _status(env, "innocent.github.io") == "NOT_FOUND"


def test_sites_sharing_a_payee_are_linked(env):
    _, one = _check(env, ref="SYN-A", url="https://quickgain-one.com/")
    _, two = _check(env, ref="SYN-B", url="https://quickgain-two.net/")
    related = env["client"].get(f"{API}/investigations/{two}/insights").json()["related_sites"]
    assert related[0]["domain"] == "quickgain-one.com" and related[0]["strength"] == "strong"
    assert {"payment_identifier", "identical_content"} <= {link["type"] for link in related[0]["links"]}
    assert "WEB_18_COPIED_CONTENT" in _flags(_risk(env, two), "website_risk")


def test_abuse_contacts_come_only_from_the_abuse_role():
    card = lambda e: ["vcard", [["email", {}, "text", e]]]  # noqa: E731
    entities = [
        {"roles": ["registrant"], "vcardArray": card("private@example.com")},
        {"roles": ["registrar"], "entities": [{"roles": ["abuse"], "vcardArray": card("Abuse@registrar.example")}]},
    ]
    assert _abuse_contacts(entities) == ["abuse@registrar.example"] and _abuse_contacts("x") == []


def test_domain_age():
    from datetime import datetime, timezone
    assert domain_age_days("2026-01-01T00:00:00Z", datetime(2026, 1, 11, tzinfo=timezone.utc)) == 10
    assert domain_age_days(None) is None


# ------------------------------------------------------------------- monitoring


def test_monitoring_alerts_on_change_only(env):
    client = env["client"]
    _, inv = _check(env)
    site = client.post(f"{API}/monitoring", json={"investigation_id": inv, "officer_id": "officer.test", "interval_hours": 6}).json()
    same = client.post(f"{API}/monitoring/{site['id']}/check").json()
    assert same["status"] == "COMPLETED" and same["changes"] == []
    _set_page(env, SCAM.replace("quickgain@upi", "newpayee@upi"))
    changed = client.post(f"{API}/monitoring/{site['id']}/check").json()
    assert {"Payment identifiers", "Page content"} <= {c["change_type"] for c in changed["changes"]}
    assert "PAY_15_CHANGING_PAYEE" in _flags(_risk(env, changed["investigation_id"]), "payment_risk")

    alerts = client.get(f"{API}/monitoring").json()["alerts"]
    done = client.post(f"{API}/monitoring/alerts/{alerts[0]['id']}/acknowledge", json={"officer_id": "officer.test"}).json()
    assert done["acknowledged_by"] == "officer.test"
    assert b"Payment identifiers" in client.get(f"{API}/monitoring/alerts/export?format=csv").content
    client.post(f"{API}/monitoring/{site['id']}/stop", json={"officer_id": "officer.test"})
    assert client.get(f"{API}/monitoring").json()["sites"] == []


def test_only_due_active_sites_are_checked(env):
    _, inv = _check(env)
    site = env["client"].post(f"{API}/monitoring", json={"investigation_id": inv, "officer_id": "o1"}).json()
    assert monitoring.due_sites(env["services"]) == []
    db = env["Session"]()
    try:
        db.get(MonitoredSite, site["id"]).next_check_at = "2020-01-01T00:00:00+00:00"
        db.commit()
        assert db.query(SiteObservation).count() == 1
    finally:
        db.close()
    assert monitoring.due_sites(env["services"]) == [site["id"]]


def test_missing_data_is_not_a_change():
    old = {"ips": ["1.1.1.1", "1.0.0.1"], "registrar": "A", "payees": ["a@upi"], "access_state": "ACCESSIBLE"}
    assert monitoring.compare(old, {"ips": [], "registrar": None, "access_state": "ACCESSIBLE"}) == []
    assert monitoring.compare(old, {**old, "ips": ["1.1.1.1", "9.9.9.9"]}) == []
    gone = monitoring.compare(old, {**old, "payees": [], "access_state": "UNAVAILABLE"})
    assert [c[0] for c in gone] == ["Availability"]


@pytest.mark.parametrize(("text", "want"), [("pay a.b@upi. Next", ["a.b@upi"]), ("pay a.b@upi", ["a.b@upi"]), ("mail a.b@upi.com now", [])])
def test_upi_id_at_the_end_of_a_sentence(text, want):
    from backend.investigation.payment_patterns import UPI_ID_PATTERN
    assert UPI_ID_PATTERN.findall(text) == want


def test_an_unread_page_is_never_suggested_as_benign():
    view = {"model_classification": {"status": "OK", "fraud_type": "NO_FRAUD_INDICATED"}}
    assert records.ai_category(view | {"page_access": {"readable": False}}, load_rules()) == "SUSPICIOUS"
    assert records.ai_category(view | {"page_access": {"readable": True}}, load_rules()) == "BENIGN"
    assert records.ai_category({}, load_rules()) is None
