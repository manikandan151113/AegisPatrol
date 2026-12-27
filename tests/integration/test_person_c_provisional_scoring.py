"""Provisional website rules, registry lookups and certificate handling. Synthetic data, no network."""

from __future__ import annotations

import dataclasses
import ssl
from pathlib import Path
from uuid import uuid4

import httpx
import pytest

from backend.database.models import Evidence
from backend.evidence import EvidenceStore
from backend.intelligence import risk_engine
from backend.investigation import infra_tls
from backend.investigation.infra_models import TlsCertificateRecord, TlsValidationStatus
from backend.investigation.infra_rdap import RdapClient
from backend.investigation.infra_service import InfrastructureInvestigationService
from backend.orchestration import provisional_rules as pr
from backend.orchestration.scoring import assessment_to_dict, score_investigation
from backend.orchestration.services import RegisteredDomainRdapClient
from backend.orchestration.settings import OrchestrationSettings
from tests.integration.test_person_c_end_to_end import SYNTH_URL, _run, _seed_investigation, _upload, env  # noqa: F401

CHECKED = "2026-12-27T00:00:00Z"


def _f(code, status="PRESENT", **details):
    return {"criterion_code": code, "status": status, "details": details, "evidence_ids": ["ev-" + code]}


def _derive(*findings, url="https://shop.example.test/"):
    return {c["criterion_code"]: c for c in pr.derive_website_criteria(list(findings), url, CHECKED)}


@pytest.mark.parametrize(
    ("finding", "expected"),
    [
        (_f("INFRA_TLS_CERTIFICATE", validation_status="VALID"), "ABSENT"),
        (_f("INFRA_TLS_CERTIFICATE", validation_status="EXPIRED"), "PRESENT"),
        (_f("INFRA_TLS_CERTIFICATE", validation_status="HOSTNAME_MISMATCH"), "PRESENT"),
        (_f("INFRA_TLS_CERTIFICATE", validation_status="VERIFICATION_FAILED", validation_detail="self-signed certificate"), "PRESENT"),
        (_f("INFRA_TLS_CERTIFICATE", validation_status="VERIFICATION_FAILED", validation_detail="odd"), "NOT_ASSESSABLE"),
        (_f("INFRA_TLS_CERTIFICATE", "NOT_ASSESSABLE"), "NOT_ASSESSABLE"),
    ],
)
def test_certificate_criterion(finding, expected):
    got = _derive(finding)["WEB_01_NO_TLS"]
    assert got["status"] == expected
    assert got["evidence_ids"] == ([] if expected == "NOT_ASSESSABLE" else ["ev-INFRA_TLS_CERTIFICATE"])


def test_plain_http_is_a_risk_unless_it_redirects_to_https():
    tls = _f("INFRA_TLS_CERTIFICATE", validation_status="VALID")
    hop = _f("WEB_REDIRECT_CHAIN", hops=[{"from_url": "http://a.example/", "to_url": "https://a.example/"}])
    assert _derive(tls, url="http://a.example/")["WEB_01_NO_TLS"]["status"] == "PRESENT"
    assert _derive(tls, hop, url="http://a.example/")["WEB_01_NO_TLS"]["status"] == "ABSENT"


@pytest.mark.parametrize(
    ("registered", "url", "expected"),
    [
        ("2026-12-20T00:00:00Z", "https://new.example.test/", "PRESENT"),
        ("2026-11-27T00:00:00Z", "https://x.example.test/", "ABSENT"),  # exactly 30 days
        ("1995-08-14T04:00:00Z", "https://old.example.test/", "ABSENT"),
        ("1995-08-14T04:00:00Z", "https://scam.vercel.app/", "NOT_ASSESSABLE"),
        ("2027-06-01T00:00:00Z", "https://x.example.test/", "NOT_ASSESSABLE"),
        ("not a date", "https://x.example.test/", "NOT_ASSESSABLE"),
        (None, "https://x.example.test/", "NOT_ASSESSABLE"),
    ],
)
def test_domain_age_criterion(registered, url, expected):
    assert _derive(_f("INFRA_RDAP_REGISTRATION", registered_at=registered), url=url)["WEB_02_YOUNG_DOMAIN"]["status"] == expected


def test_password_form_and_redirect_criteria():
    form = _f("WEB_HTML_FORMS", has_password_field=True)
    assert _derive(form)["WEB_04_CREDENTIAL_FORM"]["status"] == "PRESENT"
    assert _derive(form, _f("WEB_CAPTCHA_GATE"))["WEB_04_CREDENTIAL_FORM"]["status"] == "NOT_ASSESSABLE"
    assert _derive(_f("WEB_HTML_FORMS", "ABSENT"))["WEB_04_CREDENTIAL_FORM"]["status"] == "ABSENT"
    away = {"from_url": "x", "to_url": "https://other.example.org/"}
    home = {"from_url": "x", "to_url": "https://www.example.test/"}
    for hops, want in (([home, away], "PRESENT"), ([away], "ABSENT"), ([home, home], "ABSENT")):
        assert _derive(_f("WEB_REDIRECT_CHAIN", hops=hops))["WEB_05_SUSPICIOUS_REDIRECT"]["status"] == want


def test_nothing_known_is_never_scored_as_safe():
    assert {c["status"] for c in _derive().values()} == {"NOT_ASSESSABLE"}


def test_provisional_score_is_labelled_and_missing_payment_evidence_is_not_scored(env):
    inv_id = _seed_investigation(env["Session"], [("website", "WEB_HTML_FORMS", "ABSENT"),
                                                  ("website", "WEB_REDIRECT_CHAIN", "ABSENT"),
                                                  ("payment", "PAYMENT_SLOT_01", "NOT_ASSESSABLE")])
    db = env["Session"]()
    try:
        out = assessment_to_dict(score_investigation(db, inv_id, rules_profile="provisional"))
        assert out["configuration_status"] == "PROVISIONAL" and "provisional" in out["scoring_version"]
        assert out["website_risk"]["score_percentage"] == 0.0 and out["website_risk"]["risk_band"] == "LOW"
        assert out["website_risk"]["coverage_percentage"] == round(2 / 6 * 100, 2)
        assert out["payment_risk"]["score_percentage"] is None and out["payment_risk"]["risk_band"] == "INSUFFICIENT_DATA"
        assert assessment_to_dict(score_investigation(db, inv_id))["website_risk"]["risk_band"] == "UNCONFIGURED"
    finally:
        db.close()


def _pay(text="Welcome to our library.", indicators=(), others=0):
    out = pr.derive_payment_criteria(text, "ev-html", [
        {"indicator_type": t, "normalized_value": v} for t, v in indicators], "ev-pay", others)
    return {c["criterion_code"][:11]: c["status"] for c in out}


@pytest.mark.parametrize(
    ("text", "code", "expected"),
    [
        ("Enter card number, CVV and OTP to continue.", "PROV_PAY_01", "PRESENT"),
        ("Never share your OTP or UPI PIN with anyone.", "PROV_PAY_01", "ABSENT"),
        ("Enter your PIN code for delivery.", "PROV_PAY_01", "ABSENT"),
        ("Scan this QR code and receive your refund.", "PROV_PAY_02", "PRESENT"),
        ("Enter UPI PIN to receive Rs 5,000 cashback.", "PROV_PAY_02", "PRESENT"),
        ("UPI PIN is not required to receive money.", "PROV_PAY_02", "ABSENT"),
        ("Scan the QR code to pay at the counter.", "PROV_PAY_02", "ABSENT"),
        ("Pay GST and processing charges of Rs 12,500 to release prize money.", "PROV_PAY_03", "PRESENT"),
        ("Pay Rs 1,499 processing fee first.", "PROV_PAY_03", "PRESENT"),
        ("Pay your school fees online.", "PROV_PAY_03", "ABSENT"),
    ],
)
def test_payment_text_criteria(text, code, expected):
    assert _pay(text)[code] == expected


def test_payment_payee_criteria():
    one, two = ("upi_id", "a@upi"), ("upi_id", "b@upi")
    assert {_pay()[f"PROV_PAY_0{n}"] for n in (4, 5, 6)} == {"NOT_ASSESSABLE"}
    assert _pay(indicators=[one])["PROV_PAY_04"] == "ABSENT"
    assert _pay(indicators=[one], others=2)["PROV_PAY_04"] == "PRESENT"
    assert _pay(indicators=[one])["PROV_PAY_05"] == "PRESENT"
    assert _pay(indicators=[one, ("payment_provider_ref", "razorpay")])["PROV_PAY_05"] == "ABSENT"
    assert _pay(indicators=[one])["PROV_PAY_06"] == "ABSENT"
    assert _pay(indicators=[one, two])["PROV_PAY_06"] == "PRESENT"
    assert set(_pay(text=None).values()) == {"NOT_ASSESSABLE"}


def test_provisional_codes_never_reuse_official_ones():
    assert all(c.startswith("PROV_PAY_") for c in pr.PAYMENT_RULES)


def test_payment_score_uses_verified_evidence_and_other_complaints(env):
    services = env["services"]
    services.settings = dataclasses.replace(services.settings, risk_rules_profile="provisional")
    first = _upload(env["client"], f"See {SYNTH_URL}, paid demo@upi", "SYN-PAY-1")
    risk = _run(env["client"], first)["assessments"][0]
    assert risk["payment_score_pct"] is not None
    detail = lambda i: env["client"].get(f"/api/v1/orchestration/investigations/{i}").json()  # noqa: E731
    rules = {r["criterion_code"]: r for r in detail(risk["investigation_id"])["risk_assessments"][0]["payment_risk"]["contributing_rules"]}
    assert rules["PROV_PAY_04_REPORTED_PAYEE"]["status"] == "ABSENT"
    assert rules["PROV_PAY_05_DIRECT_PAYEE"]["status"] == "PRESENT" and rules["PROV_PAY_05_DIRECT_PAYEE"]["evidence_ids"]

    second = _upload(env["client"], f"Also {SYNTH_URL}, paid demo@upi", "SYN-PAY-2")
    risk2 = _run(env["client"], second)["assessments"][0]
    assert risk2["payment_score_pct"] > risk["payment_score_pct"]  # the payee is now in another complaint

    db = env["Session"]()
    try:
        for ev in db.query(Evidence).filter(Evidence.investigation_id == risk2["investigation_id"]).all():
            env["store"].resolve_artifact_path(ev.storage_path).write_bytes(b"tampered")
    finally:
        db.close()
    again = env["client"].post(f"/api/v1/orchestration/investigations/{risk2['investigation_id']}/score").json()
    assert again["payment_risk"]["risk_band"] == "INSUFFICIENT_DATA"


def test_official_rules_override_the_provisional_profile(env, monkeypatch):
    monkeypatch.setattr(risk_engine, "WEBSITE_RULE_CATALOGUE", {"OFFICIAL_1": {"title": "Official", "weight": 1.0}})
    monkeypatch.setattr(risk_engine, "APPROVED_RISK_BAND_THRESHOLDS", [(0.0, "LOW")])
    inv_id = _seed_investigation(env["Session"], [("website", "OFFICIAL_1", "PRESENT")])
    db = env["Session"]()
    try:
        out = assessment_to_dict(score_investigation(db, inv_id, rules_profile="provisional"))
    finally:
        db.close()
    assert out["configuration_status"] != "PROVISIONAL" and out["website_risk"]["score_percentage"] == 100.0


def test_switching_profile_rescores_a_reused_check(env):
    cid = _upload(env["client"], f"See {SYNTH_URL}", "SYN-PROV")
    assert _run(env["client"], cid)["assessments"][0]["website_risk_band"] == "UNCONFIGURED"
    services = env["services"]
    services.settings = dataclasses.replace(services.settings, risk_rules_profile="provisional")
    again = _run(env["client"], cid)
    assert again["investigations"][0]["reused"] and not again["assessments"][0]["reused"]
    assert again["assessments"][0]["website_risk_band"] != "UNCONFIGURED"


def test_unknown_profile_is_refused(monkeypatch):
    monkeypatch.setenv("RISK_RULES_PROFILE", "whatever")
    with pytest.raises(ValueError, match="RISK_RULES_PROFILE"):
        OrchestrationSettings()


@pytest.mark.asyncio
async def test_registry_is_asked_for_the_registered_domain():
    asked = []

    def handler(req):
        asked.append(req.url.path)
        return httpx.Response(200, json={"events": [{"eventAction": "registration", "eventDate": "2020-01-01T00:00:00Z"}]})

    client = RegisteredDomainRdapClient(
        rate_limit_seconds=0.0, resolver=lambda h, p: ["93.184.216.34"], transport=httpx.MockTransport(handler)
    )
    rec = await client.lookup_domain("www.pay.shop.co.in")
    assert asked == ["/domain/shop.co.in"] and rec.registered_at == "2020-01-01T00:00:00Z"


def test_verified_connections_also_trust_the_bundled_roots(monkeypatch):
    seen = []

    class Stop(Exception):
        pass

    def fake_connect(*_a, **_k):
        raise Stop

    real = ssl.SSLContext.load_verify_locations
    monkeypatch.setattr(ssl.SSLContext, "load_verify_locations",
                        lambda self, cafile=None, *a, **k: (seen.append(cafile), real(self, cafile, *a, **k))[1])
    monkeypatch.setattr(infra_tls.socket, "create_connection", fake_connect)
    with pytest.raises(Stop):
        infra_tls._connect_and_fetch_der("93.184.216.34", 443, "example.test", timeout_seconds=1, verify=True)
    assert infra_tls.certifi.where() in seen


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("detail", "status"),
    [("unable to get local issuer certificate", "NOT_ASSESSABLE"), ("self-signed certificate", "PRESENT")],
)
async def test_only_proven_certificate_problems_are_reported(tmp_path: Path, detail, status):
    svc = InfrastructureInvestigationService(
        evidence_store=EvidenceStore(evidence_root=tmp_path),
        dns_query_fn=lambda d, t, s: (["93.184.216.34"], 60) if t == "A" else ([], None),
        rdap_client=RdapClient(rate_limit_seconds=0.0, max_retries=0, resolver=lambda h, p: ["93.184.216.34"],
                               transport=httpx.MockTransport(lambda r: httpx.Response(503))),
        tls_collector=lambda h, ip, p, t, pol: TlsCertificateRecord(
            hostname=h, port=p, validation_status=TlsValidationStatus.VERIFICATION_FAILED, validation_detail=detail),
    )
    res = await svc.investigate("https://shop.example.test/", investigation_id=uuid4())
    tls = next(f for f in res.findings if f.criterion_code == "INFRA_TLS_CERTIFICATE")
    assert tls.status.value == status
