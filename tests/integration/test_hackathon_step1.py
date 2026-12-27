"""Status, extraction and unreadable-page fixes. Synthetic data, no network."""

from __future__ import annotations


import pytest

from backend.database.models import Investigation, OfficerReview, RiskAssessment
from backend.intelligence.classification import determine_indicator_status
from backend.intelligence.extraction import DeterministicExtractor
from backend.intelligence.normalization import detect_lookalike_domains, domain_variation_type
from backend.investigation.browser import _classify_website_access_state
from backend.orchestration.llm_extraction import _Suggestion, accept
from backend.orchestration.scoring import assessment_to_dict, score_investigation, withhold_unseen
from tests.integration.test_person_c_end_to_end import SYNTH_URL, _run, _seed_investigation, _upload, env  # noqa: F401
from tests.integration.test_person_c_llm import FakeOllama, _client, _services


def _found(text):
    return {(r["indicator_type"], r["normalized_value"]) for r in DeterministicExtractor().extract_from_text(text, "c")}


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("Instagram: @fake_shop", ("instagram", "instagram.com/fake_shop")),
        ("insta id fake_shop", ("instagram", "instagram.com/fake_shop")),
        ("https://www.instagram.com/fake_shop/?igsh=x", ("instagram", "instagram.com/fake_shop")),
        ("Telegram channel @quickprofit", ("telegram", "t.me/quickprofit")),
        ("WhatsApp +91 98765 43210", ("whatsapp", "wa.me/919876543210")),
        ("see https://wa.me/919876543210", ("whatsapp", "wa.me/919876543210")),
        ("Visit cheapmall.store today", ("domain", "cheapmall.store")),
        ("Visit phonehub.co.uk today", ("domain", "phonehub.co.uk")),
        ("paid joe@ptyes.", ("upi_id", "joe@ptyes")),
        ("paid joe@okbank.", ("upi_id", "joe@okbank")),
        ("A/c no: 123456789012", ("bank_account", "123456789012")),
        ("IFSC SBIN0001234", ("ifsc", "SBIN0001234")),
        ("USDT wallet TQn9Y2khEsLJW1ChVWFMSMeRDow5KcbLSE", ("crypto_wallet", "TQn9Y2khEsLJW1ChVWFMSMeRDow5KcbLSE")),
        ("pay at https://rzp.io/l/abc", ("payment_link", "https://rzp.io/l/abc")),
    ],
)
def test_indicator_is_found(text, expected):
    assert expected in _found(text)


@pytest.mark.parametrize(
    "text",
    ["insta id was hacked", "he paid him.Today he said Rs.500", "mail scam@test.com", "mail x.y@test[.]com"],
)
def test_ordinary_text_gives_no_handles_payees_or_domains(text):
    assert not {t for t, _ in _found(text)} & {"instagram", "domain", "upi_id"}


def test_unknown_upi_ending_is_marked_for_checking():
    known, unknown = (DeterministicExtractor().extract_from_text(t, "c")[0] for t in ("joe@ybl", "joe@okbank"))
    assert "needs_verification" not in known["metadata"] and unknown["metadata"]["needs_verification"]


def test_platforms_are_not_suspect_domains_and_accounts_are_not_phones():
    assert not any(t == "domain" for t, _ in _found("https://instagram.com/x_shop and https://t.me/abcd"))
    assert not any(t == "phone" for t, _ in _found("account number: 9876543210"))


def test_domain_variations():
    assert dict(detect_lookalike_domains("sbionline.in", ["sbionline.com"]))
    assert domain_variation_type("sbionline.in", "sbionline.com") == "tld_variation"
    assert domain_variation_type("paytm-kyc.xyz", "paytm.com") == "name_inside_domain"
    assert domain_variation_type("sbi0nline.com", "sbionline.com") == "typographical_variation"


def test_status_priority():
    assert determine_indicator_status([], 1) == "UNKNOWN_NEW"
    assert determine_indicator_status([], 2) == "PREVIOUSLY_REPORTED"
    assert determine_indicator_status([], 1, 1) == "PREVIOUSLY_ACTIONED"
    assert determine_indicator_status([{"match_status": "WHITELISTED"}], 5) == "WHITELISTED"
    old_row = {"matched_entity_type": "complaint", "match_status": "UNDER_MONITORING"}
    assert determine_indicator_status([old_row], 2) == "PREVIOUSLY_REPORTED"


def _status(env, cid):
    case = env["client"].get(f"/api/v1/orchestration/cases/{cid}").json()
    return next(i["intelligence_status"] for i in case["indicators"] if i["indicator_type"] == "url")


def test_checking_a_site_is_not_an_action_but_an_approved_one_is(env):
    cid = _upload(env["client"], f"See {SYNTH_URL}", "SYN-STATUS")
    _run(env["client"], cid)
    _run(env["client"], cid, reinvestigate=True)
    assert _status(env, cid) == "UNKNOWN_NEW"
    db = env["Session"]()
    try:
        inv = db.query(Investigation).first()
        ra = db.query(RiskAssessment).filter(RiskAssessment.investigation_id == inv.id).first()
        db.add(OfficerReview(investigation_id=inv.id, risk_assessment_id=ra.id, reviewer_id="o1",
                             decision="APPROVE_ESCALATION", rationale="r", approved_official_action=1))
        db.commit()
    finally:
        db.close()
    assert _status(env, cid) == "PREVIOUSLY_ACTIONED"


def test_unreadable_page_is_never_low_risk(env):
    inv_id = _seed_investigation(env["Session"], [("website", "WEB_PAGE_ACCESS", "ABSENT"),
                                                  ("website", "WEB_HTML_FORMS", "ABSENT"),
                                                  ("website", "WEB_REDIRECT_CHAIN", "ABSENT")])
    db = env["Session"]()
    try:
        out = assessment_to_dict(score_investigation(db, inv_id, rules_profile="provisional"))
    finally:
        db.close()
    assert out["page_access"]["readable"] is False
    for part in ("website_risk", "payment_risk"):
        assert out[part]["score_percentage"] is None and out[part]["risk_band"] == "INSUFFICIENT_DATA"


def test_a_minor_flag_does_not_make_an_unreadable_page_low_risk():
    unseen, risk = {"readable": False}, {"score_percentage": 4.0, "contributing_rules": [{"status": "PRESENT"}]}
    assert withhold_unseen({**risk, "risk_band": "LOW"}, unseen)["risk_band"] == "INSUFFICIENT_DATA"
    assert withhold_unseen({**risk, "risk_band": "HIGH"}, unseen)["risk_band"] == "HIGH"
    assert withhold_unseen({**risk, "risk_band": "LOW"}, {"readable": True})["risk_band"] == "LOW"


@pytest.mark.parametrize(
    ("status", "text", "state"),
    [
        (403, "Forbidden", "ACCESS_DENIED"),
        (200, "This account has been suspended.", "ACCOUNT_SUSPENDED"),
        (200, "This account is private", "PRIVATE_PROFILE"),
        (200, "This account has been suspended. " + "News story. " * 200, "ACCESSIBLE"),
        (404, "Not found", "UNAVAILABLE"),
    ],
)
def test_access_states(status, text, state):
    got = _classify_website_access_state(
        http_status=status, content_type="text/html", captcha_detected=False, visible_text=text, has_errors=False)
    assert got.value == state


@pytest.mark.parametrize(
    ("kind", "value", "expected"),
    [
        ("domain", "fakeshop dot com", "fakeshop.com"),
        ("instagram", "quick_cash", "@quick_cash"),
        ("domain", "invented.com", None),  # not in the complaint
        ("bank_account", "quick_cash", None),  # wrong shape
    ],
)
def test_model_suggestions_must_be_in_the_text(kind, value, expected):
    text = "They sent me to Fakeshop Dot Com and an insta called quick_cash"
    assert accept(_Suggestion(type=kind, value=value), text) == expected


def test_model_found_indicator_is_stored_as_advisory(env):
    fake = FakeOllama()
    fake.found = [{"type": "domain", "value": "fakeshop dot com"}, {"type": "domain", "value": "made-up.com"}]
    client = _client(env, _services(env, fake))
    cid = _upload(client, "They sent me to fakeshop dot com", "SYN-AI")
    state = _run(client, cid)
    assert not state.get("investigations")
    assert any("not visited: fakeshop.com" in e for e in state["errors"])
    found = client.get(f"/api/v1/orchestration/cases/{cid}").json()["indicators"]
    assert [(i["normalized_value"], i["extraction_source"]) for i in found] == [("fakeshop.com", "llm_assisted")]
