"""Provisional website and payment rules, and how stored evidence maps to them.

These are NOT the official criteria. They exist so a demo can show the scoring working before
the official rules are approved, and are used only when RISK_RULES_PROFILE=provisional. Every
score made with them is labelled provisional. Official rules in Person A's catalogue always win.

Website codes, weights and the bands are the team's earlier website placeholders (`da2ebe0`); the conditions
follow docs/development/PROPOSAL_FINDINGS_TO_CRITERIA.md.

Payment rules use their own PROV_PAY_* codes, never the official TBD_PAY_* or PAYMENT_SLOT_* ones,
because project-context/10_PAYMENT_RED_FLAGS.md says official definitions must not be invented.
Each rule names its basis: public RBI/NPCI guidance, or a team heuristic. Weights are the team's.

A criterion that can't be decided from the evidence is NOT_ASSESSABLE. It is never a guess and
never counts as safe.
"""

from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urlsplit

from backend.orchestration.planner import registered_domain

PROVISIONAL_VERSION = "0.2.0-provisional.2"
YOUNG_DOMAIN_DAYS = 30
MIN_SUSPICIOUS_HOPS = 2

WEBSITE_RULES: dict[str, dict[str, Any]] = {
    "WEB_01_NO_TLS": {"title": "Missing or invalid HTTPS/TLS certificate", "weight": 2.0},
    "WEB_02_YOUNG_DOMAIN": {"title": f"Newly registered domain (< {YOUNG_DOMAIN_DAYS} days)", "weight": 2.5},
    "WEB_03_BRAND_IMPERSONATION": {"title": "Brand or government impersonation cues", "weight": 3.0},
    "WEB_04_CREDENTIAL_FORM": {"title": "Page asks for a password", "weight": 2.5},
    "WEB_05_SUSPICIOUS_REDIRECT": {"title": "Multiple redirects ending on another domain", "weight": 1.5},
    "WEB_06_HIDDEN_WHOIS": {"title": "Hidden domain registrant", "weight": 1.0},
}
_NPCI = "NPCI UPI Safety Shield: the UPI PIN is only for paying, never for receiving money"
_RBI = "RBI BE(A)WARE booklet, 2022"
PAYMENT_RULES: dict[str, dict[str, Any]] = {
    "PROV_PAY_01_SECRET_REQUEST": {"title": "Page asks for an OTP, CVV or PIN", "weight": 3.0, "basis": _RBI},
    "PROV_PAY_02_PIN_TO_RECEIVE": {"title": "Asks for a PIN or QR scan to receive money", "weight": 3.0, "basis": _NPCI},
    "PROV_PAY_03_ADVANCE_FEE": {"title": "Asks for a fee before releasing money", "weight": 2.5, "basis": _RBI},
    "PROV_PAY_04_REPORTED_PAYEE": {"title": "Payee named in other complaints", "weight": 3.0, "basis": "Team heuristic"},
    "PROV_PAY_05_DIRECT_PAYEE": {"title": "Pays a UPI ID, account or wallet with no payment gateway", "weight": 1.0,
                                 "basis": "Team heuristic"},
    "PROV_PAY_06_SEVERAL_PAYEES": {"title": "Several different UPI IDs on one page", "weight": 1.5, "basis": "Team heuristic"},
}
BAND_THRESHOLDS: tuple[tuple[float, str], ...] = ((0.0, "LOW"), (25.0, "MEDIUM"), (50.0, "HIGH"), (75.0, "CRITICAL"))

# The platform's own registration date says nothing about a site hosted under it.
_SHARED_HOSTS = frozenset({
    "github.io", "gitlab.io", "vercel.app", "netlify.app", "pages.dev", "workers.dev", "web.app", "firebaseapp.com",
    "blogspot.com", "wordpress.com", "wixsite.com", "weebly.com", "herokuapp.com", "onrender.com", "ngrok.io",
    "ngrok-free.app", "azurewebsites.net", "cloudfront.net", "amazonaws.com", "googleusercontent.com", "google.com",
})
_BAD_CERTIFICATE = {
    "EXPIRED": "The certificate has expired.",
    "NOT_YET_VALID": "The certificate isn't valid yet.",
    "HOSTNAME_MISMATCH": "The certificate belongs to a different host.",
}


def site_domain(host: str) -> str:
    """The name that identifies one site: on a shared platform that is the full host, not the platform."""
    host = (host or "").lower().rstrip(".").removeprefix("www.")
    registered = registered_domain(host)
    return host if registered in _SHARED_HOSTS else registered


def _host(url: str) -> str:
    try:
        return (urlsplit(url).hostname or "").lower()
    except ValueError:
        return ""


def _parse_time(value: Any) -> datetime | None:
    try:
        parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)


def _tls(tls: dict[str, Any] | None, final_url: str) -> tuple[str, str]:
    if final_url.lower().startswith("http://"):
        return "PRESENT", "The page was served over plain HTTP."
    if tls is None or tls["status"] == "NOT_ASSESSABLE":
        return "NOT_ASSESSABLE", "The certificate couldn't be checked."
    details = tls["details"] or {}
    state = details.get("validation_status")
    if state == "VALID":
        return "ABSENT", "The certificate is valid."
    if state in _BAD_CERTIFICATE:
        return "PRESENT", _BAD_CERTIFICATE[state]
    if "self-signed" in str(details.get("validation_detail") or "").lower().replace("self signed", "self-signed"):
        return "PRESENT", "The certificate is self-signed."
    return "NOT_ASSESSABLE", "The certificate chain couldn't be verified on this machine."


def _domain_age(rdap: dict[str, Any] | None, final_url: str, checked_at: str) -> tuple[str, str]:
    if registered_domain(_host(final_url)) in _SHARED_HOSTS:
        return "NOT_ASSESSABLE", "Hosted on a shared platform, so the domain's age says nothing about this site."
    registered = _parse_time((rdap["details"] or {}).get("registered_at")) if rdap else None
    checked = _parse_time(checked_at)
    if registered is None or checked is None or registered > checked:
        return "NOT_ASSESSABLE", "No usable registration date."
    days = (checked - registered).days
    return ("PRESENT" if days < YOUNG_DOMAIN_DAYS else "ABSENT"), f"Registered {days} days before the check."


def _credential_form(forms: dict[str, Any] | None, gated: bool) -> tuple[str, str]:
    if gated:
        return "NOT_ASSESSABLE", "The page couldn't be read."
    if forms is None or forms["status"] == "NOT_ASSESSABLE":
        return "NOT_ASSESSABLE", "Forms weren't captured."
    if (forms["details"] or {}).get("has_password_field"):
        return "PRESENT", "A form on the page asks for a password."
    return "ABSENT", "No form on the page asks for a password."


def _redirects(chain: dict[str, Any] | None, hops: list[dict[str, Any]], target_url: str) -> tuple[str, str]:
    if chain is None or chain["status"] == "NOT_ASSESSABLE":
        return "NOT_ASSESSABLE", "Redirects weren't captured."
    if len(hops) >= MIN_SUSPICIOUS_HOPS:
        end = registered_domain(_host(str(hops[-1].get("to_url") or "")))
        if end and end != registered_domain(_host(target_url)):
            return "PRESENT", f"{len(hops)} redirects ended on a different domain."
    return "ABSENT", "No chain of redirects to another domain."


def derive_website_criteria(findings: list[dict[str, Any]], target_url: str, checked_at: str) -> list[dict[str, Any]]:
    """One result per provisional website criterion, linked to the evidence it came from."""
    by_code = {f["criterion_code"]: f for f in findings}
    tls, rdap = by_code.get("INFRA_TLS_CERTIFICATE"), by_code.get("INFRA_RDAP_REGISTRATION")
    forms, chain = by_code.get("WEB_HTML_FORMS"), by_code.get("WEB_REDIRECT_CHAIN")
    page_access = by_code.get("WEB_PAGE_ACCESS") or {}
    unreadable = page_access.get("status") == "ABSENT"
    gated = unreadable or any((by_code.get(c) or {}).get("status") == "PRESENT" for c in ("WEB_CAPTCHA_GATE", "WEB_PROTECTED_CONTENT"))
    hops = ((chain or {}).get("details") or {}).get("hops") or []
    final_url = str(hops[-1].get("to_url") or target_url) if hops else target_url

    results = {
        "WEB_01_NO_TLS": (*_tls(tls, final_url), tls),
        "WEB_02_YOUNG_DOMAIN": (*_domain_age(rdap, final_url, checked_at), rdap),
        "WEB_03_BRAND_IMPERSONATION": ("NOT_ASSESSABLE", "Needs an approved list of protected brands.", None),
        "WEB_04_CREDENTIAL_FORM": (*_credential_form(forms, gated), forms),
        "WEB_05_SUSPICIOUS_REDIRECT": (*_redirects(chain, hops, target_url), chain),
        "WEB_06_HIDDEN_WHOIS": ("NOT_ASSESSABLE", "Registrant details aren't collected yet.", None),
    }
    return [
        {
            "criterion_code": code,
            "title": WEBSITE_RULES[code]["title"],
            "status": status,
            "not_assessable_reason": reason if status == "NOT_ASSESSABLE" else None,
            "evidence_ids": list((source or {}).get("evidence_ids") or []) if status != "NOT_ASSESSABLE" else [],
            "details": {"reason": reason},
        }
        for code, (status, reason, source) in results.items()
    ]


_SENTENCE = re.compile(r"(?<=[.!?])\s+|\n+")
_WARNING = re.compile(r"\b(never|do not|don't|don\u2019t|not required|no need|will not ask|won't ask|beware)\b", re.I)
_ASK = re.compile(r"\b(enter|provide|submit|share|type|confirm|give|fill)\b", re.I)
_SECRET = re.compile(r"\b(otp|one[- ]time password|cvv|(?:upi|atm|card|debit card|credit card)[ -]?pin|m-?pin)\b", re.I)
_PIN_OR_SCAN = re.compile(r"\b(?:enter|use)\b.{0,40}\bpin\b(?!\s*code)|\bscan\b.{0,40}\b(?:qr|code)\b", re.I)
_RECEIVE = re.compile(r"\b(to|and) (receive|get|collect|claim)\b.{0,40}\b(money|refund|cashback|amount|payment|prize|reward|rs)\b", re.I)
_PAY = re.compile(r"\b(pay|deposit|transfer|send)\b", re.I)
_FEE = re.compile(r"\b(fees?|charges?|gst|tax|deposit)\b", re.I)
_RELEASE = re.compile(
    r"\b(release|claim|unlock|withdraw\w*|disburs\w*)\b|\b(fees?|charges?) (first|in advance|upfront)\b", re.I
)
_GATEWAYS = frozenset({
    "razorpay", "cashfree", "payu", "ccavenue", "billdesk", "stripe", "paypal", "instamojo", "juspay",
})
_DIRECT_PAYEES = frozenset({"upi_id", "bank_account_candidate", "crypto_wallet_candidate"})


def upi_ids(indicators: list[dict[str, Any]]) -> set[str]:
    return {str(i["normalized_value"]).lower() for i in indicators if i.get("indicator_type") == "upi_id"}


def _text_rule(text: str | None, matches: Any, found: str) -> tuple[str, str]:
    if not text:
        return "NOT_ASSESSABLE", "The page text wasn't available."
    # Safety advice such as "never share your OTP" is not a request.
    if any(matches(s) for s in _SENTENCE.split(text) if not _WARNING.search(s)):
        return "PRESENT", found
    return "ABSENT", "Not found in the page text."


def derive_payment_criteria(
    page_text: str | None,
    text_evidence_id: str | None,
    indicators: list[dict[str, Any]] | None,
    indicator_evidence_id: str | None,
    other_complaints: int,
) -> list[dict[str, Any]]:
    """One result per provisional payment criterion. None means that evidence wasn't usable."""
    payees = [i for i in indicators or [] if i.get("indicator_type") in _DIRECT_PAYEES]
    upis = upi_ids(indicators or [])
    gateway = any(
        i.get("indicator_type") == "payment_provider_ref" and str(i.get("normalized_value")).lower() in _GATEWAYS
        for i in indicators or []
    )
    no_payee = ("NOT_ASSESSABLE", "No payee was found on the page." if indicators is not None else "Payment details weren't available.")

    text_results = {
        "PROV_PAY_01_SECRET_REQUEST": _text_rule(
            page_text, lambda s: _ASK.search(s) and _SECRET.search(s), "The page asks for an OTP, CVV or PIN."),
        "PROV_PAY_02_PIN_TO_RECEIVE": _text_rule(
            page_text, lambda s: _PIN_OR_SCAN.search(s) and _RECEIVE.search(s), "It asks for a PIN or QR scan to receive money."),
        "PROV_PAY_03_ADVANCE_FEE": _text_rule(
            page_text, lambda s: _PAY.search(s) and _FEE.search(s) and _RELEASE.search(s), "It asks for a fee before releasing money."),
    }
    payee_results = {
        "PROV_PAY_04_REPORTED_PAYEE": no_payee if not upis else (
            ("PRESENT", f"A UPI ID on the page is named in {other_complaints} other complaint(s).") if other_complaints
            else ("ABSENT", "No other complaint names the UPI IDs on the page.")),
        "PROV_PAY_05_DIRECT_PAYEE": no_payee if not payees else (
            ("ABSENT", "The page also names a payment gateway.") if gateway
            else ("PRESENT", "Money goes straight to a UPI ID, account or wallet.")),
        "PROV_PAY_06_SEVERAL_PAYEES": no_payee if not upis else (
            ("PRESENT", f"{len(upis)} different UPI IDs were found.") if len(upis) > 1 else ("ABSENT", "Only one UPI ID was found.")),
    }
    out = []
    for results, evidence_id in ((text_results, text_evidence_id), (payee_results, indicator_evidence_id)):
        for code, (status, reason) in results.items():
            undecided = status == "NOT_ASSESSABLE"
            out.append({
                "criterion_code": code,
                "title": PAYMENT_RULES[code]["title"],
                "status": status,
                "not_assessable_reason": reason if undecided else None,
                "evidence_ids": [] if undecided or not evidence_id else [evidence_id],
                "details": {"reason": f"{reason} Basis: {PAYMENT_RULES[code]['basis']}."},
            })
    return out
