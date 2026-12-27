"""Provisional website rules, and the mapping from Person B's observations to them.

These are NOT the official criteria. They exist so a demo can show the scoring working before
the official rules are approved, and are used only when RISK_RULES_PROFILE=provisional. Every
score made with them is labelled provisional. Official rules in Person A's catalogue always win.

Codes, weights and bands are the team's earlier website placeholders (`da2ebe0`); the conditions
follow docs/development/PROPOSAL_FINDINGS_TO_CRITERIA.md. There are no provisional payment rules:
project-context/10_PAYMENT_RED_FLAGS.md says payment red flags must not be invented.

A criterion that can't be decided from the evidence is NOT_ASSESSABLE. It is never a guess and
never counts as safe.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any
from urllib.parse import urlsplit

from backend.orchestration.planner import registered_domain

PROVISIONAL_VERSION = "0.2.0-provisional.1"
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
        return "NOT_ASSESSABLE", "The page is behind a CAPTCHA or protection."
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
    gated = any((by_code.get(c) or {}).get("status") == "PRESENT" for c in ("WEB_CAPTCHA_GATE", "WEB_PROTECTED_CONTENT"))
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
