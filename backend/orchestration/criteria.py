"""Red flags from the Cyber Crime Wing requirement document, worked out from stored evidence.

Section (g) of that document names 16 payment flags and section (i) the website flags. It gives no
test for any of them, so the tests here are the team's. Each result is PRESENT, ABSENT or
NOT_ASSESSABLE with a reason in plain words. When evidence can't settle a flag, it stays
NOT_ASSESSABLE and out of the score.
"""

from __future__ import annotations

import re
from typing import Any

from backend.intelligence.normalization import detect_lookalike_domains
from backend.orchestration.facts import Facts, gateways_named, host_of
from backend.orchestration.planner import registered_domain
from backend.orchestration.provisional_rules import _SENTENCE, _WARNING
from backend.orchestration.rules_config import RulesConfig

Result = tuple[str, str]
PRESENT, ABSENT, UNKNOWN = "PRESENT", "ABSENT", "NOT_ASSESSABLE"

_OFFER = re.compile(
    r"\bguaranteed\b.{0,40}\b(?:returns?|profits?|income|earnings?)\b|\b(?:double|triple) your (?:money|investment)\b"
    r"|\b\d{2,3}\s?% (?:\w+ ){0,2}(?:daily|weekly|monthly)\b|\b(?:daily|weekly|monthly)\b.{0,20}\b\d{2,3}\s?%"
    r"|\b(?:[89]\d)\s?% (?:off|discount)\b|\byou(?:'ve| have)? won\b|\brisk[- ]free (?:returns?|profits?)\b"
    r"|\bearn (?:rs\.?|\u20b9|inr) ?[\d,]{4,}.{0,15}\b(?:daily|per day|a day)\b", re.I)
_URGENT = re.compile(
    r"\b(?:within|in) (?:the next )?\d{1,2} ?(?:hours?|hrs?|minutes?|mins?)\b|\b(?:pay|act|update|verify) (?:now|immediately|today)\b"
    r"|\b(?:account|number|connection|service)\b.{0,30}\b(?:blocked|suspended|disconnected|frozen|deactivated)\b"
    r"|\b(?:last chance|offer ends|expires today|today only|avoid (?:arrest|court|penalty|disconnection))\b", re.I)
_ASK = re.compile(r"\b(?:enter|provide|submit|share|type|confirm|update|give|fill|upload)\b", re.I)
_SENSITIVE = re.compile(
    r"\b(?:otp|cvv|(?:upi|atm|card)[ -]?pin|m-?pin|aadhaar|pan (?:card|number)|card number|net ?banking password|account number)\b", re.I)
_SUPPORT = re.compile(r"\b(?:customer (?:care|support|service)|helpline|toll[- ]free)\b.{0,60}?(?<!\d)(?:\+?91[\s-]?|0)?[6-9]\d{4}[\s-]?\d{5}(?!\d)", re.I)
_GIFT = re.compile(r"\b(?:gift ?cards?|gift ?vouchers?|google play (?:card|code)|itunes card|amazon (?:pay )?gift)\b", re.I)
_PAYISH = re.compile(r"\b(?:pay|send|buy|purchase|redeem|share|scratch|code)\b", re.I)
_ANON = re.compile(r"\b(?:western union|moneygram|anonymous (?:payment|transfer)|untraceable|cash deposit machine|cardless cash)\b", re.I)
_PERSONAL = re.compile(r"\b(?:personal|individual|savings?) (?:bank )?(?:account|a/c|upi)\b", re.I)
_OFFICIAL_CLAIM = re.compile(r"\b(?:government of|govt\.? of|ministry of|reserve bank|income tax department|police|e-?challan|bank ltd|bank limited)\b", re.I)
_WORD = re.compile(r"[a-z]{4,}")
_GENERIC = frozenset("https www com shop store online site pay payment payments official india limited private bank account upi "
                     "services service enterprises enterprise traders with your home page welcome".split())


def _asks(text: str | None, test: Any, found: str, absent: str = "Not found in the page text.") -> Result:
    if not text:
        return UNKNOWN, "The page text wasn't available."
    # Safety advice such as "never share your OTP" is not a request.
    hit = next((s for s in _SENTENCE.split(text) if not _WARNING.search(s) and test(s)), None)
    return (PRESENT, f'{found} ("{hit.strip()[:120]}")') if hit else (ABSENT, absent)


def _words(*parts: str | None) -> set[str]:
    return {w for p in parts if p for w in _WORD.findall(p.lower())} - _GENERIC


def _identity(facts: Facts) -> set[str]:
    """Words the site uses to name itself: its domain and page title."""
    return _words(facts.target_domain.split(".")[0], facts.title)


def _related(a: set[str], b: set[str]) -> bool:
    return any(x in y or y in x for x in a for y in b)


def _official(facts: Facts, rules: RulesConfig) -> bool:
    return any(facts.domain == d or facts.domain.endswith("." + d) or host_of(facts.final_url).endswith(d)
               for n in rules.protected_names for d in n.domains)


def _names_in(text: str, rules: RulesConfig) -> list[str]:
    text = text.lower()
    return [n.name for n in rules.protected_names
            if any(re.search(rf"(?<![a-z0-9]){re.escape(a.lower())}(?![a-z0-9])", text) for a in (n.name, *n.aliases))]


def _impersonation(facts: Facts, rules: RulesConfig, asks_something: bool) -> Result:
    if not rules.protected_names:
        return UNKNOWN, "No protected names are configured."
    if _official(facts, rules):
        return ABSENT, "This is an official domain of a protected name."
    label = facts.target_domain.rsplit(".", 1)[0].replace("-", " ").replace(".", " ")
    in_domain = _names_in(label, rules)
    if in_domain:
        return PRESENT, f"The domain uses the name {in_domain[0]} but isn't one of its official domains."
    if facts.readable is False or facts.title is None:
        return UNKNOWN, "The page title wasn't available."
    in_title = _names_in(facts.title, rules)
    if in_title and asks_something:
        return PRESENT, f"The page calls itself {in_title[0]}, asks for details or money, and isn't on an official domain."
    return ABSENT, "The page doesn't present itself as a protected name."


def _lookalike(facts: Facts, rules: RulesConfig, blacklisted: list[str]) -> Result:
    if _official(facts, rules):
        return ABSENT, "This is an official domain."
    known = [d for n in rules.protected_names for d in n.domains if len(d.split(".")[0]) >= 4] + blacklisted
    if not known:
        return UNKNOWN, "There are no known domains to compare with."
    leads = detect_lookalike_domains(facts.target_domain, [d for d in known if d != facts.target_domain], threshold=0.85)
    return (PRESENT, f"Looks like {leads[0][0]}.") if leads else (ABSENT, "Not similar to a protected or blacklisted domain.")


def website_flags(
    facts: Facts, base: dict[str, dict[str, Any]], rules: RulesConfig, intel: dict[str, Any],
    related: list[dict[str, Any]], earlier: dict[str, Any] | None, now: dict[str, Any], blacklisted: list[str],
) -> dict[str, tuple[str, str, str | None]]:
    """The flags beyond the six in provisional_rules. Third item: the evidence each one came from."""
    text = None if facts.readable is False else facts.text
    html, rdap, dns = facts.text_evidence_id, facts.rdap_evidence_id, facts.dns_evidence_id
    offer = _asks(text, _OFFER.search, "Promises that are unlikely to be real")
    urgent = _asks(text, _URGENT.search, "Pressure to act fast")
    sensitive = _asks(text, lambda s: _ASK.search(s) and _SENSITIVE.search(s), "Asks for private details")
    support = _asks(text, _SUPPORT.search, "Support is offered on a mobile number")
    login = base["WEB_04_CREDENTIAL_FORM"]["status"]
    risky = [offer[0], urgent[0], sensitive[0], login]
    asks = sensitive[0] == PRESENT or login == PRESENT or bool(facts.payees())

    if facts.rdap is None:
        whois: Result = (UNKNOWN, "The registry didn't answer.")
    else:
        owner = str(facts.rdap.get("registrant_summary") or "")
        hidden = not owner or re.search(r"redact|privacy|proxy|protect|withheld", owner, re.I)
        whois = (PRESENT, "The registrant is hidden. Many honest sites do this too.") if hidden else (ABSENT, "The registrant is published.")

    young = base["WEB_02_YOUNG_DOMAIN"]["status"]
    if young == ABSENT or (young == PRESENT and set(risky) == {ABSENT}):
        new_risky: Result = (ABSENT, "Not a new domain with high-risk content.")
    elif young == PRESENT and PRESENT in risky:
        new_risky = (PRESENT, "The domain is new and the page has high-risk content.")
    else:
        new_risky = (UNKNOWN, "The domain's age or the page content isn't known.")

    status = intel["blacklist_status"]
    listed = [e for e in intel["entries"] if e["list_type"] == "BLACKLISTED"]
    if status == "CONFIRMED_BLACKLISTED":
        blacklist: Result = (PRESENT, f"Listed by {', '.join(sorted({e['source'] for e in listed}))}.")
    elif status == "UNKNOWN":
        blacklist = (UNKNOWN, "No blacklist has been imported yet.")
    else:
        blacklist = (ABSENT, "Not in any imported blacklist.")

    bad = [r for r in related if r["strength"] != "weak" and (r["blacklist_status"] == "CONFIRMED_BLACKLISTED" or r["previously_actioned"])]
    if bad:
        infra: Result = (PRESENT, f"Shares {bad[0]['links'][0]['type'].replace('_', ' ')} with {bad[0]['domain']}.")
    elif now["ips"] or now["certificate"]:
        infra = (ABSENT, "No meaningful link to a blacklisted or actioned site.")
    else:
        infra = (UNKNOWN, "Hosting details weren't collected.")

    if not earlier or not earlier["ips"] or not now["ips"]:
        moved: Result = (UNKNOWN, "There is no earlier check to compare with.")
    elif not set(earlier["ips"]) & set(now["ips"]) and set(earlier["hosting"]) != set(now["hosting"]):
        moved = (PRESENT, "The site moved to a different host since the last check.")
    else:
        moved = (ABSENT, "Hosting matches the earlier check.")

    copies = [r["domain"] for r in related if any(link["type"] == "identical_content" for link in r["links"])]
    if copies:
        copied: Result = (PRESENT, f"The page text is identical to {copies[0]}.")
    elif text and now["content_length"] >= 200:
        copied = (ABSENT, "No other checked site has the same text.")
    else:
        copied = (UNKNOWN, "There wasn't enough page text to compare.")

    others, actions = intel["other_complaint_count"], intel["previous_actions"]
    return {
        "WEB_03_BRAND_IMPERSONATION": (*_impersonation(facts, rules, asks), html),
        "WEB_06_HIDDEN_WHOIS": (*whois, rdap),
        "WEB_07_LOOKALIKE_DOMAIN": (*_lookalike(facts, rules, blacklisted), None),
        "WEB_08_BLACKLIST_MATCH": (*blacklist, None),
        "WEB_09_UNREALISTIC_OFFER": (*offer, html),
        "WEB_10_URGENT_DEMAND": (*urgent, html),
        "WEB_11_SENSITIVE_REQUEST": (*sensitive, html),
        "WEB_12_REPORTED_BEFORE": (
            *((PRESENT, f"Named in {others} other complaint(s).") if others and not intel["whitelisted"]
              else (ABSENT, "Whitelisted, so other mentions aren't counted." if others else "Not named in any other complaint.")), None),
        "WEB_13_NEW_AND_HIGH_RISK": (*new_risky, rdap),
        "WEB_14_BAD_INFRASTRUCTURE": (*infra, dns),
        "WEB_15_ACTIONED_BEFORE": (
            *((PRESENT, f"Action recorded on {actions[0]['at'][:10]} by {actions[0]['by']}.") if actions
              else (ABSENT, "No earlier action is recorded.")), None),
        "WEB_16_CHANGING_INFRASTRUCTURE": (*moved, dns),
        "WEB_17_FAKE_SUPPORT": (*support, html),
        "WEB_18_COPIED_CONTENT": (*copied, html),
    }


def payment_flags(
    facts: Facts, rules: RulesConfig, earlier: dict[str, Any] | None
) -> dict[str, tuple[str, str, str | None]]:
    """The 16 flags in section (g), in the document's order."""
    text = None if facts.readable is False else facts.text
    ev, html = facts.payment_evidence_id, facts.text_evidence_id
    if facts.payment is None:
        nothing: Result = (UNKNOWN, "Payment details weren't available.")
    else:
        nothing = (UNKNOWN, "No payment details were found on the page.")
    upis, banks, coins = (facts.payees(t) for t in ("upi_id", "bank_account_candidate", "crypto_wallet_candidate"))
    payees = upis + banks + coins
    named = gateways_named(facts, rules.gateways)
    gateway_hosts = {h: g for g, hosts in rules.gateways.items() for h in hosts}
    links = sorted({registered_domain(host_of(i["normalized_value"])) for i in facts.of_type("payment_url")} - {""})
    away = [d for d in links if d not in (facts.target_domain, facts.domain) and d not in gateway_hosts]
    generic_gateway = any(i["normalized_value"] == "payment_gateway" for i in facts.of_type("payment_keyword"))
    qr = [i for i in facts.of_type("upi_uri") if i.get("source_type") == "qr_code"]
    names = sorted({str((i.get("metadata") or {}).get("pn") or "").replace("+", " ").strip() for i in facts.of_type("upi_uri")} - {""})
    site = _identity(facts)
    phone_upi = [u for u in upis if re.fullmatch(r"(?:91)?[6-9]\d{9}", u.split("@")[0])]
    gift = _asks(text, lambda s: _GIFT.search(s) and _PAYISH.search(s), "Asks for gift cards or vouchers")
    anon = _asks(text, _ANON.search, "Offers a hard-to-trace transfer")

    if coins:
        anonymous: Result = (PRESENT, "Money is sent to a cryptocurrency wallet.")
    elif PRESENT in (gift[0], anon[0]):
        anonymous = anon if anon[0] == PRESENT else gift
    else:
        anonymous = (ABSENT, "Only traceable payment methods were found.") if payees or named else nothing

    personal = _asks(text, _PERSONAL.search, "Points to a personal account")
    if phone_upi:
        personal = (PRESENT, f"{phone_upi[0]} is a UPI ID made from a mobile number.")
    elif personal[0] != PRESENT:
        personal = (UNKNOWN, "The account holder's type isn't shown. Check with the bank.") if upis or banks else nothing

    if names and site:
        ok = _related(_words(*names), site)
        third: Result = (ABSENT, "The payee name matches the website.") if ok else (PRESENT, f'The payee is "{names[0][:60]}", which doesn\'t match the website.')
    else:
        third = (UNKNOWN, "The payee's name isn't shown.") if payees else nothing

    odd = [u for u in upis if not _related(_words(u.split("@")[0]), site)]
    if not upis or not site:
        mismatch: Result = nothing if not upis else (UNKNOWN, "The site doesn't name a business.")
    else:
        mismatch = (PRESENT, f"{odd[0]} doesn't resemble the site's name.") if odd else (ABSENT, "The UPI ID resembles the site's name.")

    if named:
        unknown_gateway: Result = (ABSENT, f"Names a known gateway: {', '.join(named)}.")
    else:
        unknown_gateway = (PRESENT, "Mentions a payment gateway without naming a known one.") if generic_gateway else (UNKNOWN, "No gateway is mentioned.")

    banned = sorted(set(rules.unauthorised_gateways) & (set(named) | set(links)))
    unauthorised: Result = (
        (PRESENT, f"{banned[0]} is on the unauthorised list.") if banned
        else (UNKNOWN, "Needs checking against the RBI's list of authorised payment aggregators."))

    linked_gateways = {gateway_hosts[d] for d in links if d in gateway_hosts}
    if named and links:
        wrong = not set(named) & linked_gateways and bool(away)
        gateway_match: Result = (PRESENT, f"Names {named[0]}, but the payment link goes to {away[0]}.") if wrong else (ABSENT, "Payment links fit the named gateway.")
    else:
        gateway_match = (UNKNOWN, "There is no named gateway and payment link to compare.")

    if facts.domain != facts.target_domain and facts.domain not in gateway_hosts and (payees or links):
        other_page: Result = (PRESENT, f"The payment page is on {facts.domain}, not {facts.target_domain}.")
    else:
        other_page = (ABSENT, "The payment page is on the reported domain.") if payees or links else nothing

    if coins and not (upis or banks or named):
        crypto: Result = (PRESENT, "Cryptocurrency is the only payment method found.")
    else:
        crypto = (ABSENT, "Other payment methods are offered.") if payees or named else nothing

    if qr:
        nameless = [i for i in qr if not str((i.get("metadata") or {}).get("pn") or "").strip()]
        qr_name: Result = (PRESENT, "A payment QR code has no payee name.") if nameless else (ABSENT, "The QR code names the payee.")
    else:
        qr_name = (UNKNOWN, "No payment QR code was read.")

    claim = f"{facts.title or ''} {(text or '')[:600]}"
    official = bool(_OFFICIAL_CLAIM.search(claim)) or bool(_names_in(facts.title or "", rules))
    if official and (coins or gift[0] == PRESENT or phone_upi):
        method: Result = (PRESENT, "Claims to be a bank, government body or known company, but takes payment in an unlikely way.")
    else:
        method = (UNKNOWN, "There isn't enough to compare the method with the organisation.") if payees else nothing

    if not earlier or not earlier["payees"] or not payees:
        changed: Result = (UNKNOWN, "There is no earlier payee to compare with.") if payees else nothing
    else:
        changed = (PRESENT, "The payees differ from the earlier check.") if set(earlier["payees"]) != set(payees) else (ABSENT, "The payees match the earlier check.")

    several = len(payees) > 1
    return {
        "PAY_01_ANONYMOUS_TRANSFER": (*anonymous, ev),
        "PAY_02_PERSONAL_ACCOUNT": (*personal, ev),
        "PAY_03_THIRD_PARTY_ACCOUNT": (*third, ev),
        "PAY_04_UPI_MISMATCH": (*mismatch, ev),
        "PAY_05_MULTIPLE_PAYEES": (
            *(nothing if not payees else (PRESENT, f"{len(payees)} different payees were found.") if several else (ABSENT, "Only one payee was found.")), ev),
        "PAY_06_LINK_TO_OTHER_DOMAIN": (
            *((UNKNOWN, "No payment link was found.") if not links else (PRESENT, f"A payment link goes to {away[0]}.") if away
              else (ABSENT, "Payment links stay on the site or a known gateway.")), ev),
        "PAY_07_UNKNOWN_GATEWAY": (*unknown_gateway, ev),
        "PAY_08_UNAUTHORISED_GATEWAY": (*unauthorised, ev),
        "PAY_09_GATEWAY_MISMATCH": (*gateway_match, ev),
        "PAY_10_PAGE_ON_OTHER_DOMAIN": (*other_page, ev),
        "PAY_11_CRYPTO_ONLY": (*crypto, ev),
        "PAY_12_GIFT_CARD": (*gift, html),
        "PAY_13_QR_NO_NAME": (*qr_name, ev),
        "PAY_14_METHOD_MISMATCH": (*method, ev),
        "PAY_15_CHANGING_PAYEE": (*changed, ev),
        "PAY_16_DETAILS_IN_TEXT": (
            *(nothing if not payees else (ABSENT, "The page also uses a payment gateway.") if named or linked_gateways
              else (PRESENT, "Payment details are written out, with no payment gateway.")), ev),
    }


def phrase_flags(facts: Facts, rules: RulesConfig, category: str) -> dict[str, tuple[str, str, str | None]]:
    text = None if facts.readable is False else facts.text
    out = {}
    for rule in rules.custom_phrase_rules:
        if rule.enabled and rule.category == category:
            wanted = [p.lower() for p in rule.phrases]
            out[rule.code] = (*_asks(text, lambda s, w=wanted: any(p in s.lower() for p in w), "Matched a configured phrase"),
                              facts.text_evidence_id)
    return out


def as_findings(results: dict[str, tuple[str, str, str | None]], catalogue: dict[str, dict[str, Any]]) -> list[dict[str, Any]]:
    return [
        {
            "criterion_code": code,
            "title": catalogue[code]["title"],
            "status": status,
            "not_assessable_reason": reason if status == UNKNOWN else None,
            "evidence_ids": [evidence] if evidence and status != UNKNOWN else [],
            "details": {"reason": reason},
        }
        for code, (status, reason, evidence) in results.items() if code in catalogue
    ]


def payment_overview(facts: Facts, rules: RulesConfig, flags: dict[str, str]) -> dict[str, Any]:
    """The payment table in section (h)."""
    modes = {PAYEE for kind, PAYEE in (("upi_id", "UPI"), ("bank_account_candidate", "Bank transfer"), ("crypto_wallet_candidate", "Cryptocurrency")) if facts.payees(kind)}
    if any(i.get("source_type") == "qr_code" for i in facts.of_type("upi_uri")):
        modes.add("UPI QR")
    words = {i["normalized_value"] for i in facts.of_type("payment_keyword")}
    modes |= {label for key, label in (("neft", "NEFT"), ("rtgs", "RTGS"), ("imps", "IMPS"), ("netbanking", "Net banking"), ("upi", "UPI"),
                                       ("bank_transfer", "Bank transfer")) if key in words}
    text = facts.text or ""
    modes |= {label for label, pattern in (
        ("Card", r"\b(?:debit|credit) card\b|\bcard number\b"), ("Gift card or voucher", _GIFT.pattern),
        ("Wallet", r"\b(?:paytm|phonepe|mobikwik|freecharge|amazon pay) wallet\b|\be-?wallet\b"),
        ("International", r"\b(?:swift code|iban|western union|moneygram|wise transfer)\b")) if re.search(pattern, text, re.I)}
    gateways = gateways_named(facts, rules.gateways)
    if gateways:
        modes.add("Payment gateway")
    links = sorted({host_of(i["normalized_value"]) for i in facts.of_type("payment_url")} - {""})
    if links:
        modes.add("Payment link")
    known = {h for hosts in rules.gateways.values() for h in hosts}
    named_payee = any(str((i.get("metadata") or {}).get("pn") or "").strip() for i in facts.of_type("upi_uri"))
    yes_no = {PRESENT: "Yes", ABSENT: "No"}
    return {
        "payment_modes": sorted(modes),
        "payment_gateway": gateways,
        "gateway_domains": [h for h in links if registered_domain(h) in known] or links,
        "beneficiary_information": "Visible" if named_payee else "Not visible",
        "payees": facts.payees(),
        "anonymous_payment": yes_no.get(flags.get("PAY_01_ANONYMOUS_TRANSFER", ""), "Unknown"),
        "suspicious_payment": "Yes" if PRESENT in flags.values() else "No" if ABSENT in flags.values() else "Unknown",
        "unauthorised_gateway": "Yes" if flags.get("PAY_08_UNAUTHORISED_GATEWAY") == PRESENT else "Requires verification",
        "red_flag_count": sum(1 for s in flags.values() if s == PRESENT),
    }
