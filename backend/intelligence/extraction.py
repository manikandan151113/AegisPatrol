import re
from typing import List, Dict, Any
from urllib.parse import urlparse
from backend.intelligence.normalization import normalize_indicator, compute_dedup_hash, normalize_domain, split_domain

# Deterministic regex patterns for cybercrime indicators
URL_REGEX = re.compile(
    r"\b(?:https?|hxxps?)://[^\s<>\"'\)]+",
    re.IGNORECASE,
)

# Common and frequently abused endings. Everyday words that are also endings (help, money, today,
# work...) are left out: "he paid him.Today" isn't a website. Full links are found whatever the ending.
_TLDS = (
    r"co\.in|org\.in|net\.in|gov\.in|ac\.in|nic\.in|co\.uk|org\.uk|com\.au|com|in|org|net|xyz|top|site|online|vip|"
    "club|shop|store|info|biz|io|me|app|link|live|pro|cc|co|us|uk|tk|ml|ga|cf|gq|pw|ws|su|ru|cn|icu|buzz|click|"
    "fun|bid|win|bet|casino|loan|finance|website|space|tech|cloud|dev|ai|tv|asia|eu|life|world|ltd|mobi|cyou|"
    "sbs|cfd|rest|page|trade|exchange|digital|network|agency|services|solutions|bank"
)
# Not after "@": the domain of an email address isn't a suspect website.
DOMAIN_REGEX = re.compile(rf"(?<![@\w.\-])(?:[a-zA-Z0-9-]+\.)+(?:{_TLDS})\b(?!@)", re.IGNORECASE)
IPV4_REGEX = re.compile(
    r"\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b"
)
EMAIL_REGEX = re.compile(
    r"\b[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}\b",
    re.IGNORECASE,
)
# Indian UPI IDs (e.g. name@okaxis). An email always has a dot after the @ part; a UPI ID never does.
UPI_REGEX = re.compile(
    r"(?<![\w.%+\-])([a-zA-Z0-9][a-zA-Z0-9.\-_]{1,255}@[a-zA-Z][a-zA-Z0-9]{1,31})(?!\.?[a-zA-Z0-9_\-]|\[\.|\(\.)"
)
# Known bank and app endings. Anything else is still recorded, but as "possible": the list changes
# often, and a missed payee is worse than one an officer has to check.
KNOWN_UPI_HANDLES = frozenset(
    "okaxis okicici oksbi okhdfcbank ybl ibl axl paytm ptyes ptaxis ptsbi pthdfc upi apl yapl rapl fbl icici sbi "
    "hdfcbank axisbank kotak indus federal barodampay idfcbank idbi aubank yesbank pnb unionbank canarabank cnrb boi "
    "cbin indianbank kvb tmb sib cub rbl bandhan equitas ujjivan airtel jio postbank freecharge mobikwik amazonpay "
    "gpay phonepe slice jupiteraxis fi niyo".split()
)
PHONE_REGEX = re.compile(
    r"(?<!\d)(?:\+91[\-\s]?|0)?[6-9]\d{4}[\-\s]?\d{5}(?!\d)"
)
INSTAGRAM_REGEX = re.compile(
    r"https?://(?:www\.)?instagram\.com/(?!(?:p|reel|reels|stories|explore|tv)/)[a-zA-Z0-9_.]+/?", re.IGNORECASE
)
FACEBOOK_REGEX = re.compile(
    r"https?://(?:www\.|m\.)?(?:facebook\.com|fb\.com)/[a-zA-Z0-9_.\-/?=&]+",
    re.IGNORECASE,
)
TELEGRAM_REGEX = re.compile(r"https?://(?:t\.me|telegram\.me)/(?:joinchat/|\+)?[a-zA-Z0-9_\-]+", re.IGNORECASE)
WHATSAPP_REGEX = re.compile(
    r"https?://(?:wa\.me|api\.whatsapp\.com|chat\.whatsapp\.com)/[a-zA-Z0-9_.\-/?=&]+",
    re.IGNORECASE,
)
OTHER_SOCIAL_REGEX = re.compile(
    r"https?://(?:www\.|m\.)?(?:x\.com|twitter\.com|youtube\.com|youtu\.be|linkedin\.com|threads\.net|snapchat\.com|"
    r"sharechat\.com|discord\.gg)/[^\s<>\"')]+",
    re.IGNORECASE,
)


def _handle_regex(names: str, handle: str) -> "re.Pattern[str]":
    """"Instagram: @shop", "Telegram channel @quick" or "insta id is fake_shop"."""
    kind = r"(?:id|handle|username|user|account|profile|page|channel|group|bot)"
    return re.compile(
        rf"\b(?:{names})\b[ \t]*(?:{kind}[ \t]*){{0,2}}(?:is|named|:|-|=)?[ \t]*(@{handle})"
        rf"|\b(?:{names})[ \t]+(?:id|handle|username)[ \t]*(?:is[ \t]|:|=)[ \t]*({handle})"
        rf"|\b(?:{names})[ \t]+(?:id|handle|username)[ \t]+((?=[\w.]*[0-9_]){handle})",
        re.IGNORECASE,
    )


INSTAGRAM_HANDLE_REGEX = _handle_regex("instagram|insta", r"[a-zA-Z0-9_](?:[a-zA-Z0-9_.]{1,28})[a-zA-Z0-9_]")
TELEGRAM_HANDLE_REGEX = _handle_regex("telegram", r"[a-zA-Z][a-zA-Z0-9_]{3,31}")
WHATSAPP_NUMBER_REGEX = re.compile(
    r"\bwhats\s?app\b[^\d\n+]{0,30}((?:\+?91[\-\s]?|0)?[6-9]\d{4}[\-\s]?\d{5})(?!\d)"
    r"|(?<!\d)((?:\+?91[\-\s]?|0)?[6-9]\d{4}[\-\s]?\d{5})[ \t]*(?:\(|on[ \t]|via[ \t])?whats\s?app\b",
    re.IGNORECASE,
)
# Digits count as an account number only straight after "account", "a/c" or similar.
BANK_ACCOUNT_REGEX = re.compile(
    r"\b(?:a/c|acct?|account)\b\.?[ \t]*(?:no|number|num|#)?\.?[ \t]*(?:is\b|:|-|=)?[ \t]*(\d{9,18})(?!\d)", re.IGNORECASE
)
IFSC_REGEX = re.compile(r"\b[A-Z]{4}0[A-Z0-9]{6}\b")
CRYPTO_REGEX = re.compile(r"\b(?:bc1[ac-hj-np-z02-9]{25,87}|0x[a-fA-F0-9]{40})\b")
# These shapes also occur in ordinary codes, so they need a crypto word nearby.
CRYPTO_CONTEXT_REGEX = re.compile(
    r"\b(?:bitcoin|btc|usdt|tether|trc-?20|tron|crypto|wallet)\b[^\n]{0,60}?\b(T[1-9A-HJ-NP-Za-km-z]{33}|[13][1-9A-HJ-NP-Za-km-z]{25,34})\b",
    re.IGNORECASE,
)
# Hosted pages whose only purpose is taking a payment.
PAYMENT_LINK_HOSTS = frozenset({
    "rzp.io", "razorpay.me", "pages.razorpay.com", "paytm.me", "p.paytm.me", "cfre.in", "payments.cashfree.com",
    "imjo.in", "instamojo.com", "buy.stripe.com", "paypal.me", "pmny.in", "phon.pe",
})
# Platforms anyone can post on. The profile link is the lead; the platform itself is not a suspect.
PLATFORM_HOSTS = frozenset({
    "instagram.com", "facebook.com", "fb.com", "t.me", "telegram.me", "wa.me", "whatsapp.com", "x.com", "twitter.com",
    "youtube.com", "youtu.be", "linkedin.com", "threads.net", "snapchat.com", "sharechat.com", "discord.gg",
}) | PAYMENT_LINK_HOSTS


def _domain_kind(host: str) -> str:
    label, ending = split_domain(host)
    return "domain" if normalize_domain(host) == f"{label}.{ending}" else "subdomain"


def _is_platform(host: str) -> bool:
    host = host.lower()
    return any(host == p or host.endswith("." + p) for p in PLATFORM_HOSTS)

class DeterministicExtractor:
    """Extracts cybercrime indicators deterministically with full provenance."""

    def extract_from_text(
        self,
        text: str,
        complaint_id: str,
        source_field: str = "incident_summary",
    ) -> List[Dict[str, Any]]:
        if not text:
            return []

        results: List[Dict[str, Any]] = []

        def _add_match(ind_type: str, raw_val: str, confidence: float = 1.0, **extra: Any):
            cleaned_raw = raw_val.strip().rstrip(".,;)")
            if not cleaned_raw:
                return
            norm_val = normalize_indicator(ind_type, cleaned_raw)
            dedup_hash = compute_dedup_hash(ind_type, norm_val)
            results.append({
                "complaint_id": complaint_id,
                "indicator_type": ind_type,
                "raw_value": cleaned_raw,
                "normalized_value": norm_val,
                "dedup_hash": dedup_hash,
                "extraction_source": "deterministic_parser",
                "extraction_confidence": confidence,
                "metadata": {
                    "source_field": source_field,
                    "extraction_method": "regex_deterministic",
                    **extra,
                },
            })

        # 1. Social URLs & Handles first (more specific than generic URLs)
        for match in INSTAGRAM_REGEX.findall(text):
            _add_match("instagram", match, 0.98)
        for match in FACEBOOK_REGEX.findall(text):
            _add_match("facebook", match, 0.98)
        for match in TELEGRAM_REGEX.findall(text):
            _add_match("telegram", match, 0.98)
        for match in WHATSAPP_REGEX.findall(text):
            _add_match("whatsapp", match, 0.98)
        for match in OTHER_SOCIAL_REGEX.findall(text):
            _add_match("social_profile", match, 0.95)
        for kind, regex in (("instagram", INSTAGRAM_HANDLE_REGEX), ("telegram", TELEGRAM_HANDLE_REGEX)):
            for groups in regex.findall(text):
                _add_match(kind, "@" + next(g for g in groups if g).lstrip("@"), 0.9)
        for groups in WHATSAPP_NUMBER_REGEX.findall(text):
            _add_match("whatsapp", next(g for g in groups if g), 0.9)

        # 2. Generic URLs + automatic domain extraction from URLs
        for match in URL_REGEX.findall(text):
            _add_match("url", match, 1.0)
            norm_u = normalize_indicator("url", match)
            netloc = urlparse(norm_u).netloc.split(":")[0]
            if netloc in PAYMENT_LINK_HOSTS:
                _add_match("payment_link", match, 0.98)
            if netloc and not IPV4_REGEX.fullmatch(netloc) and not _is_platform(netloc):
                ind_t = _domain_kind(netloc)
                _add_match(ind_t, netloc, 0.95)

        # 3. Standalone Domains
        for match in DOMAIN_REGEX.findall(text):
            norm_d = normalize_indicator("domain", match)
            if _is_platform(norm_d):
                continue
            ind_t = _domain_kind(norm_d)
            _add_match(ind_t, match, 0.90)

        # 4. IPv4 Addresses
        for match in IPV4_REGEX.findall(text):
            _add_match("ip", match, 1.0)

        # 5. UPI IDs (check before generic email so @okaxis/@ybl don't get misclassified as email)
        upi_matches = set()
        for match in UPI_REGEX.findall(text):
            upi_matches.add(match.lower())
            if match.rsplit("@", 1)[1].lower() in KNOWN_UPI_HANDLES:
                _add_match("upi_id", match, 0.99)
            else:
                _add_match("upi_id", match, 0.6, needs_verification=True, note="Possible UPI ID: unrecognised ending.")

        # 6. Email Addresses (excluding UPI handles)
        for match in EMAIL_REGEX.findall(text):
            if match.lower() not in upi_matches:
                _add_match("email", match, 0.98)

        # 7. Phone Numbers
        account_numbers = BANK_ACCOUNT_REGEX.findall(text)
        for match in PHONE_REGEX.findall(text):
            if match not in account_numbers:
                _add_match("phone", match, 0.95)

        # 8. Bank accounts, IFSC codes and crypto wallets
        for match in account_numbers:
            _add_match("bank_account", match, 0.9)
        for match in IFSC_REGEX.findall(text):
            _add_match("ifsc", match, 0.95)
        for match in CRYPTO_REGEX.findall(text):
            _add_match("crypto_wallet", match, 0.95)
        for match in CRYPTO_CONTEXT_REGEX.findall(text):
            _add_match("crypto_wallet", match, 0.8)

        return results
