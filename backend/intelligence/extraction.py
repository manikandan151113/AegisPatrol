import re
from typing import List, Dict, Any
from urllib.parse import urlparse
from backend.intelligence.normalization import normalize_indicator, compute_dedup_hash

# Deterministic regex patterns for cybercrime indicators
URL_REGEX = re.compile(
    r"\b(?:https?|hxxps?)://[^\s<>\"'\)]+",
    re.IGNORECASE,
)

DOMAIN_REGEX = re.compile(
    r"\b(?:[a-zA-Z0-9-]+\.)+(?:com|in|org|net|co\.in|gov\.in|xyz|top|site|online|vip|club|shop|info|biz|io|me|app|link|live|pro)\b",
    re.IGNORECASE,
)
IPV4_REGEX = re.compile(
    r"\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b"
)
EMAIL_REGEX = re.compile(
    r"\b[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}\b",
    re.IGNORECASE,
)
# Indian UPI IDs (e.g., name@okaxis, 9876543210@ybl, merchant@paytm)
UPI_REGEX = re.compile(
    r"\b[a-zA-Z0-9.\-_]{2,256}@(?:okaxis|okicici|oksbi|okhdfcbank|ybl|ibl|axl|paytm|upi|apl|fbl|icici|sbi|hdfcbank|kotak|indus|federal|barodampay|idfcbank|aubank|yesbank|pnb|unionbank|canarabank|boi|cbin|indianbank|kvb|tmb|sib|cub|rbl|bandhan|equitas|ujjivan|airtel|jio|postbank|freecharge|mobikwik|amazonpay|gpay|phonepe|slice|jupiteraxis|fi|niyo)\b",
    re.IGNORECASE,
)
PHONE_REGEX = re.compile(
    r"(?<!\d)(?:\+91[\-\s]?|0)?[6-9]\d{9}(?!\d)"
)
INSTAGRAM_REGEX = re.compile(
    r"(?:https?://(?:www\.)?instagram\.com/[a-zA-Z0-9_.]+/?|(?<=instagram[:\s])@[a-zA-Z0-9_.]+)",
    re.IGNORECASE,
)
FACEBOOK_REGEX = re.compile(
    r"https?://(?:www\.|m\.)?(?:facebook\.com|fb\.com)/[a-zA-Z0-9_.\-/?=&]+",
    re.IGNORECASE,
)
TELEGRAM_REGEX = re.compile(
    r"(?:https?://(?:t\.me|telegram\.me)/[a-zA-Z0-9_]+|(?<=telegram[:\s])@[a-zA-Z0-9_]{4,})",
    re.IGNORECASE,
)
WHATSAPP_REGEX = re.compile(
    r"https?://(?:wa\.me|api\.whatsapp\.com|chat\.whatsapp\.com)/[a-zA-Z0-9_.\-/?=&]+",
    re.IGNORECASE,
)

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

        def _add_match(ind_type: str, raw_val: str, confidence: float = 1.0):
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

        # 2. Generic URLs + automatic domain extraction from URLs
        for match in URL_REGEX.findall(text):
            _add_match("url", match, 1.0)
            norm_u = normalize_indicator("url", match)
            netloc = urlparse(norm_u).netloc.split(":")[0]
            if netloc and not IPV4_REGEX.fullmatch(netloc):
                ind_t = "subdomain" if netloc.count(".") >= 2 and not netloc.endswith(".co.in") else "domain"
                _add_match(ind_t, netloc, 0.95)

        # 3. Standalone Domains
        for match in DOMAIN_REGEX.findall(text):
            norm_d = normalize_indicator("domain", match)
            ind_t = "subdomain" if norm_d.count(".") >= 2 and not norm_d.endswith(".co.in") else "domain"
            _add_match(ind_t, match, 0.90)

        # 4. IPv4 Addresses
        for match in IPV4_REGEX.findall(text):
            _add_match("ip", match, 1.0)

        # 5. UPI IDs (check before generic email so @okaxis/@ybl don't get misclassified as email)
        upi_matches = set()
        for match in UPI_REGEX.findall(text):
            upi_matches.add(match.lower())
            _add_match("upi_id", match, 0.99)

        # 6. Email Addresses (excluding UPI handles)
        for match in EMAIL_REGEX.findall(text):
            if match.lower() not in upi_matches:
                _add_match("email", match, 0.98)

        # 7. Phone Numbers
        for match in PHONE_REGEX.findall(text):
            _add_match("phone", match, 0.95)

        return results
