import hashlib
import re
from difflib import SequenceMatcher
from typing import Tuple, List
from urllib.parse import urlparse, urlunparse, parse_qsl, urlencode

TRACKING_PARAMS = {"utm_source", "utm_medium", "utm_campaign", "utm_term", "utm_content", "fbclid", "gclid", "ref"}

def defang_to_standard(value: str) -> str:
    """Converts defanged indicators like hxxp://example[.]com to http://example.com"""
    cleaned = value.strip()
    cleaned = re.sub(r"^hxxps://", "https://", cleaned, flags=re.IGNORECASE)
    cleaned = re.sub(r"^hxxp://", "http://", cleaned, flags=re.IGNORECASE)
    cleaned = cleaned.replace("[.]", ".").replace("(.)", ".").replace("[:]", ":")
    return cleaned

def normalize_url(raw_url: str) -> str:
    cleaned = defang_to_standard(raw_url)
    if not re.match(r"^https?://", cleaned, flags=re.IGNORECASE):
        cleaned = "http://" + cleaned
    parsed = urlparse(cleaned)
    scheme = parsed.scheme.lower()
    netloc = parsed.netloc.lower()
    if netloc.endswith(":80") and scheme == "http":
        netloc = netloc[:-3]
    elif netloc.endswith(":443") and scheme == "https":
        netloc = netloc[:-4]

    path = parsed.path.rstrip("/") or ""
    filtered_qs = [
        (k, v) for k, v in parse_qsl(parsed.query, keep_blank_values=True)
        if k.lower() not in TRACKING_PARAMS
    ]
    query = urlencode(sorted(filtered_qs))
    return urlunparse((scheme, netloc, path, "", query, ""))

def normalize_domain(raw_domain: str) -> str:
    cleaned = defang_to_standard(raw_domain).lower().strip(".")
    if "://" in cleaned:
        cleaned = urlparse(cleaned).netloc
    if ":" in cleaned:
        cleaned = cleaned.split(":")[0]
    if cleaned.startswith("www."):
        cleaned = cleaned[4:]
    return cleaned

def normalize_phone(raw_phone: str) -> str:
    """Standardizes Indian/international phone numbers to E.164-like digits without losing raw_value."""
    digits = re.sub(r"\D", "", raw_phone)
    if len(digits) == 10 and digits[0] in "6789":
        return f"+91{digits}"
    if len(digits) == 12 and digits.startswith("91"):
        return f"+{digits}"
    if len(digits) == 11 and digits.startswith("0") and digits[1] in "6789":
        return f"+91{digits[1:]}"
    return f"+{digits}" if digits else raw_phone.strip()

def normalize_upi(raw_upi: str) -> str:
    return raw_upi.strip().lower()

def normalize_email(raw_email: str) -> str:
    return defang_to_standard(raw_email).strip().lower()

_HANDLE_HOSTS = {"instagram": "instagram.com", "telegram": "t.me", "facebook": "facebook.com"}

def normalize_social_handle(raw_handle: str, platform: str = "") -> str:
    """One form per account, so "@name" in one complaint matches the profile link in another."""
    cleaned = defang_to_standard(raw_handle).lower()
    cleaned = re.sub(r"^https?://(www\.|m\.)?", "", cleaned)
    if platform == "whatsapp":
        number = re.fullmatch(r"(?:wa\.me/|api\.whatsapp\.com/send/?\?phone=)?\+?([\d\s\-]{10,17})(?:[?&].*)?", cleaned)
        if number:
            return "wa.me/" + normalize_phone(number.group(1)).lstrip("+")
        return cleaned.rstrip("/")
    if platform in ("instagram", "telegram"):
        cleaned = cleaned.split("?")[0]  # drop share-tracking parameters
        cleaned = re.sub(r"^telegram\.me/", "t.me/", cleaned)
    cleaned = cleaned.rstrip("/")
    if cleaned.startswith("@"):
        host = _HANDLE_HOSTS.get(platform)
        return f"{host}/{cleaned[1:]}" if host else cleaned
    return cleaned

def normalize_indicator(indicator_type: str, raw_value: str) -> str:
    if indicator_type == "url":
        return normalize_url(raw_value)
    if indicator_type in ("domain", "subdomain"):
        return normalize_domain(raw_value)
    if indicator_type == "phone":
        return normalize_phone(raw_value)
    if indicator_type == "upi_id":
        return normalize_upi(raw_value)
    if indicator_type == "email":
        return normalize_email(raw_value)
    if indicator_type in ("instagram", "facebook", "telegram", "whatsapp"):
        return normalize_social_handle(raw_value, indicator_type)
    if indicator_type in ("ifsc", "bank_account"):
        return re.sub(r"\s", "", raw_value).upper()
    if indicator_type == "crypto_wallet":
        value = raw_value.strip()  # Base58 addresses are case-sensitive
        return value.lower() if value.lower().startswith(("0x", "bc1")) else value
    if indicator_type == "ip":
        return defang_to_standard(raw_value).strip()
    return raw_value.strip().lower()

def compute_dedup_hash(indicator_type: str, normalized_value: str) -> str:
    payload = f"{indicator_type.lower()}:{normalized_value}".encode("utf-8")
    return hashlib.sha256(payload).hexdigest()

_TWO_PART_TLDS = {"co.in", "org.in", "net.in", "gov.in", "ac.in", "nic.in", "co.uk", "org.uk", "com.au"}

def split_domain(domain: str) -> Tuple[str, str]:
    """("sbionline", "co.in") for www.sbionline.co.in."""
    parts = normalize_domain(domain).split(".")
    size = 2 if len(parts) > 2 and ".".join(parts[-2:]) in _TWO_PART_TLDS else 1
    return (parts[-size - 1] if len(parts) > size else ""), ".".join(parts[-size:])

def domain_variation_type(target: str, known: str) -> str:
    """How a look-alike relates to the known domain, for the officer."""
    (label, tld), (known_label, known_tld) = split_domain(target), split_domain(known)
    if label == known_label:
        return "same_registered_domain" if tld == known_tld else "tld_variation"
    if len(known_label) >= 5 and known_label in label.split("-"):
        return "name_inside_domain"
    return "typographical_variation"

def detect_lookalike_domains(
    target_domain: str, known_domains: List[str], threshold: float = 0.82
) -> List[Tuple[str, float]]:
    """Safely identifies look-alike domains as similarity leads (never exact matches)."""
    norm_target = normalize_domain(target_domain)
    leads: List[Tuple[str, float]] = []
    for known in known_domains:
        norm_known = normalize_domain(known)
        if norm_target == norm_known:
            continue
        ratio = SequenceMatcher(None, norm_target, norm_known).ratio()
        # Another ending (.com -> .in) or a known name inside a longer one can score low on plain similarity.
        if domain_variation_type(norm_target, norm_known) != "typographical_variation" and len(split_domain(norm_known)[0]) >= 4:
            ratio = max(ratio, 0.9)
        if ratio >= threshold:
            leads.append((norm_known, round(ratio, 3)))
    return sorted(leads, key=lambda x: x[1], reverse=True)
