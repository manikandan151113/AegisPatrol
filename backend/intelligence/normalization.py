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

def normalize_social_handle(raw_handle: str) -> str:
    cleaned = raw_handle.strip().lower()
    cleaned = re.sub(r"^https?://(www\.)?", "", cleaned)
    cleaned = cleaned.rstrip("/")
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
        return normalize_social_handle(raw_value)
    if indicator_type == "ip":
        return defang_to_standard(raw_value).strip()
    return raw_value.strip().lower()

def compute_dedup_hash(indicator_type: str, normalized_value: str) -> str:
    payload = f"{indicator_type.lower()}:{normalized_value}".encode("utf-8")
    return hashlib.sha256(payload).hexdigest()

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
        if ratio >= threshold:
            leads.append((norm_known, round(ratio, 3)))
    return sorted(leads, key=lambda x: x[1], reverse=True)
