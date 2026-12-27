"""Centralised, bounded, pre-compiled patterns for payment indicator extraction.

IMPORTANT:
- A pattern match indicates an *observed candidate string*, NOT proof of validity,
  active registration, ownership, or fraud.
- Official 16 payment red-flag criteria and weights are TBD and NOT defined here.
"""

from __future__ import annotations

import re

MAX_UPI_URI_LENGTH = 1024
MAX_UPI_ID_LENGTH = 128
BANK_CONTEXT_WINDOW_CHARS = 70
CRYPTO_CONTEXT_WINDOW_CHARS = 80

# 1. UPI ID / VPA candidate pattern (rejects email domains like user@gmail.com
# because '.' is excluded in the negative lookahead immediately after the handle).
UPI_ID_PATTERN = re.compile(
    r"(?<![A-Za-z0-9._%+-])"
    r"([A-Za-z0-9][A-Za-z0-9._-]{1,63}@[A-Za-z][A-Za-z0-9]{1,31})"
    r"(?![A-Za-z0-9_-]|\.[A-Za-z0-9])"  # a full stop may end the sentence; ".com" makes it an email
)

KNOWN_UPI_HANDLES: frozenset[str] = frozenset(
    {
        "upi",
        "okaxis",
        "okhdfcbank",
        "okicici",
        "oksbi",
        "ybl",
        "ibl",
        "axl",
        "paytm",
        "ptyes",
        "ptaxis",
        "ptsbi",
        "pthdfc",
        "apl",
        "yapl",
        "rapl",
        "fbl",
        "barodampay",
        "sbi",
        "hdfcbank",
        "icici",
        "axisbank",
        "kotak",
        "indus",
        "jupiteraxis",
        "slice",
        "freecharge",
        "mobikwik",
        "postbank",
        "pnb",
        "cnrb",
        "boi",
        "federal",
        "idbi",
        "aubank",
    }
)

UPI_CONTEXT_KEYWORDS_PATTERN = re.compile(
    r"(?i)(?:^|[^a-z])(?:upi|vpa|bhim|gpay|google\s+pay|phonepe|paytm|collect|scan\s+and\s+pay|pay\s+to|payment)(?:$|[^a-z])"
)

# 2. UPI URI pattern (bounded match to capture oversized URIs for explicit rejection without ReDoS)
UPI_URI_PATTERN = re.compile(r"(?i)\bupi://pay\?[^\s\"'<>)]{1,2048}")

KNOWN_UPI_URI_PARAMS: frozenset[str] = frozenset(
    {"pa", "pn", "am", "cu", "tn", "tr", "mc", "mode", "orgid", "url", "mam", "tid", "sign"}
)

# 3. IFSC-like code: 4 uppercase letters + literal '0' + 6 alphanumeric characters
IFSC_PATTERN = re.compile(r"(?<![A-Za-z0-9])([A-Z]{4}0[A-Z0-9]{6})(?![A-Za-z0-9])")

# 4. Bank account-number candidates (9-18 digits; ONLY accepted with positive bank context)
BANK_ACCOUNT_PATTERN = re.compile(r"(?<![A-Za-z0-9+])(\d{9,18})(?![A-Za-z0-9])")

BANK_CONTEXT_POSITIVE_PATTERN = re.compile(
    r"(?i)(?:account\s*(?:no|num|number|#)?|a/c\s*(?:no|number)?|acct\s*(?:no)?|acc\s*no|"
    r"bank\s*account|bank\s*a/c|beneficiary|ifsc|neft|rtgs|imps)"
)

BANK_CONTEXT_NEGATIVE_PATTERN = re.compile(
    r"(?i)(?:phone|mobile|mob\.?|tel(?:ephone)?|whatsapp|call|contact|helpline|"
    r"order\s*(?:id|no|num|number|#)?|invoice\s*(?:id|no|num|number|#)?|"
    r"tracking\s*(?:id|no|num|number)?|ticket\s*(?:id|no|num|number)?|"
    r"txn|transaction\s*(?:id|ref)|utr|rrn|otp|pin\s*code|pincode|zip\s*code|postal|\+91)"
)

# 5. Payment URL keyword pattern (token-bounded to avoid matching 'display', 'repay', 'essay')
PAYMENT_URL_KEYWORD_PATTERN = re.compile(
    r"(?i)(?:^|[^a-z0-9])"
    r"(?:payment|payments|checkout|donate|donation|billing|billpay|pay|gateway|merchant|upi|invoice|paynow|order-pay)"
    r"(?:$|[^a-z0-9])"
)

URL_TEXT_PATTERN = re.compile(r"(?i)\bhttps?://[^\s\"'<>)]{1,2048}")

DISALLOWED_URL_SCHEMES: frozenset[str] = frozenset(
    {"javascript", "data", "vbscript", "file", "ftp"}
)

# 6. Configurable payment provider references (provider identification != risk assessment)
PAYMENT_PROVIDER_PATTERNS: dict[str, re.Pattern[str]] = {
    "razorpay": re.compile(r"(?i)(?<![a-z])razorpay(?![a-z])"),
    "paytm": re.compile(r"(?i)(?<![a-z])paytm(?![a-z])"),
    "phonepe": re.compile(r"(?i)(?<![a-z])phonepe(?![a-z])"),
    "google_pay": re.compile(r"(?i)(?<![a-z])(?:google\s+pay|gpay)(?![a-z])"),
    "bhim": re.compile(r"(?i)(?<![a-z])bhim(?:\s+upi)?(?![a-z])"),
    "cashfree": re.compile(r"(?i)(?<![a-z])cashfree(?![a-z])"),
    "payu": re.compile(r"(?i)(?<![a-z])payu(?![a-z])"),
    "ccavenue": re.compile(r"(?i)(?<![a-z])ccavenue(?![a-z])"),
    "billdesk": re.compile(r"(?i)(?<![a-z])billdesk(?![a-z])"),
    "stripe": re.compile(r"(?i)(?<![a-z])stripe(?![a-z])"),
    "paypal": re.compile(r"(?i)(?<![a-z])paypal(?![a-z])"),
    "instamojo": re.compile(r"(?i)(?<![a-z])instamojo(?![a-z])"),
    "juspay": re.compile(r"(?i)(?<![a-z])juspay(?![a-z])"),
    "mobikwik": re.compile(r"(?i)(?<![a-z])mobikwik(?![a-z])"),
    "freecharge": re.compile(r"(?i)(?<![a-z])freecharge(?![a-z])"),
    "amazon_pay": re.compile(r"(?i)(?<![a-z])amazon\s+pay(?![a-z])"),
}

# 7. Cryptocurrency wallet-like candidate patterns (explicit formats; no ownership claims)
CRYPTO_BTC_BECH32_PATTERN = re.compile(
    r"(?<![A-Za-z0-9])(bc1[ac-hj-np-z02-9]{25,87})(?![A-Za-z0-9])"
)
CRYPTO_BTC_BASE58_PATTERN = re.compile(
    r"(?<![A-Za-z0-9])([13][a-km-zA-HJ-NP-Z1-9]{25,34})(?![A-Za-z0-9])"
)
CRYPTO_EVM_PATTERN = re.compile(
    r"(?<![A-Za-z0-9])(0x[a-fA-F0-9]{40})(?![A-Za-z0-9])"
)
CRYPTO_TRON_PATTERN = re.compile(
    r"(?<![A-Za-z0-9])(T[a-km-zA-HJ-NP-Z1-9]{33})(?![A-Za-z0-9])"
)

CRYPTO_CONTEXT_PATTERN = re.compile(
    r"(?i)(?:^|[^a-z])(?:crypto|cryptocurrency|bitcoin|btc|ethereum|eth|usdt|tether|trc20|erc20|tron|wallet|deposit\s+address|blockchain)(?:$|[^a-z])"
)

# 8. Contextual payment keywords (neutral observations only)
PAYMENT_KEYWORD_PATTERNS: dict[str, re.Pattern[str]] = {
    "upi": re.compile(r"(?i)(?<![a-z])upi(?![a-z])"),
    "ifsc": re.compile(r"(?i)(?<![a-z])ifsc(?![a-z])"),
    "neft": re.compile(r"(?i)(?<![a-z])neft(?![a-z])"),
    "rtgs": re.compile(r"(?i)(?<![a-z])rtgs(?![a-z])"),
    "imps": re.compile(r"(?i)(?<![a-z])imps(?![a-z])"),
    "bank_transfer": re.compile(r"(?i)(?<![a-z])bank\s+transfer(?![a-z])"),
    "netbanking": re.compile(r"(?i)(?<![a-z])net\s*banking(?![a-z])"),
    "qr_code": re.compile(r"(?i)(?<![a-z])qr\s*code(?![a-z])"),
    "scan_and_pay": re.compile(r"(?i)(?<![a-z])scan\s*(?:and|&)\s*pay(?![a-z])"),
    "payment_gateway": re.compile(r"(?i)(?<![a-z])payment\s+gateway(?![a-z])"),
    "checkout": re.compile(r"(?i)(?<![a-z])checkout(?![a-z])"),
    "donate": re.compile(r"(?i)(?<![a-z])donate(?![a-z])"),
    "billing": re.compile(r"(?i)(?<![a-z])billing(?![a-z])"),
}
