---
name: aegispatrol-investigation
description: Passive, SSRF-safe website, infrastructure, and payment investigation procedures for AegisPatrol Person B.
---

# AegisPatrol Investigation Skill

Use this skill when designing, implementing, or debugging `backend/investigation/`.

## 1. URL Validation & Canonicalization
- Accept only `http://` and `https://` schemes; reject `file://`, `ftp://`, `javascript:`, `data:`, and schemeless inputs.
- Reject embedded credentials (`user:pass@host`), control characters, and malformed ports.
- Normalize hostnames to lowercase (with IDNA/punycode handling) and strip fragments (`#...`).

## 2. SSRF & Redirect Validation
- Resolve DNS (`A` and `AAAA`) before any connection and reject any target where **any** resolved IP is loopback, private (RFC1918 / IPv6 ULA), link-local (`169.254.0.0/16`, `fe80::/10`), multicast, or reserved.
- Re-validate every HTTP redirect hop (`301`, `302`, `303`, `307`, `308`) independently; cap redirects (`MAX_REDIRECTS <= 5`) and detect redirect loops.
- Document DNS-rebinding/TOCTOU boundaries honestly: Playwright request interception alone is not full network isolation.

## 3. Safe Playwright Usage
- Launch headless browser with downloads disabled, strict navigation/page timeouts, and bounded viewport/content size.
- Intercept and block non-HTTP(S) subrequests and requests resolving to private/local IPs.
- **Never** fill or submit forms, click payment buttons, enter credentials, or bypass CAPTCHAs/anti-bot gates.

## 4. Website Extraction (Phase B1)
- Collect: final URL, HTTP status code, redirect chain, page title (handle missing title gracefully), visible text (bounded), and structural form inventory (`action`, `method`, input field types — **no submission**).
- Capture full-page or viewport screenshot cleanly; handle screenshot failure without crashing the investigation.

## 5. Infrastructure Intelligence (Phase B2)
- Collect DNS (`A`, `AAAA`, `MX`, `NS`, `CNAME`), resolved IPs, ASN, RDAP domain/IP registration, TLS certificate metadata (issuer, subject, SANs, validity), and hosting/CDN hints when supported.
- Attach `collection_source` and UTC `collected_at` to every observation. Keep unknown fields `null`/`unknown`; never infer ownership from shared hosting/CDN.

## 6. Payment Intelligence (Phase B3)
- Extract public UPI IDs, payment links, payment-related text, QR codes (decode via OpenCV/decoder), and OCR text from images when applicable.
- Normalize payment identifiers and link every observation to captured evidence IDs.
- Support 16 configurable red-flag slots marked `TBD` until official definitions are provided.

## 7. Structured Findings & Partial States
- Emit `WebsiteFinding`, `InfrastructureFinding`, and `PaymentFinding` aligned with `project-context/05_API_CONTRACT.md`.
- Supported statuses: `PRESENT`, `ABSENT`, `NOT_ASSESSABLE` (and `REQUIRES_VERIFICATION` where specified for payment slots).
- Preserve partial results (`PARTIAL`) when some stages succeed and others fail or time out.
