# 07 — Security Requirements

> **Status:** Canonical Security Baseline — Mandatory for all modules.

## 1. Passive-Only Website Investigation
- Perform **read-only, passive** inspection only (`GET`/`HEAD`, passive DNS, passive TLS, WHOIS).
- **No credential submission:** Never submit login forms, OTPs, fake PII, or payment credentials.
- **No CAPTCHA bypass:** If a target presents a CAPTCHA or anti-bot gate, stop and record `NOT_ASSESSABLE` (with reason `CAPTCHA_GATED`); never bypass or solve it.
- **No exploitation:** Never run vulnerability scanners, fuzzers, SQLi/XSS payloads, or brute-force requests.

## 2. SSRF & Network Guardrails
- Allow **only** `http://` and `https://` schemes.
- Resolve target hostnames before connecting and block:
  - `localhost` and loopback (`127.0.0.0/8`, `::1`)
  - Private RFC1918 ranges (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`)
  - Link-local / cloud metadata (`169.254.0.0/16`, `fe80::/10`)
  - Unspecified / multicast / reserved ranges
- **Redirect validation:** Re-validate **every** HTTP redirect hop against the SSRF policy; cap redirects (`MAX_REDIRECTS=5`).
- Enforce strict connect/read timeouts (`INVESTIGATION_TIMEOUT_SECONDS=30`) and response size limits.

## 3. Human-in-the-Loop & Governance
- **No autonomous enforcement:** AegisPatrol never executes takedowns, blocks, or external reporting automatically.
- **Human approval required:** Official actions require a recorded `officer_reviews` entry with a valid `reviewer_id` and `approved_official_action = 1`.

## 4. Safe Evidence & Data Handling
- Store evidence artifacts locally under `evidence/` (gitignored except `.gitkeep`).
- Compute SHA-256 hashes immediately upon capture and verify before reporting.
- Never commit real NCRP complaints, PII, `.env`, or raw evidence to Git.
- Sanitize all untrusted HTML/text before rendering in `frontend/` to prevent stored XSS.
