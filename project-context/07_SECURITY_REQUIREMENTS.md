# 07 — Security Requirements

## Core Requirements
- **Local-First Privacy**: Keep complaint records, analysis outputs, and evidence artifacts local by default.
- **No Real PII in Git**: Never commit real NCRP records, credentials, `.env` files, or raw evidence captures.
- **Safe Web Investigation**: Enforce SSRF protections, scheme allowlists (`http`/`https`), private-network blocking (`ALLOW_PRIVATE_NETWORK_TARGETS=false`), redirect limits, and strict request timeouts.
- **Input Validation**: Validate all external inputs, URLs, and uploaded datasets using strict schemas.
- **Secret Hygiene**: Store secrets only in local `.env`; document placeholders in `.env.example`.

## Status
Initialized specification placeholder — expand with threat model, sanitization rules, and security test cases in `tests/security/`.
