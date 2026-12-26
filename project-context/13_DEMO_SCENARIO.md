# 13 — Demo Scenario

## Purpose
End-to-end walkthrough using **strictly synthetic data** and a **safe local mock target** (never live phishing sites or real NCRP PII) to verify integration on `integration/mainline` before merging to `main`.

## Planned 12-Stage Demo Flow
1. **Upload:** Upload synthetic complaint (`data/synthetic/`, `TBD` official NCRP column mapping).
2. **Extract & Normalize:** Extract suspicious URL and payment handle; generate `dedup_hash`.
3. **Correlate:** Link against a second synthetic complaint sharing the same normalized domain.
4. **Investigate (Passive):** Run SSRF-validated passive fetch against a local mock HTML/payment page.
5. **Evaluate Findings & Evidence:** Inspect `WebsiteFinding`, `InfrastructureFinding`, `PaymentFinding`, and `VERIFIED` SHA-256 artifacts in `evidence/`.
6. **Score Risk:** View separate `website_risk` and `payment_risk` scores with `coverage_percentage` and `NOT_ASSESSABLE` items listed explicitly.
7. **Officer Review:** Human officer reviews evidence in `frontend/` and submits `officer_reviews` decision.
8. **Report:** Generate local evidence-linked summary in `docs/reports/` (gitignored).

## Status
Pending team sign-off on `05_API_CONTRACT.md` and `10_PAYMENT_RED_FLAGS.md`.
