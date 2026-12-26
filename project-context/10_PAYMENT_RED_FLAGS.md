# 10 — Payment Red Flags

> **Detection Owner:** Person B (`backend/investigation/`)  
> **Scoring Owner:** Person A (`backend/intelligence/`)

## Purpose
Catalogs payment-related indicators and red flags evaluated during passive website and payment-page analysis.

## Official Red-Flag Definitions (`TBD`)
Official NCRP / payment-fraud red-flag criteria must **not** be invented. Populate the table below once official definitions are provided:

| Criterion Code | Category | Description | Assessable Condition | Weight ($w_c$) |
| --- | --- | --- | --- | --- |
| `TBD_PAY_01` | UPI / VPA | `TBD (requires official payment red-flag spec)` | `TBD` | `TBD` |
| `TBD_PAY_02` | Bank / Account | `TBD (requires official payment red-flag spec)` | `TBD` | `TBD` |
| `TBD_PAY_03` | Gateway / Merchant | `TBD (requires official payment red-flag spec)` | `TBD` | `TBD` |
| `TBD_PAY_04` | Crypto / Wallet | `TBD (requires official payment red-flag spec)` | `TBD` | `TBD` |

## Evaluation Rules
- Every criterion must resolve to `PRESENT`, `ABSENT`, or `NOT_ASSESSABLE` (with `not_assessable_reason`).
- Link every `PRESENT` or `ABSENT` finding to captured `evidence_id` UUIDs (e.g., `payment_page_dom`, `screenshot`, `html_snapshot`).
- Never submit test payments, OTPs, or fake credentials to probe a payment flow.
