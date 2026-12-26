# 09 — Risk Scoring Rules

> **Owner:** Person A (`backend/intelligence/`, `backend/api/risk.py`), consuming findings from Person B.

## 1. Core Principles
1. **Separate Domain Scores:** Compute and report **Website Risk** (`website_risk`) and **Payment Risk** (`payment_risk`) independently. Never collapse them into an opaque single number that hides missing payment or website data.
2. **Assessable Criteria Only:** Compute `score_percentage` **only** over criteria whose status is `PRESENT` or `ABSENT`:
   $$\text{score\_percentage} = \frac{\sum_{c \in \text{PRESENT}} w_c}{\sum_{c \in \{\text{PRESENT}, \text{ABSENT}\}} w_c} \times 100$$
3. **Never Treat `NOT_ASSESSABLE` as `ABSENT`:** A criterion marked `NOT_ASSESSABLE` (e.g., due to CAPTCHA, timeout, or missing data) is **excluded** from the denominator and **never** counts as proof of safety.
4. **Display Coverage Separately:** Always return `coverage_percentage` alongside `score_percentage`:
   $$\text{coverage\_percentage} = \frac{\text{assessable\_criteria\_count}}{\text{total\_criteria\_count}} \times 100$$
   If `assessable_criteria_count == 0`, `score_percentage = null` and `risk_band = "INSUFFICIENT_DATA"`.
5. **Separate Model Confidence:** Any LLM-derived `model_confidence` (`0.0`–`1.0` or `null`) is advisory metadata only and must remain strictly separate from the deterministic `score_percentage`.

## 2. Risk Bands & Criteria Weights (`TBD`)
- **Risk Band Thresholds:** `LOW`, `MEDIUM`, `HIGH`, `CRITICAL`, `INSUFFICIENT_DATA` — exact numeric cutoffs `TBD` (team + domain approval required).
- **Criteria Weights ($w_c$):** `TBD` (requires official NCRP & payment red-flag prioritization).
