# Proposal: turn Person B's findings into Person A's risk criteria

**Status:** proposal from Person C, needs agreement from Person A, Person B and the team lead.
`WEB_01`, `02`, `04` and `05` are implemented as opt-in provisional rules
(`RISK_RULES_PROFILE=provisional`). No shared contract file was changed.

> **Update, 27 Dec 2026:** Person A removed the placeholder `WEB_*` and `TBD_PAY_*` rules
> (`a6b65ba`). Scores now read `UNCONFIGURED` until official rules are approved. The text below
> describes the earlier placeholder rules and still serves as the mapping proposal.

## The problem

Person A scores six website criteria (`WEB_01`–`WEB_06`) and sixteen payment criteria
(`TBD_PAY_01`–`16`). Person B's checks store *observations* under different codes
(`INFRA_TLS_CERTIFICATE`, `WEB_HTML_FORMS`, …). No stored finding has a criterion code, so
every case honestly scores **"Not enough data" (0 of 6, 0 of 16)**.

Scoring the observations directly is wrong: a *valid* certificate is stored as `PRESENT` and
scores 100% CRITICAL (proven in `test_valid_tls_no_longer_inflates_risk`).

## Proposed rule

A small, versioned, unit-tested function reads Person B's findings and writes one result per
Person A criterion: `PRESENT` (risk), `ABSENT` (checked, not found) or `NOT_ASSESSABLE`
(couldn't tell). `NOT_ASSESSABLE` never counts as safe or as risky. It only lowers coverage,
which the dashboard already shows.

## Website criteria

| Criterion | Built from | PRESENT when | ABSENT when | NOT_ASSESSABLE when | Ready? |
|---|---|---|---|---|---|
| `WEB_01_NO_TLS` | `INFRA_TLS_CERTIFICATE` `details.validation_status`, target scheme | Target is `http://` with no HTTPS, or certificate expired, self-signed or wrong host | `validation_status = VALID` | TLS unavailable, or the chain failed only because the local machine lacks an intermediate certificate | **Blocked on Person B issue B1** (Windows reports valid sites as failures) |
| `WEB_02_YOUNG_DOMAIN` | `INFRA_RDAP_REGISTRATION` `details.registered_at`, investigation start time | Registered less than 30 days before the check | 30 days or more | RDAP failed or no date | Yes |
| `WEB_03_BRAND_IMPERSONATION` | Nothing collected today | – | – | Always, for now | No. Needs an agreed list of protected brands (banks, government) checked against page title and visible text, excluding the brands' real domains. High false-positive risk, so an officer should confirm |
| `WEB_04_CREDENTIAL_FORM` | `WEB_HTML_FORMS` `details.has_password_field`, plus OTP-like input names | A form has a password or OTP field | No forms, or forms without such fields | Page behind a CAPTCHA (`WEB_CAPTCHA_GATE`) or protected content | Yes (password); OTP name list to agree |
| `WEB_05_SUSPICIOUS_REDIRECT` | `WEB_REDIRECT_CHAIN` `details.hops` | 2 or more hops that land on a different registered domain | No redirects, or only same-domain ones (e.g. `http`→`https`, `www`) | Redirects not captured | Yes. Needs a registered-domain helper; Person A's normalisation may already have one |
| `WEB_06_HIDDEN_WHOIS` | RDAP registrant data | Registrant redacted or a privacy service | Registrant visible | RDAP failed | No. Person B's finding doesn't store registrant or redaction yet |

The worked example below is synthetic: `https://example.com/kyc-update`, once B1 is fixed.
- `WEB_01` ABSENT (valid certificate)
- `WEB_02` ABSENT (registered decades ago)
- `WEB_04` ABSENT (no password form)
- `WEB_05` ABSENT (no redirects)
- `WEB_03` and `WEB_06` NOT_ASSESSABLE

Result: **4 of 6 criteria checked, low risk**, instead of today's 0 of 6 (or 100% CRITICAL
under the raw scoring).

## Payment criteria

`TBD_PAY_01`–`16` stay `NOT_ASSESSABLE` until the official 16-rule specification arrives.
Person B already reserves `PAYMENT_SLOT_01`–`16` for them, and the mapping is one-to-one once
the rules exist.

## Never scored

These stay observations that are recorded and shown, but never scored:
- `WEB_PAGE_TITLE`, `WEB_HTML_SNAPSHOT`, `WEB_SCREENSHOT_CAPTURE`
- `INFRA_DNS_RESOLUTION`
- `WEB_CAPTCHA_GATE`, `WEB_PROTECTED_CONTENT` (these only make other criteria NOT_ASSESSABLE)

## Who does what

| Step | Owner |
|---|---|
| Approve this table, thresholds (30 days, 2 hops) and the brand list | Team lead, Person A |
| Fix B1 (TLS on Windows) and add registrant redaction to the RDAP finding | Person B |
| Write the mapping function and tests in `backend/orchestration/scoring.py`, bump `ORCHESTRATION_SCORING_VERSION` | Person C |
| Keep weights in Person A's catalogue; stop scoring unknown codes at weight 2.0 (issue A1) | Person A |
| Record the decision in `project-context/` | Team lead |

Old assessments keep their scoring version, so earlier scores stay explainable after the change.
