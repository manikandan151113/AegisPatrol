# How AegisPatrol covers the requirement document

Covers "Agentic AI for Cyber Patrolling & Digital Intelligence", sections (a) to (p).

> **For Persons A and B:** this branch changes files in your modules. Please review them:
> `backend/intelligence/{classification,correlation,deduplication,extraction,normalization}.py` and
> `backend/investigation/{browser,infra_models,infra_rdap,models,payment_patterns,website_analyzer}.py`.
> No existing table or shared contract file changed. New tables are in `backend/orchestration/models.py`.

## Where things are

| Requirement | Where |
| --- | --- |
| Indicators, look-alikes, past-intelligence status | `backend/intelligence/`, plus `orchestration/llm_extraction.py` for obfuscated text |
| 16 payment flags, website flags | `orchestration/criteria.py` (tests), `config/risk_rules.json` (weights) |
| Payment table | `payment_overview` in `criteria.py` |
| Overall score, red-flag count and percentage | `overall_risk` in `orchestration/scoring.py` |
| Website types and officer verdicts | `config/risk_rules.json`, `ClassificationReview` table |
| Blacklists | `orchestration/intel.py`, Watchlists page |
| Linked sites | `related_sites` in `intel.py` |
| Consolidated record, CSV and Excel | `orchestration/records.py`, Records page |
| Draft 79(3)(b) notices, Word and PDF | `orchestration/notices.py`, `config/notice_templates.json` |
| Repeat checks and alerts | `orchestration/monitoring.py`, Monitoring page |

## Scoring rules

- `config/risk_rules.json` holds every weight, band, phrase rule, protected name, gateway and category.
  Edit it and score again. No code change or restart is needed. A broken file is refused with a message.
- The document names the flags but gives **no weights, bands or tests**. All of those are the team's own,
  so scores are labelled provisional. The label goes only when `approval` in the file names who approved it and when.
- The bands are 15, 35 and 60. They were 25, 50 and 75 when there were 6 website rules. With 18, one
  page can rarely trip most of them, so the same page gets a lower percentage.
- A flag that evidence can't settle is "not assessable" and stays out of the score.
- A page that couldn't be read never shows "0% low".
- `PAY_08` (unauthorised gateway) is only ever "present" for gateways listed under `unauthorised_gateways`.
  That list is empty until someone adds authorised data.
- Flags based on lists, other complaints or earlier checks have no evidence file, only a stated reason.

## Safety rules kept

- AI output is advice. A notice needs an officer's confirmed website type and evidence that matches its hashes,
  and states only the red flags the officer confirmed one by one.
- Notices are always marked DRAFT, with the authority, signature and compliance period left blank. The app never sends one.
  The laws in the templates are suggestions for a legal officer to confirm.
- Lists are only what an officer imports, each under a named source. A match is a lead, not proof.
- Monitoring uses the same passive checks and limits, one at a time, only for sites an officer added.
- Spreadsheet exports neutralise text that could run as a formula.

## Not done, or limited

- Weights, bands, protected names and notice wording need official approval.
- No live blacklist feeds, WHOIS history or passive DNS. History starts from this app's first check of a site.
- Not detected: DNS changing often between checks, inconsistent branding inside a page, malicious downloads.
- "Personal account" is detected only from mobile-number UPI IDs or wording on the page.
- Page text that changes on every visit, such as a clock, raises a "Page content" alert each time.
- The case workflow does not check linked sites by itself. It only shows them.
