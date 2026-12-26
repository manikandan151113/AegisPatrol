# Person B — Configurable 16-Slot Payment Red-Flag Framework (Phase B2.4 + Hardening)

## 1. Objective & Strict Non-Fabrication Rule
Deterministic, data-only, configurable 16-slot payment red-flag framework (`PAYMENT_SLOT_01`..`PAYMENT_SLOT_16`) under `backend/investigation/`.

**Strict rule:** `PAYMENT_SLOT_01`..`PAYMENT_SLOT_16` are internal framework identifiers only. Authoritative NCRP/payment red-flag definitions, weights, and scoring thresholds remain **TBD** (`project-context/10_PAYMENT_RED_FLAGS.md` contains placeholders `TBD_PAY_01`–`TBD_PAY_04`). No official criteria or weights have been invented.

## 2. Modules
| Module | Responsibility |
| --- | --- |
| `payment_flag_models.py` | Frozen Pydantic v2 models using concrete `MappingProxyType` and `tuple` fields (deep runtime immutability) with `@field_serializer` JSON compatibility |
| `payment_flag_registry.py` | `PaymentFlagRegistry` (16 stable slots, explicit evaluator allowlist, atomic JSON validation, SHA-256 config hash), `readiness_report()`, and `validate_configuration_bundle_json(..., require_all_16_slots=...)` |
| `payment_flag_engine.py` | Activation gates, cross-investigation result rejection, deeply immutable evaluator snapshots, strict validation of returned indicator/evidence references (rejects unknown, corrupted, unverified, and duplicate refs without silent filtering; marks `PARTIAL` or `FAILED`, never misleading `COMPLETED`) |
| `payment_flag_service.py` | Connects B2.2/B2.3 to B2.4; enforces `investigation_id` ownership on `payment_result`, `visual_result`, `p_ver`, `v_ver`, and `v_ver.evidence_id == visual_result.source_evidence_id`; forbids implicit trust when verification is absent |

## 3. Default State & Readiness Validation
- Default: all 16 slots are `UNCONFIGURED`, `NOT_ASSESSABLE`, `NOT_RUN`, `OFFICIAL_CRITERIA_NOT_CONFIGURED`.
- Configuration coverage: `0 / 16` (`0.0`); assessment coverage: `0 / 16` (`0.0`).
- Use `registry.readiness_report()` or `validate_configuration_bundle_json(raw_json, allowlisted_keys, require_all_16_slots=True)` once approved rules arrive to confirm full 16-slot readiness without code changes.
- Approval metadata forbids blank/whitespace strings; numeric weights reject `NaN`/`Infinity`/`-Infinity`; duplicate slots/criteria, unknown evaluators, oversized JSON (`>256 KB`), and unsupported schema versions fail atomically preserving prior state.

## 4. Integration Note
Never map `UNCONFIGURED` or `NOT_ASSESSABLE` to `ABSENT`, `PRESENT`, or low risk. Fraud risk scoring belongs exclusively to Person A (`09_RISK_SCORING_RULES.md`).
