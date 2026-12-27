"""Unit tests for backend/investigation/payment_flag_registry.py."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from backend.investigation.payment_flag_models import SLOT_IDS, FlagAssessmentStatus, SlotConfigurationStatus
from backend.investigation.payment_flag_registry import (
    PaymentFlagConfigError,
    PaymentFlagEvaluatorInput,
    PaymentFlagEvaluatorOutput,
    PaymentFlagRegistry,
)

FIXTURES = Path(__file__).resolve().parent.parent / "fixtures" / "payment_flags"


class _SyntheticEvaluator:
    def evaluate(self, data: PaymentFlagEvaluatorInput) -> PaymentFlagEvaluatorOutput:
        return PaymentFlagEvaluatorOutput(
            status=FlagAssessmentStatus.NOT_ASSESSABLE,
            reason="SYNTHETIC_NOOP",
        )


def test_empty_registry_has_16_unconfigured_slots_in_order() -> None:
    reg = PaymentFlagRegistry()
    slots = reg.get_slots()
    assert [s.slot_id for s in slots] == list(SLOT_IDS)
    assert all(s.configuration_status == SlotConfigurationStatus.UNCONFIGURED for s in slots)
    assert all(s.assessment_status == FlagAssessmentStatus.NOT_ASSESSABLE for s in slots)
    assert reg.registered_evaluator_keys == ()

    reg.load_config_json((FIXTURES / "empty_configuration.json").read_text(encoding="utf-8"))
    assert all(s.configuration_status == SlotConfigurationStatus.UNCONFIGURED for s in reg.get_slots())


def test_valid_synthetic_config_loads_and_sets_hash() -> None:
    reg = PaymentFlagRegistry(evaluators={"synthetic_upi_present": _SyntheticEvaluator()})
    reg.load_config_json((FIXTURES / "synthetic_configuration.json").read_text(encoding="utf-8"))

    slots = {s.slot_id: s for s in reg.get_slots()}
    assert slots["PAYMENT_SLOT_01"].configuration_status == SlotConfigurationStatus.CONFIGURED
    assert slots["PAYMENT_SLOT_01"].configuration_hash is not None
    assert slots["PAYMENT_SLOT_02"].configuration_status == SlotConfigurationStatus.DISABLED
    assert slots["PAYMENT_SLOT_03"].configuration_status == SlotConfigurationStatus.UNCONFIGURED


def test_invalid_configs_rejected_and_preserve_previous_state() -> None:
    reg = PaymentFlagRegistry(evaluators={"synthetic_upi_present": _SyntheticEvaluator()})
    valid_json = (FIXTURES / "synthetic_configuration.json").read_text(encoding="utf-8")
    reg.load_config_json(valid_json)

    # Missing approval metadata fixture
    with pytest.raises(PaymentFlagConfigError):
        reg.load_config_json((FIXTURES / "invalid_configuration.json").read_text(encoding="utf-8"))

    # Unknown evaluator
    bad_eval = json.loads(valid_json)
    bad_eval["slots"][0]["evaluator_key"] = "unknown_plugin"
    with pytest.raises(PaymentFlagConfigError):
        reg.load_config_json(json.dumps(bad_eval))

    # Duplicate slot_id
    dup_slot = json.loads(valid_json)
    dup_slot["slots"][1]["slot_id"] = "PAYMENT_SLOT_01"
    with pytest.raises(PaymentFlagConfigError):
        reg.load_config_json(json.dumps(dup_slot))

    # Duplicate official_criterion_id
    dup_crit = json.loads(valid_json)
    dup_crit["slots"][1]["official_criterion_id"] = "SYNTH_TEST_CRIT_01"
    with pytest.raises(PaymentFlagConfigError):
        reg.load_config_json(json.dumps(dup_crit))

    # Unsupported schema version
    bad_ver = json.loads(valid_json)
    bad_ver["schema_version"] = "2.0"
    with pytest.raises(PaymentFlagConfigError):
        reg.load_config_json(json.dumps(bad_ver))

    # Unknown top-level field
    extra = json.loads(valid_json)
    extra["unexpected"] = True
    with pytest.raises(PaymentFlagConfigError):
        reg.load_config_json(json.dumps(extra))

    # Malformed JSON & oversized config
    with pytest.raises(PaymentFlagConfigError):
        reg.load_config_json("{not json")
    with pytest.raises(PaymentFlagConfigError):
        reg.load_config_json(valid_json, max_bytes=20)

    # Previous valid state remained intact!
    slots = {s.slot_id: s for s in reg.get_slots()}
    assert slots["PAYMENT_SLOT_01"].configuration_status == SlotConfigurationStatus.CONFIGURED


@pytest.mark.parametrize(
    "field_name",
    ["authority_reference", "approval_reference", "approved_by", "official_criterion_id"],
)
def test_whitespace_approval_metadata_rejected(field_name: str) -> None:
    reg = PaymentFlagRegistry(evaluators={"synthetic_upi_present": _SyntheticEvaluator()})
    payload = json.loads((FIXTURES / "synthetic_configuration.json").read_text(encoding="utf-8"))
    payload["slots"][0][field_name] = "   "
    with pytest.raises(PaymentFlagConfigError):
        reg.load_config_json(json.dumps(payload))


@pytest.mark.parametrize("bad_weight", ["Infinity", "-Infinity", "NaN"])
def test_non_finite_weight_rejected(bad_weight: str) -> None:
    reg = PaymentFlagRegistry(evaluators={"synthetic_upi_present": _SyntheticEvaluator()})
    raw = (FIXTURES / "synthetic_configuration.json").read_text(encoding="utf-8")
    # Inject non-finite JSON literal into weight field
    injected = raw.replace('"weight": null', f'"weight": {bad_weight}', 1)
    if injected == raw:
        injected = raw.replace('"enabled": true', f'"enabled": true, "weight": {bad_weight}', 1)
    with pytest.raises(PaymentFlagConfigError):
        reg.load_config_json(injected)
