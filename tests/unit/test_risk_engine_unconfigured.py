import json
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from backend.database.connection import Base, get_db
from backend.database.models import (
    Complaint,
    Finding,
    Indicator,
    Investigation,
    RiskAssessment,
    generate_uuid,
    utc_now_iso,
)
from backend.intelligence.risk_engine import (
    APPROVED_RISK_BAND_THRESHOLDS,
    PAYMENT_RULE_CATALOGUE,
    SCORING_VERSION,
    WEBSITE_RULE_CATALOGUE,
    InvalidFindingError,
    RiskScoringService,
    _determine_risk_band,
    _has_complete_catalogue_weights,
    calculate_payment_risk,
    calculate_website_risk,
)
from backend.main import app


@pytest.fixture
def isolated_api_client():
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    TestingSessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
    Base.metadata.create_all(bind=engine)

    def override_get_db():
        db = TestingSessionLocal()
        try:
            yield db
        finally:
            db.close()

    had_previous = get_db in app.dependency_overrides
    previous_override = app.dependency_overrides.get(get_db)
    app.dependency_overrides[get_db] = override_get_db
    try:
        yield TestClient(app), TestingSessionLocal
    finally:
        if had_previous:
            app.dependency_overrides[get_db] = previous_override
        else:
            app.dependency_overrides.pop(get_db, None)
        Base.metadata.drop_all(bind=engine)
        engine.dispose()


def _seed_completed_investigation(db):
    comp_id = generate_uuid()
    ind_id = generate_uuid()
    inv_id = generate_uuid()
    now = utc_now_iso()

    db.add(
        Complaint(
            id=comp_id,
            external_reference_id=f"NCRP-UNC-{comp_id[:8]}",
            source_type="synthetic",
            incident_summary="Synthetic unconfigured test complaint",
            raw_payload_json="{}",
            ingested_at=now,
        )
    )
    db.add(
        Indicator(
            id=ind_id,
            complaint_id=comp_id,
            indicator_type="url",
            raw_value="https://example.invalid",
            normalized_value="https://example.invalid",
            dedup_hash=generate_uuid().replace("-", ""),
            extraction_source="deterministic_parser",
            first_seen_at=now,
        )
    )
    db.add(
        Investigation(
            id=inv_id,
            indicator_id=ind_id,
            target_url="https://example.invalid",
            status="COMPLETED",
            started_at=now,
            completed_at=now,
        )
    )
    db.commit()
    return inv_id


def test_default_scoring_constants_are_explicitly_unconfigured():
    assert SCORING_VERSION == "0.1.0-unconfigured"
    assert WEBSITE_RULE_CATALOGUE == {}
    assert PAYMENT_RULE_CATALOGUE == {}
    assert APPROVED_RISK_BAND_THRESHOLDS is None


def test_empty_findings_returns_unconfigured_before_insufficient_data():
    web_res = calculate_website_risk([])
    pay_res = calculate_payment_risk([])

    for res in (web_res, pay_res):
        assert res["score_percentage"] is None
        assert res["risk_band"] == "UNCONFIGURED"
        assert res["assessable_criteria_count"] == 0
        assert res["total_criteria_count"] == 0
        assert res["coverage_percentage"] == 0.0
        assert res["not_assessable_criteria"] == []
        assert res["uncatalogued_criteria"] == []
        assert res["contributing_rules"] == []


def test_explicit_empty_catalogue_does_not_fall_back():
    findings = [{"criterion_code": "SYN_01", "status": "PRESENT", "evidence_ids": ["ev-1"]}]
    web_res = calculate_website_risk(findings, catalogue={})
    pay_res = calculate_payment_risk(findings, catalogue={})

    for res in (web_res, pay_res):
        assert res["score_percentage"] is None
        assert res["risk_band"] == "UNCONFIGURED"
        assert res["assessable_criteria_count"] == 1
        assert res["total_criteria_count"] == 1
        assert res["coverage_percentage"] == 100.0
        assert res["uncatalogued_criteria"] == ["SYN_01"]
        assert res["contributing_rules"][0]["weight"] is None


def test_unconfigured_mode_reports_count_based_coverage_and_preserves_findings():
    findings = [
        {"criterion_code": "F1", "status": "PRESENT", "title": "Finding 1", "evidence_ids": ["ev-1"]},
        {"criterion_code": "F2", "status": "ABSENT", "title": "Finding 2", "evidence_ids": ["ev-2"]},
        {"criterion_code": "F3", "status": "NOT_ASSESSABLE", "title": "Finding 3", "evidence_ids": []},
    ]
    res = calculate_website_risk(findings)
    assert res["score_percentage"] is None
    assert res["risk_band"] == "UNCONFIGURED"
    assert res["assessable_criteria_count"] == 2
    assert res["total_criteria_count"] == 3
    assert res["coverage_percentage"] == 66.67
    assert res["not_assessable_criteria"] == ["F3"]
    assert res["uncatalogued_criteria"] == ["F1", "F2", "F3"]
    assert all(rule["weight"] is None for rule in res["contributing_rules"])


def test_configured_catalogue_uses_count_based_coverage_and_excludes_uncatalogued():
    catalogue = {
        "SYN_A": {"title": "Synthetic A", "weight": 3.0},
        "SYN_B": {"title": "Synthetic B", "weight": 1.0},
        "SYN_C": {"title": "Synthetic C", "weight": 2.0},
    }
    thresholds = [(75.0, "CRITICAL"), (50.0, "HIGH"), (25.0, "MEDIUM"), (0.0, "LOW")]
    findings = [
        {"criterion_code": "SYN_A", "status": "PRESENT", "evidence_ids": ["ev-a"]},
        {"criterion_code": "SYN_B", "status": "ABSENT", "evidence_ids": ["ev-b"]},
        {"criterion_code": "UNKNOWN_EXTRA", "status": "PRESENT", "evidence_ids": ["ev-x"]},
    ]

    res = calculate_website_risk(findings, catalogue=catalogue, band_thresholds=thresholds)
    # Count-based coverage: 2 catalogued assessable / 3 catalogued rules = 66.67%
    # (weight-based would have been (3+1)/(3+1+2) = 66.67% here; verify score excludes UNKNOWN_EXTRA weight)
    assert res["assessable_criteria_count"] == 2
    assert res["total_criteria_count"] == 3
    assert res["coverage_percentage"] == 66.67
    # Weighted score uses ONLY SYN_A (3.0 PRESENT) and SYN_B (1.0 ABSENT) => 3/4 = 75.0% (NOT 5/6)
    assert res["score_percentage"] == 75.0
    assert res["risk_band"] == "CRITICAL"
    assert res["not_assessable_criteria"] == ["SYN_C"]
    assert res["uncatalogued_criteria"] == ["UNKNOWN_EXTRA"]
    extra_rule = next(r for r in res["contributing_rules"] if r["criterion_code"] == "UNKNOWN_EXTRA")
    assert extra_rule["weight"] is None


def test_count_based_coverage_differs_from_weight_based_coverage():
    catalogue = {
        "SYN_HEAVY": {"title": "Heavy rule", "weight": 9.0},
        "SYN_LIGHT": {"title": "Light rule", "weight": 1.0},
    }
    thresholds = [(50.0, "HIGH"), (0.0, "LOW")]
    findings = [{"criterion_code": "SYN_HEAVY", "status": "PRESENT", "evidence_ids": []}]

    res = calculate_website_risk(findings, catalogue=catalogue, band_thresholds=thresholds)
    # Count-based: 1/2 = 50.0% (weight-based would be 9/10 = 90.0%)
    assert res["coverage_percentage"] == 50.0
    assert res["score_percentage"] == 100.0
    assert res["risk_band"] == "HIGH"


def test_configured_catalogue_without_thresholds_withholds_score_and_keeps_weights():
    catalogue = {"SYN_A": {"title": "Synthetic A", "weight": 2.0}}
    findings = [{"criterion_code": "SYN_A", "status": "PRESENT", "evidence_ids": []}]
    res = calculate_website_risk(findings, catalogue=catalogue, band_thresholds=None)
    assert res["score_percentage"] is None
    assert res["risk_band"] == "UNCONFIGURED"
    assert res["uncatalogued_criteria"] == []
    assert res["contributing_rules"][0]["weight"] == 2.0


def test_empty_band_thresholds_list_treated_as_unconfigured():
    assert _determine_risk_band(50.0, 1, []) == "UNCONFIGURED"
    catalogue = {"SYN_A": {"title": "Synthetic A", "weight": 2.5}}
    findings = [{"criterion_code": "SYN_A", "status": "PRESENT", "evidence_ids": []}]
    for fn in (calculate_website_risk, calculate_payment_risk):
        res = fn(findings, catalogue=catalogue, band_thresholds=[])
        assert res["score_percentage"] is None
        assert res["risk_band"] == "UNCONFIGURED"
        assert res["uncatalogued_criteria"] == []
        assert res["contributing_rules"][0]["weight"] == 2.5


def test_service_empty_band_thresholds_reports_unconfigured(isolated_api_client):
    _, session_factory = isolated_api_client
    db = session_factory()
    inv_id = _seed_completed_investigation(db)
    db.add(
        Finding(
            id=generate_uuid(),
            investigation_id=inv_id,
            category="website",
            criterion_code="SYN_W1",
            title="Synthetic W1",
            status="PRESENT",
            evidence_ids_json="[]",
            details_json="{}",
            created_at=utc_now_iso(),
        )
    )
    db.add(
        Finding(
            id=generate_uuid(),
            investigation_id=inv_id,
            category="payment",
            criterion_code="SYN_P1",
            title="Synthetic P1",
            status="PRESENT",
            evidence_ids_json="[]",
            details_json="{}",
            created_at=utc_now_iso(),
        )
    )
    db.commit()

    service = RiskScoringService(
        db,
        website_catalogue={"SYN_W1": {"title": "W1", "weight": 4.0}},
        payment_catalogue={"SYN_P1": {"title": "P1", "weight": 2.0}},
        band_thresholds=[],
        scoring_version="0.0.1-synthetic-test",
    )
    try:
        assessment = service.evaluate_investigation(inv_id)
        breakdown = json.loads(assessment.breakdown_json)
        assert assessment.website_score_pct is None
        assert assessment.website_risk_band == "UNCONFIGURED"
        assert assessment.payment_score_pct is None
        assert assessment.payment_risk_band == "UNCONFIGURED"
        assert breakdown["configuration_status"] == "UNCONFIGURED"
        assert breakdown["website_risk"]["contributing_rules"][0]["weight"] == 4.0
        assert breakdown["payment_risk"]["contributing_rules"][0]["weight"] == 2.0
    finally:
        db.close()


def test_service_partial_catalogue_configuration_withholds_both_scores(isolated_api_client):
    _, session_factory = isolated_api_client
    db = session_factory()
    inv_id = _seed_completed_investigation(db)
    db.add(
        Finding(
            id=generate_uuid(),
            investigation_id=inv_id,
            category="website",
            criterion_code="SYN_W1",
            title="Synthetic W1",
            status="PRESENT",
            evidence_ids_json="[]",
            details_json="{}",
            created_at=utc_now_iso(),
        )
    )
    db.commit()

    service = RiskScoringService(
        db,
        website_catalogue={"SYN_W1": {"title": "W1", "weight": 4.0}},
        payment_catalogue={},
        band_thresholds=[(50.0, "HIGH"), (0.0, "LOW")],
        scoring_version="0.0.1-synthetic-test",
    )
    try:
        assessment = service.evaluate_investigation(inv_id)
        breakdown = json.loads(assessment.breakdown_json)
        assert assessment.website_score_pct is None
        assert assessment.website_risk_band == "UNCONFIGURED"
        assert assessment.payment_score_pct is None
        assert assessment.payment_risk_band == "UNCONFIGURED"
        assert breakdown["configuration_status"] == "UNCONFIGURED"
        assert breakdown["website_risk"]["uncatalogued_criteria"] == []
        assert breakdown["website_risk"]["contributing_rules"][0]["weight"] == 4.0
    finally:
        db.close()


def test_invalid_finding_still_rejected_before_unconfigured_return():
    with pytest.raises(InvalidFindingError) as exc_info:
        calculate_website_risk([{"criterion_code": "SYN_01", "status": "REQUIRES_VERIFICATION"}])
    assert exc_info.value.field == "findings.status"


def test_api_unconfigured_response_and_breakdown_notice(isolated_api_client):
    client, session_factory = isolated_api_client
    db = session_factory()
    inv_id = _seed_completed_investigation(db)
    db.add(
        Finding(
            id=generate_uuid(),
            investigation_id=inv_id,
            category="payment",
            criterion_code="SYN_PAY_01",
            title="Synthetic payment finding",
            status="PRESENT",
            evidence_ids_json='["ev-p1"]',
            details_json="{}",
            created_at=utc_now_iso(),
        )
    )
    db.commit()
    db.close()

    post_res = client.post(f"/api/v1/risk/score/{inv_id}", json={"model_confidence": 0.72})
    assert post_res.status_code == 200
    body = post_res.json()
    assert body["scoring_version"] == "0.1.0-unconfigured"
    assert body["website_risk"]["score_percentage"] is None
    assert body["website_risk"]["risk_band"] == "UNCONFIGURED"
    assert body["website_risk"]["coverage_percentage"] == 0.0
    assert body["website_risk"]["model_confidence"] == 0.72
    assert body["payment_risk"]["score_percentage"] is None
    assert body["payment_risk"]["risk_band"] == "UNCONFIGURED"
    assert body["payment_risk"]["coverage_percentage"] == 100.0
    assert body["payment_risk"]["contributing_rules"][0]["weight"] is None
    assert body["payment_risk"]["model_confidence"] == 0.72

    get_res = client.get(f"/api/v1/risk/{inv_id}")
    assert get_res.status_code == 200
    assert get_res.json()["website_risk"]["risk_band"] == "UNCONFIGURED"

    db = session_factory()
    stored = db.query(RiskAssessment).filter(RiskAssessment.investigation_id == inv_id).one()
    breakdown = json.loads(stored.breakdown_json)
    db.close()
    assert breakdown["configuration_status"] == "UNCONFIGURED"
    assert "16-rule" not in breakdown["configuration_notice"]
    assert "TBD" in breakdown["configuration_notice"]
    assert breakdown["payment_risk"]["uncatalogued_criteria"] == ["SYN_PAY_01"]


def test_service_accepts_explicit_synthetic_profile_without_global_defaults(isolated_api_client):
    _, session_factory = isolated_api_client
    db = session_factory()
    inv_id = _seed_completed_investigation(db)
    db.add(
        Finding(
            id=generate_uuid(),
            investigation_id=inv_id,
            category="website",
            criterion_code="SYN_W1",
            title="Synthetic W1",
            status="PRESENT",
            evidence_ids_json='[]',
            details_json='{}',
            created_at=utc_now_iso(),
        )
    )
    db.commit()

    service = RiskScoringService(
        db,
        website_catalogue={"SYN_W1": {"title": "W1", "weight": 4.0}},
        payment_catalogue={"SYN_P1": {"title": "P1", "weight": 2.0}},
        band_thresholds=[(50.0, "HIGH"), (0.0, "LOW")],
        scoring_version="0.0.1-synthetic-test",
    )
    try:
        assessment = service.evaluate_investigation(inv_id)
        assert assessment.scoring_version == "0.0.1-synthetic-test"
        assert assessment.website_score_pct == 100.0
        assert assessment.website_risk_band == "HIGH"
        assert assessment.payment_score_pct is None
        assert assessment.payment_risk_band == "INSUFFICIENT_DATA"
    finally:
        db.close()


def test_configured_catalogue_entry_with_none_weight_returns_unconfigured():
    catalogue = {"SYN_NO_WEIGHT": {"title": "Unweighted rule", "weight": None}}
    thresholds = [(50.0, "HIGH"), (0.0, "LOW")]
    findings = [{"criterion_code": "SYN_NO_WEIGHT", "status": "PRESENT", "evidence_ids": []}]
    res = calculate_website_risk(findings, catalogue=catalogue, band_thresholds=thresholds)
    assert res["score_percentage"] is None
    assert res["assessable_criteria_count"] == 1
    assert res["total_criteria_count"] == 1
    assert res["coverage_percentage"] == 100.0
    assert res["risk_band"] == "UNCONFIGURED"
    assert res["uncatalogued_criteria"] == []
    assert res["contributing_rules"][0]["weight"] is None


@pytest.mark.parametrize(
    "status_a,status_b",
    [("PRESENT", "PRESENT"), ("ABSENT", "PRESENT")],
)
def test_mixed_weight_catalogue_withholds_score_and_returns_unconfigured(status_a, status_b):
    catalogue = {
        "RULE_A": {"title": "Rule A", "weight": 2.0},
        "RULE_B": {"title": "Rule B", "weight": None},
    }
    thresholds = [(75.0, "CRITICAL"), (50.0, "HIGH"), (25.0, "MEDIUM"), (0.0, "LOW")]
    findings = [
        {"criterion_code": "RULE_A", "status": status_a, "evidence_ids": ["ev-a"]},
        {"criterion_code": "RULE_B", "status": status_b, "evidence_ids": ["ev-b"]},
    ]
    res = calculate_website_risk(findings, catalogue=catalogue, band_thresholds=thresholds)
    assert res["score_percentage"] is None
    assert res["risk_band"] == "UNCONFIGURED"
    assert res["assessable_criteria_count"] == 2
    assert res["total_criteria_count"] == 2
    assert res["coverage_percentage"] == 100.0
    assert res["uncatalogued_criteria"] == []
    weights_by_code = {r["criterion_code"]: r["weight"] for r in res["contributing_rules"]}
    assert weights_by_code == {"RULE_A": 2.0, "RULE_B": None}


def test_service_mixed_weight_catalogue_withholds_both_scores(isolated_api_client):
    _, session_factory = isolated_api_client
    db = session_factory()
    inv_id = _seed_completed_investigation(db)
    db.add(
        Finding(
            id=generate_uuid(),
            investigation_id=inv_id,
            category="website",
            criterion_code="RULE_A",
            title="Rule A",
            status="PRESENT",
            evidence_ids_json="[]",
            details_json="{}",
            created_at=utc_now_iso(),
        )
    )
    db.add(
        Finding(
            id=generate_uuid(),
            investigation_id=inv_id,
            category="payment",
            criterion_code="PAY_A",
            title="Pay A",
            status="PRESENT",
            evidence_ids_json="[]",
            details_json="{}",
            created_at=utc_now_iso(),
        )
    )
    db.commit()

    service = RiskScoringService(
        db,
        website_catalogue={
            "RULE_A": {"title": "Rule A", "weight": 2.0},
            "RULE_B": {"title": "Rule B", "weight": None},
        },
        payment_catalogue={"PAY_A": {"title": "Pay A", "weight": 3.0}},
        band_thresholds=[(50.0, "HIGH"), (0.0, "LOW")],
        scoring_version="0.0.1-synthetic-test",
    )
    try:
        assessment = service.evaluate_investigation(inv_id)
        breakdown = json.loads(assessment.breakdown_json)
        assert assessment.website_score_pct is None
        assert assessment.website_risk_band == "UNCONFIGURED"
        assert assessment.payment_score_pct is None
        assert assessment.payment_risk_band == "UNCONFIGURED"
        assert breakdown["configuration_status"] == "UNCONFIGURED"
        assert breakdown["website_risk"]["contributing_rules"][0]["weight"] == 2.0
        assert breakdown["payment_risk"]["contributing_rules"][0]["weight"] == 3.0
    finally:
        db.close()


@pytest.mark.parametrize(
    "bad_weight",
    [
        10**1000,
        float("nan"),
        float("inf"),
        float("-inf"),
        True,
        False,
        0,
        -1.5,
        "2.0",
    ],
)
def test_invalid_weights_safely_return_unconfigured(bad_weight):
    catalogue = {
        "VALID_RULE": {"title": "Valid rule", "weight": 2.0},
        "BAD_RULE": {"title": "Bad weight rule", "weight": bad_weight},
    }
    thresholds = [(50.0, "HIGH"), (0.0, "LOW")]
    findings = [
        {"criterion_code": "VALID_RULE", "status": "PRESENT", "evidence_ids": []},
        {"criterion_code": "BAD_RULE", "status": "PRESENT", "evidence_ids": []},
    ]

    assert _has_complete_catalogue_weights(catalogue) is False
    res = calculate_website_risk(findings, catalogue=catalogue, band_thresholds=thresholds)
    assert res["score_percentage"] is None
    assert res["risk_band"] == "UNCONFIGURED"
    assert res["uncatalogued_criteria"] == []
    weights_by_code = {r["criterion_code"]: r["weight"] for r in res["contributing_rules"]}
    assert weights_by_code == {"VALID_RULE": 2.0, "BAD_RULE": None}
