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
    generate_uuid,
    utc_now_iso,
)
from backend.intelligence.risk_engine import (
    InvalidFindingError,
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


def _seed_investigation(db, status="COMPLETED"):
    comp_id = generate_uuid()
    ind_id = generate_uuid()
    inv_id = generate_uuid()
    now = utc_now_iso()

    db.add(
        Complaint(
            id=comp_id,
            external_reference_id=f"NCRP-VAL-{comp_id[:8]}",
            source_type="synthetic",
            incident_summary="Synthetic validation test complaint",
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
            status=status,
            started_at=now,
            completed_at=now if status == "COMPLETED" else None,
        )
    )
    db.commit()
    return inv_id


def _add_finding(
    db,
    inv_id,
    *,
    category="website",
    criterion_code="WEB_01_NO_TLS",
    status="PRESENT",
    evidence_ids_json='["ev-1"]',
    details_json='{"reason": "Observed"}',
):
    db.add(
        Finding(
            id=generate_uuid(),
            investigation_id=inv_id,
            category=category,
            criterion_code=criterion_code,
            title="Test Finding",
            status=status,
            evidence_ids_json=evidence_ids_json,
            details_json=details_json,
            created_at=utc_now_iso(),
        )
    )
    db.commit()


SYNTHETIC_WEB_CATALOGUE = {
    "WEB_01_NO_TLS": {"title": "Synthetic TLS check", "weight": 2.0},
    "WEB_02_YOUNG_DOMAIN": {"title": "Synthetic domain check", "weight": 2.5},
    "WEB_03_BRAND_IMPERSONATION": {"title": "Synthetic brand check", "weight": 3.0},
}
SYNTHETIC_THRESHOLDS = [
    (75.0, "CRITICAL"),
    (50.0, "HIGH"),
    (25.0, "MEDIUM"),
    (0.0, "LOW"),
]


def test_all_three_valid_statuses_accepted():
    findings = [
        {
            "criterion_code": "WEB_01_NO_TLS",
            "status": "PRESENT",
            "evidence_ids": ["ev-1"],
            "details": {"reason": "HTTP only"},
        },
        {
            "criterion_code": "WEB_02_YOUNG_DOMAIN",
            "status": "ABSENT",
            "evidence_ids": ["ev-2"],
            "details": {},
        },
        {
            "criterion_code": "WEB_03_BRAND_IMPERSONATION",
            "status": "NOT_ASSESSABLE",
            "evidence_ids": [],
            "details": {},
        },
    ]
    res = calculate_website_risk(
        findings,
        catalogue=SYNTHETIC_WEB_CATALOGUE,
        band_thresholds=SYNTHETIC_THRESHOLDS,
    )
    assert res["score_percentage"] == 44.44
    assert res["risk_band"] == "MEDIUM"
    assert res["assessable_criteria_count"] == 2
    assert "WEB_03_BRAND_IMPERSONATION" in res["not_assessable_criteria"]


@pytest.mark.parametrize(
    "bad_status",
    [
        "UNKNOWN_BAD_VALUE",
        "REQUIRES_VERIFICATION",
        "present",
        "absent",
        "not_assessable",
        "PRESENT ",
        "",
        None,
        123,
        True,
    ],
)
def test_invalid_and_unknown_statuses_rejected(bad_status):
    findings = [
        {
            "criterion_code": "WEB_01_NO_TLS",
            "status": bad_status,
            "evidence_ids": [],
            "details": {},
        }
    ]
    with pytest.raises(InvalidFindingError) as exc_info:
        calculate_website_risk(findings)
    assert exc_info.value.field == "findings.status"


def test_invalid_status_rejected_for_payment_and_uncatalogued_code():
    with pytest.raises(InvalidFindingError):
        calculate_payment_risk(
            [{"criterion_code": "CUSTOM_PAY_99", "status": "REQUIRES_VERIFICATION"}]
        )


def test_non_dict_finding_and_invalid_criterion_code_rejected():
    with pytest.raises(InvalidFindingError):
        calculate_website_risk(["not-a-dict"])  # type: ignore[list-item]

    with pytest.raises(InvalidFindingError) as exc_info:
        calculate_website_risk([{"criterion_code": "", "status": "PRESENT"}])
    assert exc_info.value.field == "findings.criterion_code"


def test_missing_or_null_details_and_evidence_ids_handled_safely():
    findings = [
        {
            "criterion_code": "WEB_01_NO_TLS",
            "status": "PRESENT",
            "details": None,
            "evidence_ids": None,
        },
        {
            "criterion_code": "WEB_02_YOUNG_DOMAIN",
            "status": "ABSENT",
        },
    ]
    res = calculate_website_risk(
        findings,
        catalogue=SYNTHETIC_WEB_CATALOGUE,
        band_thresholds=SYNTHETIC_THRESHOLDS,
    )
    assert res["score_percentage"] == 44.44
    present_rule = next(
        r for r in res["contributing_rules"] if r["criterion_code"] == "WEB_01_NO_TLS"
    )
    assert present_rule["reason"] == "Risk indicator observed in passive evidence."
    assert present_rule["evidence_ids"] == []


@pytest.mark.parametrize("bad_details", ["corrupted", ["bad"], 42])
def test_non_dict_details_rejected(bad_details):
    with pytest.raises(InvalidFindingError) as exc_info:
        calculate_website_risk(
            [
                {
                    "criterion_code": "WEB_01_NO_TLS",
                    "status": "PRESENT",
                    "details": bad_details,
                }
            ]
        )
    assert exc_info.value.field == "findings.details"


def test_api_returns_422_for_invalid_finding_status(isolated_api_client):
    client, session_factory = isolated_api_client
    db = session_factory()
    inv_id = _seed_investigation(db, status="COMPLETED")
    _add_finding(db, inv_id, status="REQUIRES_VERIFICATION")
    db.close()

    res = client.post(f"/api/v1/risk/score/{inv_id}")
    assert res.status_code == 422
    error = res.json()["error"]
    assert error["code"] == "VALIDATION_ERROR"
    assert error["details"][0]["field"] == "findings.status"


@pytest.mark.parametrize(
    "evidence_ids_json,details_json,expected_field",
    [
        ("{malformed", "{}", "findings.evidence_ids_json"),
        ("", "{}", "findings.evidence_ids_json"),
        ('{"not": "a list"}', "{}", "findings.evidence_ids_json"),
        ("[123]", "{}", "findings.evidence_ids_json"),
        ("[]", "{malformed", "findings.details_json"),
        ("[]", "", "findings.details_json"),
        ("[]", '["not", "a", "dict"]', "findings.details_json"),
    ],
)
def test_api_returns_422_for_malformed_or_invalid_json_fields(
    isolated_api_client, evidence_ids_json, details_json, expected_field
):
    client, session_factory = isolated_api_client
    db = session_factory()
    inv_id = _seed_investigation(db, status="COMPLETED")
    _add_finding(
        db,
        inv_id,
        status="PRESENT",
        evidence_ids_json=evidence_ids_json,
        details_json=details_json,
    )
    db.close()

    res = client.post(f"/api/v1/risk/score/{inv_id}")
    assert res.status_code == 422
    error = res.json()["error"]
    assert error["code"] == "VALIDATION_ERROR"
    assert error["details"][0]["field"] == expected_field


def test_api_accepts_json_null_details(isolated_api_client):
    client, session_factory = isolated_api_client
    db = session_factory()
    inv_id = _seed_investigation(db, status="COMPLETED")
    _add_finding(
        db,
        inv_id,
        status="PRESENT",
        evidence_ids_json='["ev-1"]',
        details_json="null",
    )
    db.close()

    res = client.post(f"/api/v1/risk/score/{inv_id}")
    assert res.status_code == 200
    body = res.json()
    assert body["website_risk"]["score_percentage"] is None
    assert body["website_risk"]["risk_band"] == "UNCONFIGURED"
    assert body["website_risk"]["assessable_criteria_count"] == 1
    assert body["website_risk"]["contributing_rules"][0]["weight"] is None


@pytest.mark.parametrize(
    "lifecycle_status", ["PENDING", "RUNNING", "PARTIAL", "FAILED", "BLOCKED"]
)
def test_investigation_lifecycle_validation_preserved(
    isolated_api_client, lifecycle_status
):
    client, session_factory = isolated_api_client
    db = session_factory()
    inv_id = _seed_investigation(db, status=lifecycle_status)
    db.close()

    res = client.post(f"/api/v1/risk/score/{inv_id}")
    assert res.status_code == 409
    assert res.json()["error"]["code"] == "CONFLICT"


def test_missing_investigation_still_returns_404(isolated_api_client):
    client, _ = isolated_api_client
    res = client.post(f"/api/v1/risk/score/{generate_uuid()}")
    assert res.status_code == 404
    assert res.json()["error"]["code"] == "NOT_FOUND"


@pytest.mark.parametrize(
    "status_first,status_second",
    [("PRESENT", "ABSENT"), ("PRESENT", "PRESENT")],
)
def test_duplicate_criterion_code_rejected_in_unit_scoring(status_first, status_second):
    dup_findings = [
        {"criterion_code": "DUP_01", "status": status_first, "evidence_ids": ["ev-1"]},
        {"criterion_code": "DUP_01", "status": status_second, "evidence_ids": ["ev-2"]},
    ]
    for fn in (calculate_website_risk, calculate_payment_risk):
        with pytest.raises(InvalidFindingError) as exc_info:
            fn(dup_findings)
        assert exc_info.value.field == "findings.criterion_code"

    with pytest.raises(InvalidFindingError) as exc_info:
        calculate_website_risk(
            dup_findings,
            catalogue={"DUP_01": {"title": "Dup rule", "weight": 2.0}},
            band_thresholds=[(50.0, "HIGH"), (0.0, "LOW")],
        )
    assert exc_info.value.field == "findings.criterion_code"


def test_api_rejects_duplicate_criterion_code_across_website_and_infrastructure(
    isolated_api_client,
):
    client, session_factory = isolated_api_client
    db = session_factory()
    inv_id = _seed_investigation(db, status="COMPLETED")
    _add_finding(
        db,
        inv_id,
        category="website",
        criterion_code="SHARED_CODE",
        status="PRESENT",
        evidence_ids_json='["ev-1"]',
    )
    _add_finding(
        db,
        inv_id,
        category="infrastructure",
        criterion_code="SHARED_CODE",
        status="ABSENT",
        evidence_ids_json='["ev-2"]',
    )
    db.close()

    res = client.post(f"/api/v1/risk/score/{inv_id}")
    assert res.status_code == 422
    error = res.json()["error"]
    assert error["code"] == "VALIDATION_ERROR"
    assert error["details"][0]["field"] == "findings.criterion_code"
