import io
import pandas as pd
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from backend.database.connection import Base, get_db
from backend.database.models import Investigation, Finding, generate_uuid, utc_now_iso
from backend.intelligence.normalization import normalize_domain, detect_lookalike_domains
from backend.intelligence.risk_engine import calculate_website_risk, calculate_payment_risk
from backend.main import app

# In-memory SQLite database strictly for synthetic automated testing
SQLALCHEMY_TEST_URL = "sqlite://"
engine = create_engine(
    SQLALCHEMY_TEST_URL,
    connect_args={"check_same_thread": False},
    poolclass=StaticPool,
)
TestingSessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)

def override_get_db():
    db = TestingSessionLocal()
    try:
        yield db
    finally:
        db.close()

app.dependency_overrides[get_db] = override_get_db

@pytest.fixture(autouse=True)
def setup_and_teardown_db():
    Base.metadata.create_all(bind=engine)
    yield
    Base.metadata.drop_all(bind=engine)

client = TestClient(app)

def test_health_check():
    res = client.get("/api/v1/health")
    assert res.status_code == 200
    assert res.json()["status"] == "healthy"

def test_csv_upload_and_duplicate_detection():
    csv_content = (
        "Complaint_ID,Crime_Additional_Information,Suspect_Details\n"
        "NCRP-SYN-001,Victim lost money via https://fake-kyc-bank.xyz and UPI fraudster@okaxis,Phone 9876543210 email scam@test.com\n"
    ).encode("utf-8")

    # 1. Valid CSV upload
    res1 = client.post(
        "/api/v1/complaints/upload",
        files={"file": ("synthetic_ncrp.csv", csv_content, "text/csv")},
    )
    assert res1.status_code == 201
    data1 = res1.json()
    assert data1["record_count"] == 1
    assert data1["duplicate_count"] == 0

    # 2. Duplicate CSV upload
    res2 = client.post(
        "/api/v1/complaints/upload",
        files={"file": ("synthetic_ncrp.csv", csv_content, "text/csv")},
    )
    assert res2.status_code == 201
    data2 = res2.json()
    assert data2["record_count"] == 0
    assert data2["duplicate_count"] == 1
    assert data2["ingestion_status"] == "DUPLICATE_SKIPPED"

def test_xlsx_upload():
    df = pd.DataFrame([
        {
            "Acknowledgement_No": "NCRP-SYN-XLSX-01",
            "Description": "Telegram scam https://t.me and Instagram https://instagram.com",
        }
    ])
    buf = io.BytesIO()
    df.to_excel(buf, index=False)
    buf.seek(0)

    res = client.post(
        "/api/v1/complaints/upload",
        files={"file": ("synthetic.xlsx", buf.read(), "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet")},
    )
    assert res.status_code == 201
    assert res.json()["record_count"] == 1

def test_invalid_file_and_missing_columns():
    # Invalid file extension
    res_bad = client.post(
        "/api/v1/complaints/upload",
        files={"file": ("malware.exe", b"MZ9000", "application/octet-stream")},
    )
    assert res_bad.status_code == 400
    assert res_bad.json()["error"]["code"] == "INVALID_FILE_FORMAT"

    # Missing required columns
    bad_csv = b"RandomColA,RandomColB\nval1,val2\n"
    res_missing = client.post(
        "/api/v1/complaints/upload",
        files={"file": ("bad_cols.csv", bad_csv, "text/csv")},
    )
    assert res_missing.status_code == 422
    assert res_missing.json()["error"]["code"] == "VALIDATION_ERROR"

def test_extraction_deduplication_and_historical_correlation():
    # Upload Complaint 1
    res1 = client.post(
        "/api/v1/complaints/upload",
        data={
            "external_reference_id": "NCRP-SYN-101",
            "incident_summary": "Paid to fraud@ybl and visited hxxps://evil-portal[.]com/login twice: https://evil-portal.com or called +91 9876543210",
        },
    )
    comp1_id = res1.json()["complaint_id"]

    ext1 = client.post("/api/v1/intelligence/extract", json={"complaint_id": comp1_id})
    assert ext1.status_code == 200
    ext1_data = ext1.json()
    types_found = {i["indicator_type"] for i in ext1_data["indicators"]}
    assert {"url", "domain", "upi_id", "phone"}.issubset(types_found)
    assert ext1_data["extracted_count"] > ext1_data["deduplicated_count"]  # Deduplication worked

    upi_ind = next(i for i in ext1_data["indicators"] if i["indicator_type"] == "upi_id")
    assert upi_ind["normalized_value"] == "fraud@ybl"

    # Initial status should be UNKNOWN_NEW
    corr1 = client.get(f"/api/v1/intelligence/correlate/{upi_ind['indicator_id']}")
    assert corr1.status_code == 200
    assert corr1.json()["classification_status"] == "UNKNOWN_NEW"

    # Upload Complaint 2 with the same UPI ID
    res2 = client.post(
        "/api/v1/complaints/upload",
        data={
            "external_reference_id": "NCRP-SYN-102",
            "incident_summary": "Another victim sent money to FRAUD@YBL",
        },
    )
    comp2_id = res2.json()["complaint_id"]
    ext2 = client.post("/api/v1/intelligence/extract", json={"complaint_id": comp2_id})
    upi_ind2 = next(i for i in ext2.json()["indicators"] if i["indicator_type"] == "upi_id")

    # Correlation should now detect 2 linked complaints -> UNDER_MONITORING
    corr2 = client.get(f"/api/v1/intelligence/correlate/{upi_ind2['indicator_id']}")
    assert corr2.status_code == 200
    assert corr2.json()["total_linked_complaints"] == 2
    assert corr2.json()["classification_status"] == "UNDER_MONITORING"

def test_domain_normalization_and_lookalikes():
    assert normalize_domain("https://example-bank.com") == "example-bank.com"
    leads = detect_lookalike_domains("sbi-kyc-update.com", ["sbi-kyc-updates.com", "google.com"])
    assert len(leads) == 1
    assert leads[0][0] == "sbi-kyc-updates.com"

def test_risk_engine_excludes_not_assessable():
    # Website findings: 1 PRESENT (weight 2.0), 1 ABSENT (weight 2.5), rest NOT_ASSESSABLE
    findings = [
        {"criterion_code": "WEB_01_NO_TLS", "status": "PRESENT", "evidence_ids": ["ev-1"], "details": {"reason": "HTTP only"}},
        {"criterion_code": "WEB_02_YOUNG_DOMAIN", "status": "ABSENT", "evidence_ids": ["ev-2"], "details": {}},
        {"criterion_code": "WEB_03_BRAND_IMPERSONATION", "status": "NOT_ASSESSABLE", "evidence_ids": [], "details": {}},
    ]
    res = calculate_website_risk(findings)
    # Assessable weight = 2.0 + 2.5 = 4.5; Risk weight = 2.0 -> 2.0 / 4.5 = 44.44%
    assert res["score_percentage"] == 44.44
    assert res["risk_band"] == "MEDIUM"
    assert "WEB_03_BRAND_IMPERSONATION" in res["not_assessable_criteria"]

    # Payment risk when all criteria are NOT_ASSESSABLE
    pay_res = calculate_payment_risk([])
    assert pay_res["score_percentage"] is None
    assert pay_res["coverage_percentage"] == 0.0
    assert pay_res["risk_band"] == "INSUFFICIENT_DATA"

def test_risk_scoring_api_endpoint():
    db = TestingSessionLocal()
    # Seed a complaint, indicator, and COMPLETED investigation
    res = client.post(
        "/api/v1/complaints/upload",
        data={"external_reference_id": "NCRP-SYN-RISK", "incident_summary": "Scam at https://risk-test.xyz"},
    )
    comp_id = res.json()["complaint_id"]
    ext = client.post("/api/v1/intelligence/extract", json={"complaint_id": comp_id}).json()
    ind_id = ext["indicators"][0]["indicator_id"]

    inv_id = generate_uuid()
    db.add(
        Investigation(
            id=inv_id,
            indicator_id=ind_id,
            target_url="https://risk-test.xyz",
            status="COMPLETED",
            started_at=utc_now_iso(),
            completed_at=utc_now_iso(),
        )
    )
    db.add(
        Finding(
            id=generate_uuid(),
            investigation_id=inv_id,
            category="website",
            criterion_code="WEB_01_NO_TLS",
            title="No TLS",
            status="PRESENT",
            evidence_ids_json='["ev-101"]',
            details_json='{"reason": "Certificate expired"}',
            created_at=utc_now_iso(),
        )
    )
    db.commit()
    db.close()

    score_res = client.post(f"/api/v1/risk/score/{inv_id}", json={"model_confidence": 0.88})
    assert score_res.status_code == 200
    body = score_res.json()
    assert body["website_risk"]["score_percentage"] == 100.0
    assert body["website_risk"]["risk_band"] == "CRITICAL"
    assert body["website_risk"]["model_confidence"] == 0.88
