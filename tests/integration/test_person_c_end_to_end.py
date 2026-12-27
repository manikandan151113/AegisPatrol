"""Person C end-to-end integration tests for the composed AegisPatrol API.

Strictly synthetic data. Website capture uses Person B's in-process fake website service
(no network); the SSRF test uses Person B's real production service, which blocks the
loopback target before any connection is made.
"""

from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, event
from sqlalchemy.orm import sessionmaker

from backend.database.connection import Base, get_db
from backend.database.models import Evidence, Finding, Investigation, generate_uuid, utc_now_iso
from backend.evidence import AuditLogger, EvidenceStore
from backend.intelligence import risk_engine
from backend.intelligence.risk_engine import RiskScoringService
from backend.investigation.person_b_pipeline import PersonBPipeline
from backend.orchestration.app import create_app
from backend.orchestration.scoring import score_investigation
from backend.orchestration.services import build_services
from backend.orchestration.settings import OrchestrationSettings
from tests.integration.test_person_b_pipeline import QR_FIXTURES, _FakeOcrRunner, _FakeWebsiteService

SYNTH_URL = "https://synthetic-pay.example.test/pay"
PNG_BYTES = (QR_FIXTURES / "qr_upi.png").read_bytes()
HTML_BYTES = b"<html><head><title>Demo Pay</title></head><body><p>Pay demo@upi</p></body></html>"


@pytest.fixture()
def env(tmp_path: Path):
    engine = create_engine(f"sqlite:///{tmp_path / 'test.db'}", connect_args={"check_same_thread": False})

    @event.listens_for(engine, "connect")
    def _fk(dbapi_conn, _):
        cur = dbapi_conn.cursor()
        cur.execute("PRAGMA foreign_keys=ON")
        cur.close()

    Session = sessionmaker(autocommit=False, autoflush=False, bind=engine)
    Base.metadata.create_all(bind=engine)

    evidence_root = tmp_path / "evidence"
    evidence_root.mkdir()
    store = EvidenceStore(evidence_root=evidence_root)
    fake_site = _FakeWebsiteService(
        store, html_bytes=HTML_BYTES, screenshot_bytes=PNG_BYTES, visible_text="Pay demo@upi today"
    )
    pipeline = PersonBPipeline(
        evidence_store=store,
        audit_logger=AuditLogger(store),
        website_service=fake_site,  # type: ignore[arg-type]
        ocr_runner=_FakeOcrRunner("Scan and pay demo@upi"),
    )
    settings = OrchestrationSettings(evidence_root=evidence_root, allowed_origins=("http://localhost:5173",))
    services = build_services(
        settings, pipeline=pipeline, evidence_store=store, session_factory=Session, llm=None
    )
    app = create_app(services)

    def _db():
        db = Session()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = _db
    client = TestClient(app)  # no context manager: lifespan (real init_db) is not run
    yield {"client": client, "Session": Session, "store": store, "settings": settings, "services": services}
    engine.dispose()


def _upload(client: TestClient, summary: str, ref: str | None = None) -> str:
    data = {"incident_summary": summary}
    if ref:
        data["external_reference_id"] = ref
    res = client.post("/api/v1/complaints/upload", data=data)
    assert res.status_code == 201, res.text
    body = res.json()
    ids = body.get("complaint_ids") or body.get("stored_complaint_ids") or []
    if ids:
        return ids[0]
    listed = client.get("/api/v1/complaints").json()
    return listed[0]["complaint_id"]


def _run(client: TestClient, complaint_id: str, **kw) -> dict:
    res = client.post(f"/api/v1/orchestration/cases/{complaint_id}/run", json=kw or None)
    assert res.status_code == 200, res.text
    return res.json()


def test_full_case_workflow_stops_at_officer_review(env):
    client = env["client"]
    cid = _upload(client, f"Victim paid via {SYNTH_URL} to demo@upi after a fake KYC call.", "SYN-001")
    state = _run(client, cid)

    assert state["steps"] == ["extract", "correlate", "select_targets", "investigate", "classify", "score", "plan", "finalize"]
    assert state["status"] == "AWAITING_OFFICER_REVIEW"
    assert any(i["indicator_type"] == "url" for i in state["indicators"])
    inv = state["investigations"][0]
    assert inv["status"] == "COMPLETED", inv
    assert len(state["assessments"]) == 1

    detail = client.get(f"/api/v1/orchestration/investigations/{inv['investigation_id']}").json()
    assert detail["complaint_id"] == cid
    assert detail["evidence"], "evidence rows must be persisted in Person A's DB"
    assert {e["verification_status"] for e in detail["evidence"]} == {"VERIFIED"}
    assert detail["reviews"] == []

    case = client.get(f"/api/v1/orchestration/cases/{cid}").json()
    assert case["case_status"] == "AWAITING_OFFICER_REVIEW"
    assert any(c["complaint_id"] == cid for c in client.get("/api/v1/orchestration/cases").json())


@pytest.mark.asyncio
async def test_langgraph_and_fallback_engine_agree(env):
    """The built-in runner must route exactly like the LangGraph graph (used when LangGraph is absent)."""
    from backend.orchestration.workflow import LANGGRAPH_AVAILABLE, run_case

    client, services = env["client"], env["services"]
    fallback_cid = _upload(client, f"Fallback {SYNTH_URL}", "SYN-ENGINE-1")
    fb = await run_case(services, fallback_cid, use_langgraph=False)
    assert fb["engine"] == "sequential"
    assert fb["steps"] == ["extract", "correlate", "select_targets", "investigate", "classify", "score", "plan", "finalize"]
    assert fb["status"] == "AWAITING_OFFICER_REVIEW"
    if not LANGGRAPH_AVAILABLE:
        pytest.skip("LangGraph not installed; fallback verified.")
    lg_cid = _upload(client, "Only a phone number 9876543210", "SYN-ENGINE-2")
    lg = await run_case(services, lg_cid, use_langgraph=True)
    fb2 = await run_case(services, lg_cid, use_langgraph=False)
    assert lg["engine"] == "langgraph"
    assert lg["steps"] == fb2["steps"] == ["extract", "correlate", "select_targets", "finalize"]
    assert lg["status"] == fb2["status"] == "NO_INVESTIGABLE_TARGETS"


def test_rerun_reuses_investigation_and_assessment(env):
    client = env["client"]
    cid = _upload(client, f"Fraud link {SYNTH_URL}", "SYN-002")
    first = _run(client, cid)
    second = _run(client, cid)
    assert second["investigations"][0]["investigation_id"] == first["investigations"][0]["investigation_id"]
    assert second["investigations"][0]["reused"] is True
    assert second["assessments"][0]["risk_assessment_id"] == first["assessments"][0]["risk_assessment_id"]
    third = _run(client, cid, reinvestigate=True)
    assert third["investigations"][0]["investigation_id"] != first["investigations"][0]["investigation_id"]


def test_extract_only_runs_no_investigation(env):
    client = env["client"]
    cid = _upload(client, f"See {SYNTH_URL}", "SYN-003")
    state = _run(client, cid, run_investigations=False)
    assert "investigate" not in state["steps"]
    assert state["status"] == "EXTRACTED_ONLY"


def test_demo_csv_imports_and_correlates_repeat_handle(env):
    client = env["client"]
    csv_path = Path(__file__).resolve().parents[2] / "data" / "synthetic" / "demo_complaints.csv"
    res = client.post("/api/v1/complaints/upload", files={"file": ("demo.csv", csv_path.read_bytes(), "text/csv")})
    assert res.status_code == 201, res.text
    assert res.json()["record_count"] == 4
    cases = {c["external_reference_id"]: c["complaint_id"] for c in client.get("/api/v1/orchestration/cases").json()}
    _run(client, cases["SYN-DEMO-0001"], run_investigations=False)
    third = _run(client, cases["SYN-DEMO-0003"], run_investigations=False)
    upi = next(i for i in third["indicators"] if i["indicator_type"] == "upi_id")
    corr = next(c for c in third["correlations"] if c["indicator_id"] == upi["indicator_id"])
    assert corr["total_linked_complaints"] >= 2


def test_unknown_complaint_is_404(env):
    res = env["client"].post("/api/v1/orchestration/cases/does-not-exist/run")
    assert res.status_code == 404
    assert res.json()["error"]["code"] == "NOT_FOUND"


def _seed_investigation(Session, findings: list[tuple[str, str, str]]) -> str:
    """Create complaint/indicator/investigation rows and the given (category, code, status) findings."""
    from backend.database.models import Complaint, Indicator

    db = Session()
    try:
        c = Complaint(id=generate_uuid(), source_type="synthetic", incident_summary="seed", raw_payload_json="{}", ingested_at=utc_now_iso())
        i = Indicator(id=generate_uuid(), complaint_id=c.id, indicator_type="url", raw_value=SYNTH_URL,
                      normalized_value=SYNTH_URL, dedup_hash=generate_uuid(), extraction_source="deterministic_parser",
                      first_seen_at=utc_now_iso())
        inv = Investigation(id=generate_uuid(), indicator_id=i.id, target_url=SYNTH_URL, status="COMPLETED",
                            started_at=utc_now_iso(), completed_at=utc_now_iso())
        db.add_all([c, i, inv])
        for cat, code, status in findings:
            db.add(Finding(id=generate_uuid(), investigation_id=inv.id, category=cat, criterion_code=code,
                           title=code, status=status, evidence_ids_json="[]", details_json="{}", created_at=utc_now_iso()))
        db.commit()
        return inv.id
    finally:
        db.close()


def test_valid_tls_no_longer_inflates_risk(env):
    """A valid certificate is an observation: neither Person A's engine nor orchestration may score it."""
    Session = env["Session"]
    inv_id = _seed_investigation(Session, [("infrastructure", "INFRA_TLS_CERTIFICATE", "PRESENT"),
                                           ("website", "WEB_PAGE_TITLE", "PRESENT")])
    db = Session()
    try:
        direct = RiskScoringService(db).evaluate_investigation(inv_id)
        assert direct.website_score_pct is None  # was 100.0 before Person A's fix
        fixed = score_investigation(db, inv_id)
        assert fixed.website_score_pct is None
        assert fixed.website_risk_band == "UNCONFIGURED"
    finally:
        db.close()
    body = env["client"].post(f"/api/v1/orchestration/investigations/{inv_id}/score").json()
    excluded = {e["criterion_code"] for e in body["excluded_findings"]}
    assert {"INFRA_TLS_CERTIFICATE", "WEB_PAGE_TITLE"} <= excluded


@pytest.fixture()
def approved_rules(monkeypatch):
    """Synthetic rules standing in for the official ones, which are not approved yet."""
    monkeypatch.setattr(risk_engine, "WEBSITE_RULE_CATALOGUE", {
        "WEB_01_NO_TLS": {"title": "No TLS", "weight": 2.0},
        "WEB_02_YOUNG_DOMAIN": {"title": "Young domain", "weight": 2.5},
        "WEB_03_BRAND_IMPERSONATION": {"title": "Brand impersonation", "weight": 3.0},
    })
    monkeypatch.setattr(risk_engine, "PAYMENT_RULE_CATALOGUE", {"PAY_X": {"title": "Pay", "weight": 1.0}})
    monkeypatch.setattr(risk_engine, "APPROVED_RISK_BAND_THRESHOLDS", [(0.0, "LOW"), (25.0, "MEDIUM"), (50.0, "HIGH")])


def test_corrupt_finding_is_a_conflict_not_a_crash(env, approved_rules):
    inv_id = _seed_investigation(env["Session"], [("website", "WEB_01_NO_TLS", "PRESENT")])
    db = env["Session"]()
    try:
        db.query(Finding).filter(Finding.investigation_id == inv_id).update({"evidence_ids_json": '{"not": "a list"}'})
        db.commit()
    finally:
        db.close()
    res = env["client"].post(f"/api/v1/orchestration/investigations/{inv_id}/score")
    assert res.status_code == 409


def test_approved_criteria_are_still_scored(env, approved_rules):
    inv_id = _seed_investigation(env["Session"], [("website", "WEB_01_NO_TLS", "PRESENT"),
                                                  ("website", "WEB_02_YOUNG_DOMAIN", "ABSENT"),
                                                  ("infrastructure", "INFRA_TLS_CERTIFICATE", "PRESENT")])
    body = env["client"].post(f"/api/v1/orchestration/investigations/{inv_id}/score").json()
    web = body["website_risk"]
    assert web["assessable_criteria_count"] == 2
    assert web["score_percentage"] == round(2.0 / (2.0 + 2.5) * 100, 2)
    assert web["risk_band"] == "MEDIUM"
    assert body["payment_risk"]["risk_band"] == "INSUFFICIENT_DATA"
    assert "INFRA_TLS_CERTIFICATE" in {e["criterion_code"] for e in body["excluded_findings"]}
    assert web["coverage_percentage"] < 100.0
    assert "WEB_03_BRAND_IMPERSONATION" in web["not_assessable_criteria"]


def test_scoring_rejects_incomplete_investigation(env):
    inv_id = _seed_investigation(env["Session"], [])
    db = env["Session"]()
    try:
        db.query(Investigation).filter(Investigation.id == inv_id).update({"status": "FAILED"})
        db.commit()
    finally:
        db.close()
    res = env["client"].post(f"/api/v1/orchestration/investigations/{inv_id}/score")
    assert res.status_code == 409


def _reviewable(env) -> tuple[str, str]:
    cid = _upload(env["client"], f"Report about {SYNTH_URL}", generate_uuid())
    state = _run(env["client"], cid)
    a = state["assessments"][0]
    return a["investigation_id"], a["risk_assessment_id"]


def _review(client, inv_id, ra_id, **over):
    body = {"investigation_id": inv_id, "risk_assessment_id": ra_id, "reviewer_id": "officer-042",
            "decision": "REQUEST_MORE_EVIDENCE", "rationale": "Need bank confirmation.",
            "approved_official_action": False}
    body.update(over)
    return client.post("/api/v1/reviews", json=body)


def test_officer_review_happy_path_and_audit(env):
    client = env["client"]
    inv_id, ra_id = _reviewable(env)
    res = _review(client, inv_id, ra_id, decision="APPROVE_ESCALATION", approved_official_action=True,
                  rationale="Verified screenshot and payment handle support escalation.")
    assert res.status_code == 201, res.text
    review = res.json()
    assert review["approved_official_action"] is True
    assert client.get(f"/api/v1/reviews?investigation_id={inv_id}").json()[0]["review_id"] == review["review_id"]
    actions = {a["action"] for a in client.get(f"/api/v1/orchestration/audit?entity_id={review['review_id']}").json()}
    assert "REVIEW_SUBMITTED" in actions


@pytest.mark.parametrize(
    "override, status",
    [
        ({"rationale": "   "}, 422),
        ({"decision": "AUTO_TAKEDOWN"}, 422),
        ({"reviewer_id": "bad id; drop"}, 422),
        ({"decision": "DISMISS", "approved_official_action": True}, 422),
        ({"extra_field": 1}, 422),
    ],
)
def test_officer_review_validation(env, override, status):
    inv_id, ra_id = _reviewable(env)
    res = _review(env["client"], inv_id, ra_id, **override)
    assert res.status_code == status, res.text
    assert res.json()["error"]["code"] == "VALIDATION_ERROR"


def test_review_rejects_mismatched_or_missing_records(env):
    client = env["client"]
    inv_a, ra_a = _reviewable(env)
    inv_b, ra_b = _reviewable(env)
    assert _review(client, inv_a, ra_b).status_code == 409
    assert _review(client, "missing", ra_a).status_code == 404
    assert _review(client, inv_a, "missing").status_code == 404


def test_tampered_evidence_blocks_official_action(env):
    client = env["client"]
    inv_id, ra_id = _reviewable(env)
    db = env["Session"]()
    try:
        ev = db.query(Evidence).filter(Evidence.investigation_id == inv_id, Evidence.artifact_type == "screenshot").first()
        path = env["store"].resolve_artifact_path(ev.storage_path)
    finally:
        db.close()
    path.write_bytes(path.read_bytes() + b"tamper")

    report = client.post(f"/api/v1/orchestration/investigations/{inv_id}/verify-evidence").json()
    assert report["overall_status"] == "CORRUPTED"
    res = _review(client, inv_id, ra_id, decision="APPROVE_ESCALATION", approved_official_action=True)
    assert res.status_code == 409
    assert "CORRUPTED" in res.json()["error"]["message"]
    # A non-enforcing decision is still allowed so the officer can record the problem.
    assert _review(client, inv_id, ra_id, decision="HOLD", rationale="Evidence hash mismatch.").status_code == 201
    assert client.get(f"/api/v1/orchestration/evidence/{ev.id}/screenshot").status_code == 409


def test_screenshot_served_safely_and_html_never_served(env):
    client = env["client"]
    inv_id, _ = _reviewable(env)
    detail = client.get(f"/api/v1/orchestration/investigations/{inv_id}").json()
    shot = next(e for e in detail["evidence"] if e["artifact_type"] == "screenshot")
    html = next(e for e in detail["evidence"] if e["artifact_type"] == "html_snapshot")
    res = client.get(f"/api/v1/orchestration/evidence/{shot['evidence_id']}/screenshot")
    assert res.status_code == 200
    assert res.headers["content-type"] == "image/png"
    assert res.headers["x-content-type-options"] == "nosniff"
    assert res.content == PNG_BYTES
    assert client.get(f"/api/v1/orchestration/evidence/{html['evidence_id']}/screenshot").status_code == 415


def test_ssrf_target_is_blocked_and_never_scored(env, tmp_path):
    """Use Person B's real production website service: loopback must be blocked pre-connection."""
    store = env["store"]
    real = PersonBPipeline(evidence_store=store)
    services = build_services(env["settings"], pipeline=real, evidence_store=store, session_factory=env["Session"])
    app = create_app(services)
    app.dependency_overrides.update(env["client"].app.dependency_overrides)
    client = TestClient(app)
    cid = _upload(client, "Phishing page at http://127.0.0.1:8000/admin pretending to be a bank.", "SYN-SSRF")
    state = _run(client, cid)
    blocked = [i for i in state["investigations"] if i.get("status") == "BLOCKED"]
    assert blocked, state
    assert blocked[0]["error_code"] == "SSRF_BLOCKED"
    assert state["assessments"] == []
    assert state["status"] == "INVESTIGATIONS_NOT_SCORABLE"


def test_upload_size_limit_and_error_envelope(env):
    client = env["client"]
    limit = env["settings"].max_upload_bytes
    res = client.post("/api/v1/complaints/upload", files={"file": ("big.csv", b"a" * (limit + 1), "text/csv")})
    assert res.status_code == 413
    assert res.json()["error"]["code"] == "PAYLOAD_TOO_LARGE"


def test_cors_allows_only_configured_origin(env):
    client = env["client"]
    ok = client.options("/api/v1/orchestration/cases", headers={"Origin": "http://localhost:5173", "Access-Control-Request-Method": "GET"})
    assert ok.headers.get("access-control-allow-origin") == "http://localhost:5173"
    bad = client.options("/api/v1/orchestration/cases", headers={"Origin": "https://evil.example", "Access-Control-Request-Method": "GET"})
    assert "access-control-allow-origin" not in bad.headers
