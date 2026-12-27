"""Person C hardening tests: concurrency, query counts, backups, and officer login.

Strictly synthetic data. Reuses the composed-app fixture from the end-to-end suite.
"""

from __future__ import annotations

import asyncio
from concurrent.futures import ThreadPoolExecutor

import pytest
from sqlalchemy import event

from backend.database.models import Indicator, Investigation
from backend.orchestration.workflow import CaseRunInProgress, _claim_case, run_case
from tests.integration.test_person_c_end_to_end import SYNTH_URL, _run, _upload, env  # noqa: F401  (fixture)


# --- 1. Double clicks and concurrent runs -------------------------------------------------


@pytest.mark.asyncio
async def test_concurrent_runs_of_one_case_never_crash_or_duplicate(env):
    cid = _upload(env["client"], f"Double click {SYNTH_URL}", "SYN-DBL-1")
    results = await asyncio.gather(*[run_case(env["services"], cid) for _ in range(4)], return_exceptions=True)

    crashes = [r for r in results if isinstance(r, Exception) and not isinstance(r, CaseRunInProgress)]
    assert crashes == [], crashes
    assert any(isinstance(r, dict) and r["status"] == "AWAITING_OFFICER_REVIEW" for r in results)
    db = env["Session"]()
    try:
        assert db.query(Investigation).count() == 1
    finally:
        db.close()


@pytest.mark.asyncio
async def test_concurrent_cases_sharing_a_domain_extract_cleanly(env):
    ids = [_upload(env["client"], f"Victim {n} paid via {SYNTH_URL}", f"SYN-SHARE-{n}") for n in range(6)]
    results = await asyncio.gather(
        *[run_case(env["services"], cid, run_investigations=False) for cid in ids], return_exceptions=True
    )
    assert [r for r in results if isinstance(r, Exception)] == []
    db = env["Session"]()
    try:
        assert db.query(Indicator).filter(Indicator.indicator_type == "url").count() == 6
    finally:
        db.close()


def test_run_while_case_is_running_returns_409(env):
    client = env["client"]
    cid = _upload(client, f"Busy {SYNTH_URL}", "SYN-BUSY-1")
    with _claim_case(cid):
        res = client.post(f"/api/v1/orchestration/cases/{cid}/run", json={"run_investigations": False})
    assert res.status_code == 409
    assert res.json()["error"]["code"] == "CASE_RUN_IN_PROGRESS"
    assert _run(client, cid, run_investigations=False)["status"] == "EXTRACTED_ONLY"  # claim released


def test_concurrent_duplicate_uploads_return_409_not_500(env):
    client = env["client"]

    def upload(_):
        return client.post(
            "/api/v1/complaints/upload",
            data={"incident_summary": f"Race {SYNTH_URL}", "external_reference_id": "SYN-RACE-1"},
        )

    with ThreadPoolExecutor(8) as pool:
        responses = list(pool.map(upload, range(8)))
    codes = sorted(r.status_code for r in responses)
    assert set(codes) <= {201, 409}, codes
    for r in responses:
        if r.status_code == 409:
            assert r.json()["error"]["code"] == "DUPLICATE_RECORD"


def _count_queries(env, fn) -> int:
    engine = env["Session"].kw["bind"]
    count = 0

    def _inc(*_args, **_kw):
        nonlocal count
        count += 1

    event.listen(engine, "before_cursor_execute", _inc)
    try:
        fn()
    finally:
        event.remove(engine, "before_cursor_execute", _inc)
    return count


def test_case_list_query_count_does_not_grow_with_cases(env):
    client = env["client"]
    first = _upload(client, f"Lead {SYNTH_URL}", "SYN-N1-0")
    _run(client, first)  # one case with an investigation, assessment and indicators
    for n in range(1, 3):
        _run(client, _upload(client, f"Case {n} demo{n}@upi", f"SYN-N1-{n}"), run_investigations=False)
    small = _count_queries(env, lambda: client.get("/api/v1/orchestration/cases"))

    for n in range(3, 9):
        _run(client, _upload(client, f"Case {n} demo{n}@upi", f"SYN-N1-{n}"), run_investigations=False)
    cases = client.get("/api/v1/orchestration/cases").json()
    large = _count_queries(env, lambda: client.get("/api/v1/orchestration/cases"))

    assert len(cases) == 9
    assert large == small, f"{small} queries for 3 cases but {large} for 9"
    lead = next(c for c in cases if c["external_reference_id"] == "SYN-N1-0")
    assert lead["case_status"] == "AWAITING_OFFICER_REVIEW" and lead["investigation_count"] == 1


# --- 2. Backup and restore keep evidence provable -----------------------------------------

import json  # noqa: E402

from backend.orchestration import backup as bk  # noqa: E402


@pytest.fixture()
def case_with_evidence(env, tmp_path):
    cid = _upload(env["client"], f"Backup {SYNTH_URL}", "SYN-BAK-1")
    _run(env["client"], cid)
    db_file = bk.Path(env["Session"].kw["bind"].url.database)
    return {"db": db_file, "evidence": env["settings"].evidence_root, "dest": tmp_path / "backups"}


def test_backup_round_trip_restores_provable_evidence(case_with_evidence, tmp_path):
    c = case_with_evidence
    out = bk.create_backup(c["db"], c["evidence"], c["dest"])
    rep = bk.verify_backup(out)
    assert rep.ok, rep.problems
    assert rep.evidence_rows_checked >= 3

    restored = bk.restore_backup(out, tmp_path / "r" / "a.db", tmp_path / "r" / "evidence")
    assert restored.ok, restored.problems
    assert restored.evidence_rows_checked == rep.evidence_rows_checked


def test_tampered_evidence_is_caught_even_if_manifest_is_rewritten(case_with_evidence):
    c = case_with_evidence
    out = bk.create_backup(c["db"], c["evidence"], c["dest"])
    import sqlite3

    con = sqlite3.connect(out / "aegispatrol.db")
    storage_path = con.execute("SELECT storage_path FROM evidence LIMIT 1").fetchone()[0]
    con.close()
    victim = out / "evidence" / storage_path  # a file the DB recorded a capture-time hash for
    bk._L(victim).write_bytes(bk._L(victim).read_bytes() + b"tampered")
    assert any("changed since" in p for p in bk.verify_backup(out).problems)

    # An attacker who also updates the manifest is still caught by the capture-time hash in the DB.
    mf = json.loads((out / "manifest.json").read_text())
    rel = victim.relative_to(out).as_posix()
    for e in mf["files"]:
        if e["path"] == rel:
            e["sha256"] = bk._sha256(victim)
    (out / "manifest.json").write_text(json.dumps(mf))
    rep = bk.verify_backup(out)
    assert not rep.ok and any("recorded at capture" in p for p in rep.problems)


def test_restore_refuses_to_overwrite_and_never_deletes(case_with_evidence, tmp_path):
    c = case_with_evidence
    out = bk.create_backup(c["db"], c["evidence"], c["dest"])
    target_db, target_ev = tmp_path / "live" / "a.db", tmp_path / "live" / "evidence"
    target_db.parent.mkdir()
    target_db.write_bytes(b"current data")
    with pytest.raises(bk.BackupError, match="already has data"):
        bk.restore_backup(out, target_db, target_ev)
    assert target_db.read_bytes() == b"current data"

    assert bk.restore_backup(out, target_db, target_ev, replace=True).ok
    kept = list(target_db.parent.glob("a.db.pre-restore-*"))
    assert len(kept) == 1 and kept[0].read_bytes() == b"current data"


def test_corrupt_backup_is_not_restored(case_with_evidence, tmp_path):
    c = case_with_evidence
    out = bk.create_backup(c["db"], c["evidence"], c["dest"])
    (out / "aegispatrol.db").write_bytes(b"not a database")
    with pytest.raises(bk.BackupError, match="failed verification"):
        bk.restore_backup(out, tmp_path / "x.db", tmp_path / "ev")
    assert not (tmp_path / "x.db").exists()


def test_backup_refuses_repo_destination_and_unsafe_manifest_paths(case_with_evidence):
    c = case_with_evidence
    with pytest.raises(bk.BackupError, match="inside the repository"):
        bk.create_backup(c["db"], c["evidence"], bk.REPO_ROOT / "backups")
    out = bk.create_backup(c["db"], c["evidence"], c["dest"])
    mf = json.loads((out / "manifest.json").read_text())
    mf["files"].append({"path": "../../outside.txt", "sha256": "0" * 64})
    (out / "manifest.json").write_text(json.dumps(mf))
    assert any("Unsafe path" in p for p in bk.verify_backup(out).problems)


# --- 5. Officer sign-in (AUTH_REQUIRED=true) -----------------------------------------------

import dataclasses  # noqa: E402

from fastapi.testclient import TestClient  # noqa: E402

from backend.database.connection import get_db  # noqa: E402
from backend.orchestration import auth as auth_mod  # noqa: E402
from backend.orchestration.app import create_app  # noqa: E402
from backend.orchestration.services import build_services  # noqa: E402

SECRET = "s" * 40  # synthetic test secret
PASSWORD = "correct horse battery"


@pytest.fixture()
def secure(env, tmp_path):
    officers = tmp_path / "private" / "officers.json"
    auth_mod.add_officer(officers, "officer-01", PASSWORD)
    auth_mod.add_officer(officers, "officer-02", PASSWORD)
    settings = dataclasses.replace(env["settings"], auth_required=True, auth_secret=SECRET, officers_file=officers)
    services = build_services(
        settings, pipeline=env["services"].pipeline, evidence_store=env["store"], session_factory=env["Session"],
        llm=None,
    )
    app = create_app(services)

    def _db():
        db = env["Session"]()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = _db
    return {"client": TestClient(app), "services": services, "officers": officers, "open": env["client"]}


def _login(client, officer="officer-01", password=PASSWORD):
    return client.post("/api/v1/auth/login", json={"officer_id": officer, "password": password})


def _auth(token):
    return {"Authorization": f"Bearer {token}"}


def test_auth_is_off_by_default(env):
    assert env["client"].get("/api/v1/auth/config").json() == {"auth_required": False}
    assert env["client"].post("/api/v1/auth/login", json={"officer_id": "a", "password": "b"}).status_code == 404


def test_refuses_to_start_when_misconfigured(env, tmp_path):
    officers = tmp_path / "o.json"
    auth_mod.add_officer(officers, "officer-01", PASSWORD)
    for secret, path, match in [("short", officers, "AUTH_SECRET"), (SECRET, tmp_path / "missing.json", "not found")]:
        settings = dataclasses.replace(env["settings"], auth_required=True, auth_secret=secret, officers_file=path)
        with pytest.raises(auth_mod.AuthConfigError, match=match):
            build_services(settings, pipeline=env["services"].pipeline, evidence_store=env["store"])


def test_secret_never_appears_in_settings_repr(secure):
    assert SECRET not in repr(secure["services"].settings)
    assert PASSWORD not in secure["officers"].read_text()


def test_everything_but_health_and_login_needs_a_token(secure):
    c = secure["client"]
    assert c.get("/api/v1/health").status_code == 200
    assert c.get("/api/v1/auth/config").json() == {"auth_required": True}
    for method, path in [("get", "/api/v1/orchestration/cases"), ("get", "/api/v1/complaints"),
                         ("post", "/api/v1/reviews"), ("get", "/api/v1/orchestration/audit")]:
        res = getattr(c, method)(path)
        assert res.status_code == 401, path
        assert res.json()["error"]["code"] == "SIGN_IN_REQUIRED"
    for hidden in ("/docs", "/openapi.json"):  # not published: blocked (401) or removed (404)
        assert c.get(hidden).status_code in (401, 404)


def test_wrong_password_and_unknown_officer_look_the_same(secure):
    c = secure["client"]
    a, b = _login(c, password="wrong password!"), _login(c, officer="nobody")
    assert a.status_code == b.status_code == 401
    assert a.json()["error"]["message"] == b.json()["error"]["message"]
    token = _login(c).json()["token"]
    actions = [e["action"] for e in c.get("/api/v1/orchestration/audit", headers=_auth(token)).json()]
    assert actions.count("SIGN_IN_FAILED") == 2 and "SIGNED_IN" in actions


def test_lockout_after_repeated_wrong_passwords(secure):
    c = secure["client"]
    for _ in range(auth_mod.MAX_FAILURES):
        assert _login(c, password="wrong password!").status_code == 401
    locked = _login(c)  # even the right password is refused while locked
    assert locked.status_code == 429 and locked.json()["error"]["code"] == "TOO_MANY_ATTEMPTS"
    assert _login(c, officer="officer-02").status_code == 200  # other officers unaffected


def test_tampered_expired_and_disabled_tokens_are_rejected(secure):
    c, auth = secure["client"], secure["services"].auth
    token = _login(c).json()["token"]
    assert c.get("/api/v1/orchestration/cases", headers=_auth(token)).status_code == 200

    payload, sig = token.split(".")
    forged = auth_mod._b64(auth_mod.json.dumps({"sub": "officer-02", "exp": 9999999999, "n": "x"}).encode())
    for bad in (f"{forged}.{sig}", token[:-2] + "AA", "not-a-token", ""):
        assert c.get("/api/v1/orchestration/cases", headers=_auth(bad)).status_code == 401

    real_clock = auth._clock
    auth._clock = lambda: real_clock() + 9 * 3600  # past the 8-hour session
    assert c.get("/api/v1/orchestration/cases", headers=_auth(token)).status_code == 401
    auth._clock = real_clock

    officers = auth_mod.load_officers(secure["officers"])
    officers["officer-01"]["disabled"] = True
    auth_mod.save_officers(secure["officers"], officers)
    assert c.get("/api/v1/orchestration/cases", headers=_auth(token)).status_code == 401


def test_reviews_are_recorded_under_the_signed_in_officer_only(secure):
    c = secure["client"]
    h = _auth(_login(c).json()["token"])
    res = c.post("/api/v1/complaints/upload", data={"incident_summary": f"Auth {SYNTH_URL}"}, headers=h)
    cid = res.json().get("complaint_ids", [None])[0] or c.get("/api/v1/complaints", headers=h).json()[0]["complaint_id"]
    state = c.post(f"/api/v1/orchestration/cases/{cid}/run", json={}, headers=h).json()
    inv, ra = state["investigations"][0]["investigation_id"], state["assessments"][0]["risk_assessment_id"]
    body = {"investigation_id": inv, "risk_assessment_id": ra, "decision": "HOLD", "rationale": "Waiting"}

    other = c.post("/api/v1/reviews", json={**body, "reviewer_id": "officer-02"}, headers=h)
    assert other.status_code == 403 and other.json()["error"]["code"] == "REVIEWER_MISMATCH"
    mine = c.post("/api/v1/reviews", json={**body, "reviewer_id": "officer-01"}, headers=h)
    assert mine.status_code == 201 and mine.json()["reviewer_id"] == "officer-01"


def test_cors_preflight_allows_the_authorization_header(secure):
    res = secure["client"].options(
        "/api/v1/orchestration/cases",
        headers={"Origin": "http://localhost:5173", "Access-Control-Request-Method": "GET",
                 "Access-Control-Request-Headers": "authorization"},
    )
    assert res.status_code == 200
    assert "authorization" in res.headers["access-control-allow-headers"].lower()
