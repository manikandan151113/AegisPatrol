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
