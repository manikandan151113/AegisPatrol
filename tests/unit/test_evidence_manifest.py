"""Unit tests for backend/evidence/manifest.py (Phase B2.1)."""

from __future__ import annotations

import os
from pathlib import Path
from uuid import uuid4

import pytest
from pydantic import ValidationError

from backend.evidence.manifest import AuditLogger, build_manifest, compute_manifest_sha256
from backend.evidence.models import (
    ArtifactType,
    AuditAction,
    EvidenceManifest,
    EvidenceProvenance,
)
from backend.evidence.store import EvidenceSecurityError, EvidenceStore


def _prov() -> EvidenceProvenance:
    return EvidenceProvenance(collection_method="unit_test", source_url="https://example.test/")


def test_manifest_ordering_and_hash_are_deterministic(tmp_path: Path) -> None:
    store = EvidenceStore(evidence_root=tmp_path)
    audit = AuditLogger(store)
    inv_id = uuid4()

    r1 = store.store_bytes(
        investigation_id=inv_id,
        artifact_type=ArtifactType.HTML_SNAPSHOT,
        content=b"<html>1</html>",
        extension="html",
        mime_type="text/html",
        provenance=_prov(),
    )
    r2 = store.store_bytes(
        investigation_id=inv_id,
        artifact_type=ArtifactType.SCREENSHOT,
        content=b"png-2",
        extension="png",
        mime_type="image/png",
        provenance=_prov(),
    )

    assert compute_manifest_sha256([r1, r2]) == compute_manifest_sha256([r2, r1])

    manifest, rel_path = build_manifest(store, inv_id, [r2, r1], audit_logger=audit)
    assert manifest.entry_count == 2
    assert manifest.signature_status == "NOT_CONFIGURED"
    assert manifest.signature is None
    assert [e.evidence_id for e in manifest.entries] == sorted(
        [r1.evidence_id, r2.evidence_id], key=str
    )

    manifest_file = store.resolve_artifact_path(rel_path)
    loaded = EvidenceManifest.model_validate_json(manifest_file.read_text(encoding="utf-8"))
    assert loaded.manifest_sha256 == manifest.manifest_sha256

    events = audit.read_events(inv_id)
    assert any(e.action == AuditAction.MANIFEST_CREATED for e in events)


def test_manifest_rejects_cross_investigation_records(tmp_path: Path) -> None:
    store = EvidenceStore(evidence_root=tmp_path)
    inv_a = uuid4()
    inv_b = uuid4()
    rec_b = store.store_bytes(
        investigation_id=inv_b,
        artifact_type=ArtifactType.HTML_SNAPSHOT,
        content=b"<html>b</html>",
        extension="html",
        mime_type="text/html",
        provenance=_prov(),
    )

    with pytest.raises(EvidenceSecurityError):
        build_manifest(store, inv_a, [rec_b])


def test_malformed_manifest_json_rejected() -> None:
    with pytest.raises(ValidationError):
        EvidenceManifest.model_validate_json('{"manifest_id": "not-a-uuid", "entries": []}')


def test_audit_logger_rejects_parent_directory_symlink(tmp_path: Path) -> None:
    outside = tmp_path / "outside"
    outside.mkdir()

    ev_root = tmp_path / "evidence"
    inv_id = uuid4()
    inv_dir = ev_root / "investigations" / str(inv_id)
    inv_dir.mkdir(parents=True)
    audit_dir = inv_dir / "audit"

    try:
        os.symlink(outside, audit_dir, target_is_directory=True)
    except (OSError, NotImplementedError) as exc:
        pytest.skip(f"Symlink creation requires elevated privileges on this host: {exc}")

    store = EvidenceStore(evidence_root=ev_root)
    audit = AuditLogger(store)
    with pytest.raises(EvidenceSecurityError):
        audit.record_event(investigation_id=inv_id, action=AuditAction.EVIDENCE_CREATED)



def test_audit_logger_rejects_symlink_log_file(tmp_path: Path) -> None:
    outside_log = tmp_path / "outside.jsonl"
    outside_log.write_text("existing", encoding="utf-8")

    ev_root = tmp_path / "evidence"
    inv_id = uuid4()
    audit_dir = ev_root / "investigations" / str(inv_id) / "audit"
    audit_dir.mkdir(parents=True)
    log_link = audit_dir / "audit_log.jsonl"

    try:
        os.symlink(outside_log, log_link)
    except (OSError, NotImplementedError) as exc:
        pytest.skip(f"Symlink creation requires elevated privileges on this host: {exc}")

    store = EvidenceStore(evidence_root=ev_root)
    audit = AuditLogger(store)
    with pytest.raises(EvidenceSecurityError):
        audit.record_event(investigation_id=inv_id, action=AuditAction.EVIDENCE_CREATED)


def test_manifest_rejects_duplicate_evidence_ids(tmp_path: Path) -> None:
    store = EvidenceStore(evidence_root=tmp_path)
    inv_id = uuid4()
    rec = store.store_bytes(
        investigation_id=inv_id,
        artifact_type=ArtifactType.HTML_SNAPSHOT,
        content=b"<html>dup</html>",
        extension="html",
        mime_type="text/html",
        provenance=_prov(),
    )
    with pytest.raises(EvidenceSecurityError, match="Duplicate evidence_id"):
        build_manifest(store, inv_id, [rec, rec])


def test_verify_manifest_checks_hash_order_duplicates_and_disk_integrity(tmp_path: Path) -> None:
    from backend.evidence.manifest import verify_manifest

    store = EvidenceStore(evidence_root=tmp_path)
    inv_id = uuid4()
    r1 = store.store_bytes(
        investigation_id=inv_id,
        artifact_type=ArtifactType.HTML_SNAPSHOT,
        content=b"<html>1</html>",
        extension="html",
        mime_type="text/html",
        provenance=_prov(),
    )
    r2 = store.store_bytes(
        investigation_id=inv_id,
        artifact_type=ArtifactType.SCREENSHOT,
        content=b"png-2",
        extension="png",
        mime_type="image/png",
        provenance=_prov(),
    )
    manifest, _ = build_manifest(store, inv_id, [r1, r2])

    ok, reasons, reports = verify_manifest(store, manifest, verify_artifacts=True)
    assert ok is True
    assert reasons == []
    assert len(reports) == 2

    # Tampered hash
    bad_hash = manifest.model_copy(update={"manifest_sha256": "0" * 64})
    ok_h, reasons_h, _ = verify_manifest(store, bad_hash, verify_artifacts=False)
    assert ok_h is False
    assert any("MANIFEST_SHA256_MISMATCH" in r for r in reasons_h)

    # Wrong entry count & duplicate & unsorted
    bad_meta = manifest.model_copy(
        update={
            "entry_count": 5,
            "entries": list(reversed(manifest.entries)) + [manifest.entries[0]],
        }
    )
    ok_m, reasons_m, _ = verify_manifest(store, bad_meta, verify_artifacts=False)
    assert ok_m is False
    assert any("ENTRY_COUNT_MISMATCH" in r for r in reasons_m)
    assert any("DUPLICATE_EVIDENCE_ID" in r for r in reasons_m)
    assert any("NON_CANONICAL_ENTRY_ORDER" in r for r in reasons_m)

    # Corrupted disk artifact
    store.resolve_artifact_path(r1.storage_path).write_bytes(b"TAMPERED")
    ok_c, reasons_c, _ = verify_manifest(store, manifest, verify_artifacts=True)
    assert ok_c is False
    assert any("ARTIFACT_CORRUPTED" in r for r in reasons_c)


def test_audit_logger_rejects_malformed_jsonl_and_serializes_threads(tmp_path: Path) -> None:
    from concurrent.futures import ThreadPoolExecutor

    from backend.evidence.store import EvidenceStorageError

    store = EvidenceStore(evidence_root=tmp_path)
    audit = AuditLogger(store)
    inv_id = uuid4()

    def write_one(idx: int) -> None:
        audit.record_event(
            investigation_id=inv_id,
            action=AuditAction.EVIDENCE_CREATED,
            details={"idx": idx},
        )

    with ThreadPoolExecutor(max_workers=4) as pool:
        list(pool.map(write_one, range(12)))

    events = audit.read_events(inv_id)
    assert len(events) == 12

    log_path = audit._log_path(inv_id)
    with log_path.open("a", encoding="utf-8") as fh:
        fh.write("{malformed-json\n")

    with pytest.raises(EvidenceStorageError, match="Malformed audit log"):
        audit.read_events(inv_id)


def test_manifest_v2_binds_top_level_identity_and_handles_legacy_explicitly(tmp_path: Path) -> None:
    from datetime import timedelta

    from backend.evidence.manifest import verify_manifest

    store = EvidenceStore(evidence_root=tmp_path)
    inv_id = uuid4()

    # Empty manifest with original metadata passes.
    empty_m, _ = build_manifest(store, inv_id, [])
    assert empty_m.hash_scope == "manifest_v2"
    ok, reasons, _ = verify_manifest(store, empty_m, verify_artifacts=False)
    assert ok is True and reasons == []

    # Altering top-level investigation_id, manifest_id, or created_at on empty manifest fails.
    ok_inv, reasons_inv, _ = verify_manifest(
        store, empty_m.model_copy(update={"investigation_id": uuid4()}), verify_artifacts=False
    )
    assert ok_inv is False
    assert any("MANIFEST_SHA256_MISMATCH" in r for r in reasons_inv)

    ok_mid, reasons_mid, _ = verify_manifest(
        store, empty_m.model_copy(update={"manifest_id": uuid4()}), verify_artifacts=False
    )
    assert ok_mid is False
    assert any("MANIFEST_SHA256_MISMATCH" in r for r in reasons_mid)

    ok_ts, reasons_ts, _ = verify_manifest(
        store,
        empty_m.model_copy(update={"created_at": empty_m.created_at + timedelta(seconds=1)}),
        verify_artifacts=False,
    )
    assert ok_ts is False
    assert any("MANIFEST_SHA256_MISMATCH" in r for r in reasons_ts)

    # Legacy entries_v1 manifest (missing hash_scope field) is rejected by default
    # and verified only with explicit allow_legacy_entries_v1=True.
    rec = store.store_bytes(
        investigation_id=inv_id,
        artifact_type=ArtifactType.HTML_SNAPSHOT,
        content=b"<html>legacy</html>",
        extension="html",
        mime_type="text/html",
        provenance=_prov(),
    )
    legacy_hash = compute_manifest_sha256([rec])
    legacy_json = (
        f'{{"manifest_id":"{uuid4()}","investigation_id":"{inv_id}",'
        f'"created_at":"2026-12-26T00:00:00Z","entry_count":1,'
        f'"entries":[{rec.model_dump_json()}],"manifest_sha256":"{legacy_hash}"}}'
    )
    legacy_manifest = EvidenceManifest.model_validate_json(legacy_json)
    assert legacy_manifest.hash_scope == "entries_v1"

    ok_leg_default, reasons_leg_default, _ = verify_manifest(
        store, legacy_manifest, verify_artifacts=False
    )
    assert ok_leg_default is False
    assert any("LEGACY_MANIFEST_HASH_SCOPE_UNSUPPORTED" in r for r in reasons_leg_default)

    ok_leg_optin, reasons_leg_optin, _ = verify_manifest(
        store,
        legacy_manifest,
        verify_artifacts=True,
        allow_legacy_entries_v1=True,
    )
    assert ok_leg_optin is True and reasons_leg_optin == []


def test_audit_logger_refcounted_locks_evict_and_posix_flock_invoked(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import types

    import backend.evidence.manifest as manifest_mod

    store = EvidenceStore(evidence_root=tmp_path)
    audit = AuditLogger(store)
    inv_id = uuid4()

    flock_ops: list[int] = []
    fake_fcntl = types.SimpleNamespace(
        LOCK_EX=2,
        LOCK_UN=8,
        flock=lambda fd, op: flock_ops.append(op),
    )
    monkeypatch.setattr(manifest_mod, "fcntl", fake_fcntl)

    audit.record_event(investigation_id=inv_id, action=AuditAction.EVIDENCE_CREATED)
    assert flock_ops == [2, 8]
    assert manifest_mod._AUDIT_FILE_LOCKS == {}

