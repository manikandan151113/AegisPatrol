"""Unit and security tests for backend/evidence/store.py (Phase B2.1)."""

from __future__ import annotations

import hashlib
import os
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from uuid import uuid4

import pytest

from backend.evidence.models import ArtifactType, EvidenceProvenance, VerificationStatus
from backend.evidence.store import (
    EvidenceConflictError,
    EvidenceSecurityError,
    EvidenceSizeError,
    EvidenceStore,
)


def _prov() -> EvidenceProvenance:
    return EvidenceProvenance(collection_method="unit_test", source_url="https://example.test/")


def test_store_bytes_writes_exact_bytes_and_sha256(tmp_path: Path) -> None:
    store = EvidenceStore(evidence_root=tmp_path)
    inv_id = uuid4()
    payload = b"<html><body>Exact Evidence Bytes</body></html>"

    rec = store.store_bytes(
        investigation_id=inv_id,
        artifact_type=ArtifactType.HTML_SNAPSHOT,
        content=payload,
        extension="html",
        mime_type="text/html",
        provenance=_prov(),
        original_filename="index.html",
    )

    assert rec.byte_size == len(payload)
    assert rec.sha256_hash == hashlib.sha256(payload).hexdigest()
    assert rec.verification_status == VerificationStatus.VERIFIED
    assert not Path(rec.storage_path).is_absolute()

    disk_file = store.resolve_artifact_path(rec.storage_path)
    assert disk_file.read_bytes() == payload


def test_duplicate_evidence_id_and_existing_file_never_overwritten(tmp_path: Path) -> None:
    store = EvidenceStore(evidence_root=tmp_path)
    inv_id = uuid4()
    ev_id = uuid4()

    store.store_bytes(
        investigation_id=inv_id,
        evidence_id=ev_id,
        artifact_type=ArtifactType.SCREENSHOT,
        content=b"original-png",
        extension="png",
        mime_type="image/png",
        provenance=_prov(),
    )

    with pytest.raises(EvidenceConflictError):
        store.store_bytes(
            investigation_id=inv_id,
            evidence_id=ev_id,
            artifact_type=ArtifactType.SCREENSHOT,
            content=b"attacker-overwrite",
            extension="png",
            mime_type="image/png",
            provenance=_prov(),
        )


def test_concurrent_writes_same_evidence_id_exactly_one_succeeds(tmp_path: Path) -> None:
    store = EvidenceStore(evidence_root=tmp_path)
    inv_id = uuid4()
    ev_id = uuid4()

    def attempt(idx: int) -> str:
        try:
            store.store_bytes(
                investigation_id=inv_id,
                evidence_id=ev_id,
                artifact_type=ArtifactType.HTML_SNAPSHOT,
                content=f"payload-{idx}".encode("utf-8"),
                extension="html",
                mime_type="text/html",
                provenance=_prov(),
            )
            return "OK"
        except EvidenceConflictError:
            return "CONFLICT"

    with ThreadPoolExecutor(max_workers=4) as pool:
        results = list(pool.map(attempt, range(4)))

    assert results.count("OK") == 1
    assert results.count("CONFLICT") == 3


def test_oversized_artifact_rejected(tmp_path: Path) -> None:
    store = EvidenceStore(evidence_root=tmp_path, max_artifact_bytes=16)
    with pytest.raises(EvidenceSizeError):
        store.store_bytes(
            investigation_id=uuid4(),
            artifact_type=ArtifactType.HTML_SNAPSHOT,
            content=b"X" * 17,
            extension="html",
            mime_type="text/html",
            provenance=_prov(),
        )


@pytest.mark.parametrize("bad_id", ["not-a-uuid", "../../etc", "1234", ""])
def test_invalid_investigation_id_rejected(tmp_path: Path, bad_id: str) -> None:
    store = EvidenceStore(evidence_root=tmp_path)
    with pytest.raises(EvidenceSecurityError):
        store.safe_investigation_dir(bad_id)


@pytest.mark.parametrize(
    "unsafe_path",
    [
        "../outside.txt",
        "investigations/../../outside.txt",
        "/etc/passwd",
        "//server/share/file.png",
        "\\\\server\\share\\file.png",
        "C:\\Windows\\System32\\cmd.exe",
        "C:/Windows/System32/cmd.exe",
        "investigations/a\x00b.png",
        "",
    ],
)
def test_unsafe_storage_paths_rejected(tmp_path: Path, unsafe_path: str) -> None:
    store = EvidenceStore(evidence_root=tmp_path)
    with pytest.raises(EvidenceSecurityError):
        store.resolve_artifact_path(unsafe_path)


@pytest.mark.parametrize(
    "unsafe_name",
    ["../evil.html", "dir/file.html", "dir\\file.html", "C:evil.html", "a\x00b.html", "   "],
)
def test_unsafe_original_filename_rejected(tmp_path: Path, unsafe_name: str) -> None:
    store = EvidenceStore(evidence_root=tmp_path)
    with pytest.raises(EvidenceSecurityError):
        store.store_bytes(
            investigation_id=uuid4(),
            artifact_type=ArtifactType.HTML_SNAPSHOT,
            content=b"<html></html>",
            extension="html",
            mime_type="text/html",
            provenance=_prov(),
            original_filename=unsafe_name,
        )


def test_symlink_attack_rejected(tmp_path: Path) -> None:
    outside = tmp_path / "outside"
    outside.mkdir()
    secret_file = outside / "secret.txt"
    secret_file.write_text("top-secret", encoding="utf-8")

    ev_root = tmp_path / "evidence"
    ev_root.mkdir()
    inv_id = uuid4()
    link_path = ev_root / "investigations"
    link_path.mkdir(parents=True)
    symlink_inv = link_path / str(inv_id)

    try:
        os.symlink(outside, symlink_inv, target_is_directory=True)
    except (OSError, NotImplementedError) as exc:
        pytest.skip(f"Symlink creation requires elevated privileges on this host: {exc}")

    store = EvidenceStore(evidence_root=ev_root)
    with pytest.raises(EvidenceSecurityError):
        store.safe_investigation_dir(inv_id)


def test_parent_directory_symlink_rejected_before_write(tmp_path: Path) -> None:
    outside = tmp_path / "outside"
    outside.mkdir()

    ev_root = tmp_path / "evidence"
    inv_id = uuid4()
    inv_dir = ev_root / "investigations" / str(inv_id)
    inv_dir.mkdir(parents=True)
    symlink_parent = inv_dir / "page_content"

    try:
        os.symlink(outside, symlink_parent, target_is_directory=True)
    except (OSError, NotImplementedError) as exc:
        pytest.skip(f"Symlink creation requires elevated privileges on this host: {exc}")

    store = EvidenceStore(evidence_root=ev_root)
    with pytest.raises(EvidenceSecurityError):
        store.store_bytes(
            investigation_id=inv_id,
            artifact_type=ArtifactType.HTML_SNAPSHOT,
            content=b"<html>should-not-write</html>",
            extension="html",
            mime_type="text/html",
            provenance=_prov(),
        )
    assert list(outside.iterdir()) == []


def test_failed_write_cleans_up_incomplete_artifact(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from backend.evidence.store import EvidenceStorageError

    store = EvidenceStore(evidence_root=tmp_path)
    inv_id = uuid4()
    ev_id = uuid4()

    def failing_write(fd: int, data: object) -> int:
        raise OSError("Simulated disk full error")

    monkeypatch.setattr(os, "write", failing_write)

    with pytest.raises(EvidenceStorageError):
        store.store_bytes(
            investigation_id=inv_id,
            evidence_id=ev_id,
            artifact_type=ArtifactType.HTML_SNAPSHOT,
            content=b"<html>incomplete</html>",
            extension="html",
            mime_type="text/html",
            provenance=_prov(),
        )

    expected_path = tmp_path / "investigations" / str(inv_id) / "page_content" / f"{ev_id}.html"
    assert not expected_path.exists()


def test_cleanup_does_not_delete_concurrently_replaced_file(tmp_path: Path) -> None:
    store = EvidenceStore(evidence_root=tmp_path)
    other_file = tmp_path / "other.txt"
    other_file.write_text("do-not-delete", encoding="utf-8")
    target_file = tmp_path / "target.txt"
    target_file.write_text("replaced-by-another", encoding="utf-8")

    # Pass stat of other_file so inode/file mismatch prevents deleting target_file
    other_stat = os.lstat(other_file)
    store._cleanup_failed_write(target_file, other_stat)
    assert target_file.exists()


def test_dangling_symlink_rejected_without_exists_gate(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Verify dangling symlinks (exists() == False, is_symlink() == True) fail closed."""
    store = EvidenceStore(evidence_root=tmp_path)
    inv_id = uuid4()
    dangling = tmp_path / "investigations" / str(inv_id) / "page_content" / "broken.html"
    orig_is_symlink = Path.is_symlink

    def fake_is_symlink(self: Path) -> bool:
        if self == dangling or self == tmp_path / "investigations" / str(inv_id):
            return True
        return orig_is_symlink(self)

    monkeypatch.setattr(Path, "is_symlink", fake_is_symlink)

    with pytest.raises(EvidenceSecurityError):
        store.safe_investigation_dir(inv_id)
    with pytest.raises(EvidenceSecurityError):
        store.resolve_artifact_path(f"investigations/{inv_id}/page_content/broken.html")
    with pytest.raises(EvidenceSecurityError):
        store.ensure_safe_dir(tmp_path / "investigations" / str(inv_id))
    with pytest.raises(EvidenceSecurityError):
        store.read_bytes_safe(f"investigations/{inv_id}/page_content/broken.html")


def test_read_bytes_safe_enforces_size_limit_and_missing(tmp_path: Path) -> None:
    store = EvidenceStore(evidence_root=tmp_path, max_artifact_bytes=32)
    inv_id = uuid4()
    rec = store.store_bytes(
        investigation_id=inv_id,
        artifact_type=ArtifactType.HTML_SNAPSHOT,
        content=b"0123456789ABCDEF",
        extension="html",
        mime_type="text/html",
        provenance=_prov(),
    )
    assert store.read_bytes_safe(rec.storage_path) == b"0123456789ABCDEF"
    with pytest.raises(EvidenceSizeError):
        store.read_bytes_safe(rec.storage_path, max_bytes=8)
    with pytest.raises(FileNotFoundError):
        store.read_bytes_safe(f"investigations/{inv_id}/page_content/{uuid4()}.html")


def test_evidence_models_reject_naive_timestamps_and_unbounded_audit_details() -> None:
    from datetime import datetime

    from pydantic import ValidationError

    from backend.evidence.models import (
        AuditAction,
        AuditEvent,
        EvidenceManifest,
        EvidenceRecord,
        VerificationReport,
    )

    naive = datetime(2026, 12, 26, 12, 0, 0)
    sha = "a" * 64
    with pytest.raises(ValidationError):
        EvidenceRecord(
            investigation_id=uuid4(),
            artifact_type=ArtifactType.HTML_SNAPSHOT,
            storage_path="investigations/x/page_content/y.html",
            mime_type="text/html",
            byte_size=1,
            sha256_hash=sha,
            created_at=naive,
            provenance=_prov(),
        )
    with pytest.raises(ValidationError):
        VerificationReport(
            evidence_id=uuid4(),
            investigation_id=uuid4(),
            storage_path="a",
            expected_sha256=sha,
            status=VerificationStatus.VERIFIED,
            verified_at=naive,
        )
    with pytest.raises(ValidationError):
        EvidenceManifest(
            investigation_id=uuid4(),
            created_at=naive,
            entry_count=0,
            manifest_sha256=sha,
        )
    with pytest.raises(ValidationError):
        AuditEvent(investigation_id=uuid4(), action=AuditAction.EVIDENCE_CREATED, timestamp=naive)
    with pytest.raises(ValidationError):
        AuditEvent(
            investigation_id=uuid4(),
            action=AuditAction.EVIDENCE_CREATED,
            details={f"k{i}": i for i in range(21)},
        )
    with pytest.raises(ValidationError):
        AuditEvent(
            investigation_id=uuid4(),
            action=AuditAction.EVIDENCE_CREATED,
            details={"blob": "x" * 9000},
        )
    with pytest.raises(ValidationError):
        AuditEvent(
            investigation_id=uuid4(),
            action=AuditAction.EVIDENCE_CREATED,
            details={"bad": float("nan")},
        )
