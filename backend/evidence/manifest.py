"""Deterministic evidence manifest generation and local audit logging."""

from __future__ import annotations

import errno
import hashlib
import json
import os
import threading
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator, Protocol
from uuid import UUID, uuid4

if os.name == "posix":
    import fcntl
else:
    fcntl = None  # type: ignore[assignment]

from pydantic import ValidationError

from backend.evidence.models import (
    AuditAction,
    AuditEvent,
    EvidenceManifest,
    EvidenceRecord,
    VerificationReport,
    VerificationStatus,
    utc_now,
)
from backend.evidence.signing import (
    PublicKeyRing,
    SignatureVerificationStatus,
)
from backend.evidence.store import (
    EvidenceSecurityError,
    EvidenceSizeError,
    EvidenceStorageError,
    EvidenceStore,
)
from backend.evidence.verifier import verify_evidence_record

GENESIS_AUDIT_HASH = "0" * 64
MAX_AUDIT_LOG_BYTES = 20_000_000
_AUDIT_LOCKS_GUARD = threading.Lock()
_AUDIT_FILE_LOCKS: dict[str, tuple[threading.Lock, int]] = {}


@contextmanager
def _audit_thread_lock(log_path: Path) -> Iterator[None]:
    """Reference-counted per-path thread lock (safe eviction when idle, zero race)."""
    key = os.path.normcase(str(log_path.resolve(strict=False)))
    with _AUDIT_LOCKS_GUARD:
        entry = _AUDIT_FILE_LOCKS.get(key)
        if entry is None:
            lock = threading.Lock()
            _AUDIT_FILE_LOCKS[key] = (lock, 1)
        else:
            lock, count = entry
            _AUDIT_FILE_LOCKS[key] = (lock, count + 1)

    lock.acquire()
    try:
        yield
    finally:
        lock.release()
        with _AUDIT_LOCKS_GUARD:
            current = _AUDIT_FILE_LOCKS.get(key)
            if current is not None:
                cur_lock, cur_count = current
                if cur_count <= 1:
                    del _AUDIT_FILE_LOCKS[key]
                else:
                    _AUDIT_FILE_LOCKS[key] = (cur_lock, cur_count - 1)


class SignatureProvider(Protocol):
    """Optional digital-signature provider boundary (implemented by Ed25519SignatureProvider)."""

    def sign(self, payload: bytes) -> str:
        """Return signature string for canonical manifest bytes."""
        ...


def compute_audit_entry_hash(event: AuditEvent) -> str:
    """Compute canonical SHA-256 over an AuditEvent excluding entry_hash."""
    payload = event.model_dump(mode="json", exclude={"entry_hash"})
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


def _canonical_manifest_signing_bytes(manifest: EvidenceManifest) -> bytes:
    """Build canonical bytes signed by Ed25519SignatureProvider (binds digest + signing metadata)."""
    payload = {
        "manifest_id": str(manifest.manifest_id),
        "investigation_id": str(manifest.investigation_id),
        "hash_scope": manifest.hash_scope,
        "manifest_sha256": manifest.manifest_sha256,
        "signature_algorithm": manifest.signature_algorithm,
        "signature_key_id": manifest.signature_key_id,
        "signature_key_version": manifest.signature_key_version,
        "public_key_fingerprint": manifest.public_key_fingerprint,
    }
    return json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")


def _read_last_chain_state(fd: int) -> tuple[int, str]:
    """Read tail of locked audit log fd to determine next sequence and previous_hash."""
    st = os.fstat(fd)
    if st.st_size == 0:
        return 1, GENESIS_AUDIT_HASH
    read_len = min(st.st_size, 65_536)
    os.lseek(fd, st.st_size - read_len, os.SEEK_SET)
    chunks: list[bytes] = []
    remaining = read_len
    while remaining > 0:
        chunk = os.read(fd, remaining)
        if not chunk:
            break
        chunks.append(chunk)
        remaining -= len(chunk)
    tail = b"".join(chunks).decode("utf-8", errors="replace")
    lines = [ln for ln in tail.splitlines() if ln.strip()]
    if not lines:
        return 1, GENESIS_AUDIT_HASH
    last_obj = json.loads(lines[-1])
    last_seq = last_obj.get("sequence")
    last_hash = last_obj.get("entry_hash")
    if isinstance(last_seq, int) and last_seq >= 1 and isinstance(last_hash, str) and len(last_hash) == 64:
        return last_seq + 1, last_hash
    # Legacy entry without chain fields: anchor from SHA-256 of the raw last line.
    raw_prev_hash = hashlib.sha256(lines[-1].encode("utf-8")).hexdigest()
    return 1, raw_prev_hash


class AuditLogger:
    """Append-only local JSONL audit logger under evidence/investigations/{id}/audit/.

    Concurrency: Uses a reference-counted per-path thread lock on all platforms,
    plus POSIX advisory locking (fcntl.flock LOCK_EX) across the complete write
    and fsync. Windows does not support fcntl.flock; cross-process serialization
    of records > PIPE_BUF (4 KiB) is limited to POSIX runtimes.

    Note: A locally writable filesystem log provides operational traceability but is
    NOT tamper-proof against a privileged local attacker.
    """

    def __init__(self, store: EvidenceStore) -> None:
        self._store = store

    @property
    def evidence_root(self) -> Path:
        """Return the underlying EvidenceStore root path."""
        return self._store.root

    def _log_path(self, investigation_id: UUID) -> Path:
        inv_dir = self._store.safe_investigation_dir(investigation_id)
        return inv_dir / "audit" / "audit_log.jsonl"

    def _log_rel_path(self, investigation_id: UUID) -> str:
        # Validate investigation_id via safe_investigation_dir first.
        inv_dir = self._store.safe_investigation_dir(investigation_id)
        return f"investigations/{inv_dir.name}/audit/audit_log.jsonl"

    def record_event(
        self,
        *,
        investigation_id: UUID,
        action: AuditAction,
        evidence_id: UUID | None = None,
        actor: str = "evidence_system",
        details: dict[str, Any] | None = None,
    ) -> AuditEvent:
        """Append a structured AuditEvent line to the investigation's local audit log."""
        event = AuditEvent(
            event_id=uuid4(),
            investigation_id=investigation_id,
            evidence_id=evidence_id,
            action=action,
            actor=actor,
            details=details or {},
            timestamp=utc_now(),
        )
        log_path = self._log_path(investigation_id)

        flags = os.O_RDWR | os.O_CREAT
        if hasattr(os, "O_BINARY"):
            flags |= os.O_BINARY
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW

        with _audit_thread_lock(log_path):
            self._store.ensure_safe_dir(log_path.parent)
            if log_path.is_symlink():
                raise EvidenceSecurityError(f"Audit log path is a symlink: {log_path}")

            try:
                if os.name == "posix" and hasattr(os, "O_DIRECTORY"):
                    dir_fd = os.open(
                        str(log_path.parent),
                        os.O_RDONLY | os.O_DIRECTORY | getattr(os, "O_NOFOLLOW", 0),
                    )
                    try:
                        fd = os.open(log_path.name, flags, 0o600, dir_fd=dir_fd)
                    finally:
                        os.close(dir_fd)
                else:
                    fd = os.open(str(log_path), flags, 0o600)
            except OSError as exc:
                if exc.errno == errno.ELOOP:
                    raise EvidenceSecurityError(
                        f"Symlink rejected when opening audit log: {log_path}"
                    ) from exc
                raise EvidenceStorageError(f"Failed to open audit log {log_path}: {exc}") from exc

            locked = False
            primary_exc: BaseException | None = None
            try:
                if fcntl is not None:
                    try:
                        fcntl.flock(fd, fcntl.LOCK_EX)
                        locked = True
                    except OSError as lock_exc:
                        primary_exc = EvidenceStorageError(
                            f"Failed to acquire audit log lock {log_path}: {lock_exc}"
                        )
                        raise primary_exc from lock_exc

                try:
                    seq, prev_hash = _read_last_chain_state(fd)
                except (ValueError, OSError) as chain_exc:
                    primary_exc = EvidenceStorageError(
                        f"Failed to read audit log chain state {log_path}: {chain_exc}"
                    )
                    raise primary_exc from chain_exc

                chained_event = event.model_copy(
                    update={"sequence": seq, "previous_hash": prev_hash}
                )
                entry_hash = compute_audit_entry_hash(chained_event)
                event = chained_event.model_copy(update={"entry_hash": entry_hash})

                line_bytes = (
                    json.dumps(event.model_dump(mode="json"), sort_keys=True, separators=(",", ":"))
                    + "\n"
                ).encode("utf-8")

                os.lseek(fd, 0, os.SEEK_END)
                view = memoryview(line_bytes)
                written = 0
                while written < len(line_bytes):
                    written += os.write(fd, view[written:])
                os.fsync(fd)
            except EvidenceStorageError:
                raise
            except OSError as exc:
                primary_exc = EvidenceStorageError(f"Failed to write audit log {log_path}: {exc}")
                raise primary_exc from exc
            finally:
                try:
                    if locked and fcntl is not None:
                        try:
                            fcntl.flock(fd, fcntl.LOCK_UN)
                        except OSError as unlock_exc:
                            if primary_exc is None:
                                raise EvidenceStorageError(
                                    f"Failed to release audit log lock {log_path}: {unlock_exc}"
                                ) from unlock_exc
                finally:
                    os.close(fd)
        return event

    def verify_audit_chain(
        self,
        investigation_id: UUID,
        *,
        checkpoint: dict[str, Any] | None = None,
        signature_keyring: PublicKeyRing | None = None,
    ) -> tuple[bool, list[str], int]:
        """Verify hash-chain integrity (sequence, links, hashes, duplicates, optional checkpoint).

        Note: A local hash chain without an externally stored or signed checkpoint can be
        rewritten by a privileged attacker with write access to the log file.
        """
        try:
            events = self.read_events(investigation_id)
        except (EvidenceSecurityError, EvidenceStorageError, OSError) as exc:
            return False, [f"AUDIT_LOG_UNREADABLE: {exc}"], 0

        if not events:
            if checkpoint is not None:
                return False, ["CHECKPOINT_EXPECTS_NON_EMPTY_LOG"], 0
            return True, [], 0

        reasons: list[str] = []
        seen_event_ids: set[UUID] = set()
        seen_sequences: set[int] = set()
        expected_seq = 1
        expected_prev = GENESIS_AUDIT_HASH

        for idx, ev in enumerate(events, start=1):
            if ev.event_id in seen_event_ids:
                reasons.append(f"DUPLICATE_EVENT_ID:line={idx}:{ev.event_id}")
            seen_event_ids.add(ev.event_id)

            if ev.investigation_id != investigation_id:
                reasons.append(f"CROSS_INVESTIGATION_EVENT:line={idx}:{ev.investigation_id}")

            if ev.sequence is None or ev.previous_hash is None or ev.entry_hash is None:
                reasons.append(f"MISSING_CHAIN_FIELDS:line={idx}")
                continue

            if ev.sequence in seen_sequences:
                reasons.append(f"DUPLICATE_SEQUENCE:line={idx}:seq={ev.sequence}")
            seen_sequences.add(ev.sequence)

            if ev.sequence != expected_seq:
                reasons.append(
                    f"SEQUENCE_GAP_OR_REORDER:line={idx}:expected={expected_seq}:actual={ev.sequence}"
                )
            if ev.previous_hash != expected_prev:
                reasons.append(f"BROKEN_PREVIOUS_HASH:line={idx}:seq={ev.sequence}")

            recomputed = compute_audit_entry_hash(ev)
            if recomputed != ev.entry_hash:
                reasons.append(f"ENTRY_HASH_MISMATCH:line={idx}:seq={ev.sequence}")

            expected_seq = ev.sequence + 1
            expected_prev = ev.entry_hash

        if checkpoint is not None:
            last_ev = events[-1]
            if checkpoint.get("investigation_id") != str(investigation_id):
                reasons.append("CHECKPOINT_INVESTIGATION_MISMATCH")
            if checkpoint.get("last_sequence") != last_ev.sequence:
                reasons.append("CHECKPOINT_SEQUENCE_MISMATCH")
            if checkpoint.get("head_hash") != last_ev.entry_hash:
                reasons.append("CHECKPOINT_HEAD_HASH_MISMATCH")
            if signature_keyring is not None:
                cp_payload = self._canonical_checkpoint_bytes(checkpoint)
                sig_status, sig_reason = signature_keyring.verify_signature(
                    cp_payload,
                    checkpoint.get("signature"),
                    key_id=checkpoint.get("key_id"),
                    algorithm=checkpoint.get("algorithm"),
                )
                if sig_status != SignatureVerificationStatus.VERIFIED:
                    reasons.append(f"CHECKPOINT_SIGNATURE_{sig_status.value}:{sig_reason or ''}")

        return len(reasons) == 0, reasons, len(events)

    @staticmethod
    def _canonical_checkpoint_bytes(checkpoint: dict[str, Any]) -> bytes:
        return json.dumps(
            {
                "investigation_id": checkpoint.get("investigation_id"),
                "last_sequence": checkpoint.get("last_sequence"),
                "head_hash": checkpoint.get("head_hash"),
                "signed_at": checkpoint.get("signed_at"),
                "algorithm": checkpoint.get("algorithm"),
                "key_id": checkpoint.get("key_id"),
            },
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")

    def verify_audit_checkpoint(
        self,
        investigation_id: UUID,
        checkpoint: dict[str, Any],
        *,
        signature_keyring: PublicKeyRing,
    ) -> tuple[bool, list[str]]:
        """Verify an externally anchored signed checkpoint against the current audit chain."""
        ok, reasons, _ = self.verify_audit_chain(
            investigation_id,
            checkpoint=checkpoint,
            signature_keyring=signature_keyring,
        )
        return ok, reasons

    def sign_audit_checkpoint(
        self,
        investigation_id: UUID,
        signature_provider: SignatureProvider,
    ) -> dict[str, Any]:
        """Sign the current hash-chain head for external tamper-evident anchoring."""
        ok, reasons, count = self.verify_audit_chain(investigation_id)
        if not ok or count == 0:
            raise EvidenceStorageError(
                f"Cannot sign checkpoint for invalid or empty audit chain: {reasons}"
            )
        events = self.read_events(investigation_id)
        head = events[-1]
        signed_at = utc_now().isoformat()
        algorithm = getattr(signature_provider, "algorithm", None)
        key_id = getattr(signature_provider, "key_id", None)
        cp_body = {
            "investigation_id": str(investigation_id),
            "last_sequence": head.sequence,
            "head_hash": head.entry_hash,
            "signed_at": signed_at,
            "algorithm": algorithm,
            "key_id": key_id,
        }
        cp_bytes = self._canonical_checkpoint_bytes(cp_body)
        signature = signature_provider.sign(cp_bytes)
        return {**cp_body, "signature": signature}

    def read_events(self, investigation_id: UUID) -> list[AuditEvent]:
        """Read recorded AuditEvents safely using symlink checks and O_NOFOLLOW."""
        rel_path = self._log_rel_path(investigation_id)
        try:
            raw_bytes = self._store.read_bytes_safe(rel_path, max_bytes=MAX_AUDIT_LOG_BYTES)
        except FileNotFoundError:
            return []
        except (EvidenceSizeError, OSError) as exc:
            raise EvidenceStorageError(f"Failed to read audit log {rel_path}: {exc}") from exc

        try:
            text = raw_bytes.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise EvidenceStorageError(f"Audit log {rel_path} contains invalid UTF-8: {exc}") from exc

        events: list[AuditEvent] = []
        for line_no, raw_line in enumerate(text.splitlines(), start=1):
            if not raw_line.strip():
                continue
            try:
                events.append(AuditEvent.model_validate_json(raw_line))
            except (ValidationError, ValueError) as exc:
                raise EvidenceStorageError(
                    f"Malformed audit log entry at line {line_no} in {rel_path}: {exc}"
                ) from exc
        return events


def compute_manifest_sha256(
    entries: list[EvidenceRecord],
    *,
    manifest_id: UUID | None = None,
    investigation_id: UUID | None = None,
    created_at: datetime | None = None,
    entry_count: int | None = None,
    hash_scope: str = "entries_v1",
) -> str:
    """Compute deterministic SHA-256 over manifest canonical payload.

    When manifest_id, investigation_id, created_at, and entry_count are provided
    with hash_scope="manifest_v2", the digest covers immutable top-level manifest
    metadata plus canonical sorted entries (excluding manifest_sha256, signature,
    and signature_status to avoid recursive hashing).
    """
    sorted_entries = sorted(entries, key=lambda r: (str(r.evidence_id), r.storage_path))
    serialized_entries = [entry.model_dump(mode="json") for entry in sorted_entries]

    if hash_scope == "manifest_v2":
        if (
            manifest_id is None
            or investigation_id is None
            or created_at is None
            or entry_count is None
        ):
            raise ValueError(
                "manifest_v2 hashing requires manifest_id, investigation_id, created_at, and entry_count."
            )
        payload_obj: Any = {
            "hash_scope": "manifest_v2",
            "manifest_id": str(manifest_id),
            "investigation_id": str(investigation_id),
            "created_at": created_at.astimezone(timezone.utc).isoformat(),
            "entry_count": entry_count,
            "entries": serialized_entries,
        }
    else:
        payload_obj = serialized_entries

    canonical_payload = json.dumps(
        payload_obj,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return hashlib.sha256(canonical_payload).hexdigest()


def build_manifest(
    store: EvidenceStore,
    investigation_id: UUID,
    records: list[EvidenceRecord],
    *,
    audit_logger: AuditLogger | None = None,
    signature_provider: SignatureProvider | None = None,
) -> tuple[EvidenceManifest, str]:
    """Generate, hash (manifest_v2), and write an immutable EvidenceManifest JSON file."""
    seen_ids: set[UUID] = set()
    for rec in records:
        if rec.investigation_id != investigation_id:
            raise EvidenceSecurityError(
                f"Record {rec.evidence_id} belongs to {rec.investigation_id}, not {investigation_id}."
            )
        if rec.evidence_id in seen_ids:
            raise EvidenceSecurityError(f"Duplicate evidence_id in manifest: {rec.evidence_id}")
        seen_ids.add(rec.evidence_id)

    sorted_entries = sorted(records, key=lambda r: (str(r.evidence_id), r.storage_path))
    manifest_id = uuid4()
    created_at = utc_now()
    entry_count = len(sorted_entries)
    manifest_sha256 = compute_manifest_sha256(
        sorted_entries,
        manifest_id=manifest_id,
        investigation_id=investigation_id,
        created_at=created_at,
        entry_count=entry_count,
        hash_scope="manifest_v2",
    )

    manifest = EvidenceManifest(
        manifest_id=manifest_id,
        investigation_id=investigation_id,
        created_at=created_at,
        entry_count=entry_count,
        entries=sorted_entries,
        hash_scope="manifest_v2",
        manifest_sha256=manifest_sha256,
        signature_status="NOT_CONFIGURED",
        signature=None,
    )

    if signature_provider is not None:
        alg = getattr(signature_provider, "algorithm", None)
        key_id = getattr(signature_provider, "key_id", None)
        key_ver = getattr(signature_provider, "key_version", None)
        fp = getattr(signature_provider, "public_key_fingerprint", None)
        if alg and key_id:
            staged = manifest.model_copy(
                update={
                    "signature_algorithm": alg,
                    "signature_key_id": key_id,
                    "signature_key_version": key_ver,
                    "public_key_fingerprint": fp,
                }
            )
            sig = signature_provider.sign(_canonical_manifest_signing_bytes(staged))
            manifest = staged.model_copy(update={"signature_status": "SIGNED", "signature": sig})
        else:
            sig = signature_provider.sign(manifest_sha256.encode("utf-8"))
            manifest = manifest.model_copy(update={"signature_status": "SIGNED", "signature": sig})

    inv_dir = store.safe_investigation_dir(investigation_id)
    manifest_path = inv_dir / "manifests" / f"manifest_{manifest_id}.json"
    serialized = json.dumps(manifest.model_dump(mode="json"), indent=2, sort_keys=True).encode("utf-8")
    store.write_bytes_exclusive(manifest_path, serialized)
    rel_path = manifest_path.resolve().relative_to(store.root.resolve()).as_posix()

    if audit_logger is not None:
        audit_logger.record_event(
            investigation_id=investigation_id,
            action=AuditAction.MANIFEST_CREATED,
            details={
                "manifest_id": str(manifest_id),
                "entry_count": entry_count,
                "hash_scope": "manifest_v2",
                "manifest_sha256": manifest_sha256,
                "storage_path": rel_path,
            },
        )

    return manifest, rel_path


def verify_manifest(
    store: EvidenceStore,
    manifest: EvidenceManifest,
    *,
    verify_artifacts: bool = True,
    allow_legacy_entries_v1: bool = False,
    signature_keyring: PublicKeyRing | None = None,
    require_signature: bool = False,
    audit_logger: AuditLogger | None = None,
) -> tuple[bool, list[str], list[VerificationReport]]:
    """Verify manifest structural consistency, SHA-256 digest, optional signature, and artifacts.

    Legacy manifests with hash_scope="entries_v1" are rejected by default to prevent
    silent downgrade attacks; set allow_legacy_entries_v1=True explicitly to verify them.
    """
    reasons: list[str] = []
    reports: list[VerificationReport] = []

    if manifest.entry_count != len(manifest.entries):
        reasons.append(
            f"ENTRY_COUNT_MISMATCH: entry_count={manifest.entry_count}, actual={len(manifest.entries)}"
        )

    seen_ids: set[UUID] = set()
    for entry in manifest.entries:
        if entry.investigation_id != manifest.investigation_id:
            reasons.append(
                f"CROSS_INVESTIGATION_ENTRY: {entry.evidence_id} belongs to {entry.investigation_id}"
            )
        if entry.evidence_id in seen_ids:
            reasons.append(f"DUPLICATE_EVIDENCE_ID: {entry.evidence_id}")
        seen_ids.add(entry.evidence_id)

    expected_order = sorted(manifest.entries, key=lambda r: (str(r.evidence_id), r.storage_path))
    if [e.evidence_id for e in manifest.entries] != [e.evidence_id for e in expected_order]:
        reasons.append("NON_CANONICAL_ENTRY_ORDER")

    if manifest.hash_scope == "manifest_v2":
        recomputed = compute_manifest_sha256(
            manifest.entries,
            manifest_id=manifest.manifest_id,
            investigation_id=manifest.investigation_id,
            created_at=manifest.created_at,
            entry_count=manifest.entry_count,
            hash_scope="manifest_v2",
        )
        if recomputed != manifest.manifest_sha256:
            reasons.append(
                f"MANIFEST_SHA256_MISMATCH: expected={manifest.manifest_sha256}, actual={recomputed}"
            )
    elif allow_legacy_entries_v1:
        recomputed = compute_manifest_sha256(manifest.entries, hash_scope="entries_v1")
        if recomputed != manifest.manifest_sha256:
            reasons.append(
                f"MANIFEST_SHA256_MISMATCH: expected={manifest.manifest_sha256}, actual={recomputed}"
            )
    else:
        reasons.append(
            "LEGACY_MANIFEST_HASH_SCOPE_UNSUPPORTED: entries_v1 manifest requires allow_legacy_entries_v1=True"
        )

    if signature_keyring is not None:
        if manifest.signature_status == "SIGNED" or manifest.signature or require_signature:
            payload_bytes = (
                _canonical_manifest_signing_bytes(manifest)
                if manifest.signature_algorithm and manifest.signature_key_id
                else manifest.manifest_sha256.encode("utf-8")
            )
            sig_status, sig_reason = signature_keyring.verify_signature(
                payload_bytes,
                manifest.signature,
                key_id=manifest.signature_key_id,
                algorithm=manifest.signature_algorithm,
                signature_status=manifest.signature_status,
            )
            if sig_status != SignatureVerificationStatus.VERIFIED:
                reasons.append(f"SIGNATURE_{sig_status.value}:{sig_reason or 'FAILED'}")
    elif require_signature:
        if manifest.signature_status == "SIGNED" and manifest.signature:
            reasons.append("SIGNATURE_NOT_CONFIGURED:KEYRING_NOT_PROVIDED")
        else:
            reasons.append("SIGNATURE_NOT_SIGNED:REQUIRED_SIGNATURE_MISSING")
    elif manifest.signature_status == "SIGNED":
        if not manifest.signature:
            reasons.append("SIGNATURE_NOT_SIGNED:SIGNED_STATUS_WITH_EMPTY_SIGNATURE")

    if verify_artifacts:
        for entry in expected_order:
            rep = verify_evidence_record(store, entry, audit_logger=audit_logger)
            reports.append(rep)
            if rep.status != VerificationStatus.VERIFIED:
                reasons.append(
                    f"ARTIFACT_{rep.status.value}:{entry.evidence_id}:{rep.reason or 'UNKNOWN'}"
                )

    return len(reasons) == 0, reasons, reports
