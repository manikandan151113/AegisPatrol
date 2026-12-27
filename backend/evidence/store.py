"""Write-once, path-traversal-safe digital evidence storage (Phase B2.1)."""

from __future__ import annotations

import errno
import hashlib
import os
import re
import stat
from pathlib import Path, PurePosixPath
from uuid import UUID, uuid4

from backend.evidence.models import (
    ArtifactType,
    EvidenceProvenance,
    EvidenceRecord,
    VerificationStatus,
    utc_now,
)

SAFE_EXT_RE = re.compile(r"^[a-z0-9]{1,10}$")
UNSAFE_FILENAME_RE = re.compile(r"(\.\.|[/\\:\x00])")

ARTIFACT_SUBDIRS: dict[ArtifactType, str] = {
    ArtifactType.SCREENSHOT: "screenshots",
    ArtifactType.HTML_SNAPSHOT: "page_content",
    ArtifactType.HTTP_HEADERS: "page_content",
    ArtifactType.REDIRECT_CHAIN: "page_content",
    ArtifactType.TLS_CERTIFICATE: "infrastructure",
    ArtifactType.DNS_RECORD: "infrastructure",
    ArtifactType.WHOIS_RECORD: "infrastructure",
    ArtifactType.PAYMENT_PAGE_DOM: "payment",
    ArtifactType.PAYMENT_ANALYSIS_JSON: "payment",
}


class EvidenceSecurityError(Exception):
    """Raised when an evidence path, ID, filename, or symlink violates security policy."""


class EvidenceConflictError(Exception):
    """Raised when attempting to overwrite an existing evidence artifact."""


class EvidenceSizeError(Exception):
    """Raised when an artifact exceeds the configured byte-size limit."""


class EvidenceStorageError(Exception):
    """Raised when an underlying filesystem write operation fails."""


def _validate_uuid(value: UUID | str, label: str) -> UUID:
    if isinstance(value, UUID):
        return value
    if not isinstance(value, str):
        raise EvidenceSecurityError(f"{label} must be a valid UUID.")
    try:
        return UUID(value)
    except ValueError as exc:
        raise EvidenceSecurityError(f"Invalid {label} UUID: {value!r}") from exc


def _assert_no_symlinks(path: Path, stop_at: Path) -> None:
    """Verify neither target nor any intermediate directory up to stop_at is a symlink.

    Checks is_symlink() unconditionally so dangling/broken symlinks are also rejected.
    """
    current = path
    while True:
        if current.is_symlink():
            raise EvidenceSecurityError(f"Symlink detected in evidence path: {current}")
        if current == stop_at:
            break
        parent = current.parent
        if parent == current:
            break
        current = parent


def _sanitize_original_filename(filename: str | None) -> str | None:
    """Validate optional original_filename metadata without ever using it as a disk path."""
    if filename is None:
        return None
    cleaned = filename.strip()
    if not cleaned:
        raise EvidenceSecurityError("original_filename cannot be blank.")
    if UNSAFE_FILENAME_RE.search(cleaned) or cleaned.startswith("\\\\"):
        raise EvidenceSecurityError(f"Unsafe original_filename rejected: {filename!r}")
    return cleaned


class EvidenceStore:
    """Write-once, path-isolated local filesystem store for evidence artifacts."""

    def __init__(
        self,
        evidence_root: Path = Path("evidence"),
        *,
        max_artifact_bytes: int = 10_000_000,
    ) -> None:
        if max_artifact_bytes <= 0:
            raise ValueError("max_artifact_bytes must be positive.")
        if evidence_root.is_symlink():
            raise EvidenceSecurityError("evidence_root cannot be a symlink.")
        self._root = evidence_root
        self._max_artifact_bytes = max_artifact_bytes

    @property
    def root(self) -> Path:
        return self._root

    @property
    def max_artifact_bytes(self) -> int:
        return self._max_artifact_bytes

    def safe_investigation_dir(self, investigation_id: UUID | str) -> Path:
        """Resolve evidence/investigations/{investigation_id} with traversal & symlink checks."""
        inv_uuid = _validate_uuid(investigation_id, "investigation_id")
        if self._root.is_symlink():
            raise EvidenceSecurityError("evidence_root cannot be a symlink.")

        _assert_no_symlinks(self._root / "investigations" / str(inv_uuid), self._root)

        root_resolved = self._root.resolve()
        inv_dir = root_resolved / "investigations" / str(inv_uuid)
        if root_resolved not in inv_dir.parents:
            raise EvidenceSecurityError("Resolved investigation directory escapes evidence root.")
        return inv_dir

    def _validate_relative_storage_parts(self, storage_path: str) -> PurePosixPath:
        if not isinstance(storage_path, str) or not storage_path.strip():
            raise EvidenceSecurityError("storage_path must be a non-empty string.")
        if "\x00" in storage_path or "\\" in storage_path or ":" in storage_path:
            raise EvidenceSecurityError(f"Unsafe storage_path rejected: {storage_path!r}")
        if storage_path.startswith("/") or storage_path.startswith("//"):
            raise EvidenceSecurityError(f"Absolute or UNC storage_path rejected: {storage_path!r}")

        posix = PurePosixPath(storage_path)
        if posix.is_absolute() or ".." in posix.parts or "." in posix.parts:
            raise EvidenceSecurityError(f"Traversal in storage_path rejected: {storage_path!r}")
        return posix

    def resolve_artifact_path(self, storage_path: str) -> Path:
        """Safely resolve a relative POSIX storage_path within evidence_root."""
        posix = self._validate_relative_storage_parts(storage_path)
        if self._root.is_symlink():
            raise EvidenceSecurityError("evidence_root cannot be a symlink.")

        raw_candidate = self._root / Path(*posix.parts)
        # Check symlink status BEFORE resolve() so dangling symlinks fail as EvidenceSecurityError.
        _assert_no_symlinks(raw_candidate, self._root)

        root_resolved = self._root.resolve()
        candidate = raw_candidate.resolve()
        if root_resolved not in candidate.parents:
            raise EvidenceSecurityError("Resolved artifact path escapes evidence root.")
        return candidate

    def ensure_safe_dir(self, target_dir: Path) -> None:
        """Validate and create directory components from evidence_root downward without following symlinks."""
        if self._root.is_symlink():
            raise EvidenceSecurityError(f"evidence_root cannot be a symlink: {self._root}")

        root_resolved = self._root.resolve()
        try:
            rel = target_dir.relative_to(root_resolved)
            base = root_resolved
        except ValueError:
            try:
                rel = target_dir.relative_to(self._root)
                base = self._root
            except ValueError as exc:
                raise EvidenceSecurityError(
                    f"Target directory {target_dir} is outside evidence_root {self._root}."
                ) from exc

        current = base
        if current.is_symlink():
            raise EvidenceSecurityError(f"Symlink detected in evidence path: {current}")
        if not current.exists():
            current.mkdir(mode=0o700, exist_ok=True)
        if current.is_symlink():
            raise EvidenceSecurityError(f"Symlink detected in evidence path: {current}")

        for part in rel.parts:
            current = current / part
            if current.is_symlink():
                raise EvidenceSecurityError(f"Symlink detected in evidence path: {current}")
            if current.exists():
                if not current.is_dir():
                    raise EvidenceSecurityError(f"Expected directory, found non-directory: {current}")
            else:
                current.mkdir(mode=0o700, exist_ok=True)
                if current.is_symlink():
                    raise EvidenceSecurityError(f"Symlink detected in evidence path: {current}")

    def read_bytes_safe(
        self,
        storage_path: str,
        *,
        max_bytes: int | None = None,
    ) -> bytes:
        """Read an artifact in a single bounded open using dir_fd + O_NOFOLLOW on POSIX.

        Raises:
            EvidenceSecurityError: unsafe path, symlink, or non-regular file.
            FileNotFoundError: artifact does not exist.
            EvidenceSizeError: artifact exceeds max_bytes.
            OSError: other read errors.
        """
        posix = self._validate_relative_storage_parts(storage_path)
        limit = self._max_artifact_bytes if max_bytes is None else max_bytes
        if limit <= 0:
            raise ValueError("max_bytes must be positive.")

        # Validate root and path components without following symlinks.
        self.resolve_artifact_path(storage_path)

        flags = os.O_RDONLY
        if hasattr(os, "O_BINARY"):
            flags |= os.O_BINARY
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        if hasattr(os, "O_NONBLOCK"):
            flags |= os.O_NONBLOCK

        fd: int
        try:
            if os.name == "posix" and hasattr(os, "O_DIRECTORY"):
                dir_flags = os.O_RDONLY | os.O_DIRECTORY | getattr(os, "O_NOFOLLOW", 0)
                dir_fd = os.open(str(self._root.resolve()), dir_flags)
                try:
                    for part in posix.parts[:-1]:
                        next_fd = os.open(part, dir_flags, dir_fd=dir_fd)
                        os.close(dir_fd)
                        dir_fd = next_fd
                    fd = os.open(posix.parts[-1], flags, dir_fd=dir_fd)
                finally:
                    os.close(dir_fd)
            else:
                raw_path = self._root / Path(*posix.parts)
                fd = os.open(str(raw_path), flags)
        except OSError as exc:
            if exc.errno == errno.ELOOP:
                raise EvidenceSecurityError(f"Symlink rejected when opening artifact: {storage_path}") from exc
            if exc.errno == errno.ENOTDIR:
                raise EvidenceSecurityError(f"Non-directory/symlink in artifact path: {storage_path}") from exc
            raise

        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                raise EvidenceSecurityError(f"Artifact is not a regular file: {storage_path}")
            if st.st_size > limit:
                raise EvidenceSizeError(
                    f"Artifact size ({st.st_size} bytes) exceeds read limit ({limit} bytes)."
                )
            chunks: list[bytes] = []
            total = 0
            while True:
                chunk = os.read(fd, 65536)
                if not chunk:
                    break
                total += len(chunk)
                if total > limit:
                    raise EvidenceSizeError(
                        f"Artifact exceeded read limit ({limit} bytes) while reading."
                    )
                chunks.append(chunk)
            return b"".join(chunks)
        finally:
            os.close(fd)

    def _open_exclusive_fd(self, target_path: Path) -> int:
        """Open destination file exclusively (0o600 on POSIX), using dir_fd + O_NOFOLLOW when supported."""
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
        if hasattr(os, "O_BINARY"):
            flags |= os.O_BINARY
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW

        if os.name == "posix" and hasattr(os, "O_DIRECTORY"):
            dir_flags = os.O_RDONLY | os.O_DIRECTORY | getattr(os, "O_NOFOLLOW", 0)
            dir_fd = os.open(str(target_path.parent), dir_flags)
            try:
                return os.open(target_path.name, flags, 0o600, dir_fd=dir_fd)
            finally:
                os.close(dir_fd)

        return os.open(str(target_path), flags, 0o600)

    def _cleanup_failed_write(self, target_path: Path, expected_stat: os.stat_result | None) -> None:
        """Best-effort cleanup of an incomplete artifact only if it matches our created inode."""
        if expected_stat is None:
            return
        try:
            current_stat = os.lstat(target_path)
            if stat.S_ISLNK(current_stat.st_mode):
                return
            if (current_stat.st_dev, current_stat.st_ino) == (
                expected_stat.st_dev,
                expected_stat.st_ino,
            ):
                target_path.unlink(missing_ok=True)
        except OSError:
            pass

    def write_bytes_exclusive(self, target_path: Path, content: bytes) -> None:
        """Atomically create and write bytes without overwriting any existing file."""
        if len(content) > self._max_artifact_bytes:
            raise EvidenceSizeError(
                f"Artifact size ({len(content)} bytes) exceeds limit ({self._max_artifact_bytes} bytes)."
            )

        self.ensure_safe_dir(target_path.parent)

        if target_path.is_symlink():
            raise EvidenceSecurityError(f"Target path is a symlink: {target_path}")
        if target_path.exists():
            raise EvidenceConflictError(f"Evidence artifact already exists: {target_path}")

        try:
            fd = self._open_exclusive_fd(target_path)
        except FileExistsError as exc:
            raise EvidenceConflictError(
                f"Evidence artifact already exists (race prevented): {target_path}"
            ) from exc
        except OSError as exc:
            raise EvidenceStorageError(f"Failed to create evidence file {target_path}: {exc}") from exc

        created_stat: os.stat_result | None = None
        write_failed = False
        try:
            created_stat = os.fstat(fd)
            view = memoryview(content)
            written = 0
            while written < len(content):
                written += os.write(fd, view[written:])
            os.fsync(fd)
        except OSError as exc:
            write_failed = True
            raise EvidenceStorageError(f"Failed to write evidence file {target_path}: {exc}") from exc
        finally:
            os.close(fd)
            if write_failed:
                self._cleanup_failed_write(target_path, created_stat)

    def store_bytes(
        self,
        *,
        investigation_id: UUID | str,
        artifact_type: ArtifactType,
        content: bytes,
        extension: str,
        mime_type: str,
        provenance: EvidenceProvenance,
        evidence_id: UUID | str | None = None,
        original_filename: str | None = None,
    ) -> EvidenceRecord:
        """Store raw bytes write-once and return a SHA-256-verified EvidenceRecord."""
        inv_uuid = _validate_uuid(investigation_id, "investigation_id")
        ev_uuid = _validate_uuid(evidence_id, "evidence_id") if evidence_id is not None else uuid4()

        clean_ext = extension.lower().lstrip(".")
        if not SAFE_EXT_RE.match(clean_ext):
            raise EvidenceSecurityError(f"Unsafe file extension rejected: {extension!r}")

        safe_orig_name = _sanitize_original_filename(original_filename)
        subdir = ARTIFACT_SUBDIRS[artifact_type]
        inv_dir = self.safe_investigation_dir(inv_uuid)
        target_path = inv_dir / subdir / f"{ev_uuid}.{clean_ext}"

        self.write_bytes_exclusive(target_path, content)

        sha256_hex = hashlib.sha256(content).hexdigest()
        rel_path = target_path.resolve().relative_to(self._root.resolve()).as_posix()

        return EvidenceRecord(
            evidence_id=ev_uuid,
            investigation_id=inv_uuid,
            artifact_type=artifact_type,
            storage_path=rel_path,
            original_filename=safe_orig_name,
            mime_type=mime_type,
            byte_size=len(content),
            sha256_hash=sha256_hex,
            created_at=utc_now(),
            provenance=provenance,
            verification_status=VerificationStatus.VERIFIED,
        )
