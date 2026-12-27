"""Ed25519 cryptographic signing and verification for evidence manifests & audit checkpoints.

Important distinctions:
- A SHA-256 digest verifies content integrity against a previously recorded digest;
  it is NOT a digital signature.
- An Ed25519 digital signature proves possession of a private key over canonical
  signed bytes; it does NOT by itself establish real-world legal identity or
  institutional chain-of-custody authority without external key governance.
"""

from __future__ import annotations

import base64
import hashlib
import os
from enum import Enum
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

SUPPORTED_SIGNATURE_ALGORITHM = "Ed25519"
MAX_PRIVATE_KEY_BYTES = 65_536


class SigningError(Exception):
    """Structured error raised for invalid, missing, or unsafe signing keys."""


class SignatureVerificationStatus(str, Enum):
    """Explicit signature verification outcomes."""

    NOT_CONFIGURED = "NOT_CONFIGURED"
    NOT_SIGNED = "NOT_SIGNED"
    VERIFIED = "VERIFIED"
    INVALID = "INVALID"
    UNKNOWN_KEY = "UNKNOWN_KEY"
    UNSUPPORTED = "UNSUPPORTED"


def compute_public_key_fingerprint(public_key: Ed25519PublicKey) -> str:
    """Compute SHA-256 hex fingerprint over raw 32-byte Ed25519 public key material."""
    raw = public_key.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return hashlib.sha256(raw).hexdigest()


def export_public_key_pem(public_key: Ed25519PublicKey) -> bytes:
    """Export Ed25519 public key in standard SubjectPublicKeyInfo PEM format."""
    return public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )


def generate_ed25519_keypair() -> tuple[Ed25519PrivateKey, bytes, str]:
    """Generate a new Ed25519 keypair explicitly (never called automatically on startup).

    Returns (private_key, public_key_pem_bytes, public_key_sha256_fingerprint).
    """
    priv = Ed25519PrivateKey.generate()
    pub = priv.public_key()
    return priv, export_public_key_pem(pub), compute_public_key_fingerprint(pub)


def save_private_key_pem(
    private_key: Ed25519PrivateKey,
    target_path: Path,
    *,
    passphrase: bytes | None = None,
    allow_repo_dir: bool = False,
) -> None:
    """Persist an Ed25519 private key outside Git trees with 0o600 permissions on POSIX."""
    resolved = target_path.resolve(strict=False)
    if not allow_repo_dir:
        # Refuse writing inside any directory tree that looks like a Git working copy.
        for parent in (resolved.parent, *resolved.parent.parents):
            if (parent / ".git").exists():
                raise SigningError(
                    f"Refusing to write private key inside source-controlled repository: {parent}"
                )
    if resolved.exists():
        raise SigningError(f"Refusing to overwrite existing private key file: {resolved}")
    if target_path.is_symlink():
        raise SigningError(f"Refusing to write private key through symlink: {target_path}")

    encryption: serialization.KeySerializationEncryption
    if passphrase:
        encryption = serialization.BestAvailableEncryption(passphrase)
    else:
        encryption = serialization.NoEncryption()

    pem_bytes = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=encryption,
    )

    resolved.parent.mkdir(parents=True, exist_ok=True)
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    if hasattr(os, "O_BINARY"):
        flags |= os.O_BINARY
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    try:
        fd = os.open(str(resolved), flags, 0o600)
    except OSError as exc:
        raise SigningError(f"Failed to create private key file securely: {exc}") from exc
    try:
        view = memoryview(pem_bytes)
        written = 0
        while written < len(pem_bytes):
            written += os.write(fd, view[written:])
        os.fsync(fd)
    finally:
        os.close(fd)


def load_private_key_pem(
    path: Path,
    *,
    passphrase: bytes | None = None,
    max_bytes: int = MAX_PRIVATE_KEY_BYTES,
) -> Ed25519PrivateKey:
    """Load an Ed25519 private key from an explicit PEM path (never logs key material)."""
    if path.is_symlink() or not path.is_file():
        raise SigningError(f"Private key path missing or unsafe symlink: {path}")
    try:
        file_size = path.stat().st_size
        if file_size > max_bytes:
            raise SigningError(
                f"Private key file size ({file_size} bytes) exceeds max ({max_bytes} bytes)."
            )
        pem_bytes = path.read_bytes()
        if len(pem_bytes) > max_bytes:
            raise SigningError(
                f"Private key file size ({len(pem_bytes)} bytes) exceeds max ({max_bytes} bytes)."
            )
        key = serialization.load_pem_private_key(pem_bytes, password=passphrase)
    except SigningError:
        raise
    except (OSError, TypeError, ValueError) as exc:
        raise SigningError(f"Failed to load private key: {exc}") from exc
    if not isinstance(key, Ed25519PrivateKey):
        raise SigningError("Unsupported private key algorithm; expected Ed25519.")
    return key


class Ed25519SignatureProvider:
    """Production Ed25519 signer holding explicit key identity and version metadata."""

    def __init__(
        self,
        private_key: Ed25519PrivateKey,
        *,
        key_id: str,
        key_version: str = "1",
    ) -> None:
        if not key_id.strip():
            raise SigningError("key_id must be non-empty.")
        self._private_key = private_key
        self._public_key = private_key.public_key()
        self.key_id = key_id.strip()
        self.key_version = key_version.strip() or "1"
        self.algorithm = SUPPORTED_SIGNATURE_ALGORITHM
        self.public_key_fingerprint = compute_public_key_fingerprint(self._public_key)

    @classmethod
    def from_pem_file(
        cls,
        path: Path,
        *,
        key_id: str,
        key_version: str = "1",
        passphrase: bytes | None = None,
    ) -> Ed25519SignatureProvider:
        priv = load_private_key_pem(path, passphrase=passphrase)
        return cls(priv, key_id=key_id, key_version=key_version)

    @property
    def public_key_pem(self) -> bytes:
        return export_public_key_pem(self._public_key)

    def sign(self, payload: bytes) -> str:
        """Return base64-encoded Ed25519 signature over canonical bytes."""
        sig = self._private_key.sign(payload)
        return base64.b64encode(sig).decode("ascii")


class PublicKeyRing:
    """Key-rotation-aware Ed25519 public key verifier."""

    def __init__(self) -> None:
        self._keys: dict[str, Ed25519PublicKey] = {}

    def register_public_key(self, key_id: str, public_key: Ed25519PublicKey) -> str:
        if not key_id.strip():
            raise SigningError("key_id must be non-empty.")
        self._keys[key_id.strip()] = public_key
        return compute_public_key_fingerprint(public_key)

    def register_public_key_pem(self, key_id: str, pem_bytes: bytes) -> str:
        try:
            key = serialization.load_pem_public_key(pem_bytes)
        except (TypeError, ValueError) as exc:
            raise SigningError(f"Invalid public key PEM: {exc}") from exc
        if not isinstance(key, Ed25519PublicKey):
            raise SigningError("Unsupported public key algorithm; expected Ed25519.")
        return self.register_public_key(key_id, key)

    @property
    def key_ids(self) -> tuple[str, ...]:
        return tuple(sorted(self._keys.keys()))

    def verify_signature(
        self,
        payload: bytes,
        signature_b64: str | None,
        *,
        key_id: str | None,
        algorithm: str | None = SUPPORTED_SIGNATURE_ALGORITHM,
        signature_status: str | None = None,
    ) -> tuple[SignatureVerificationStatus, str | None]:
        """Verify base64 Ed25519 signature against keyring with explicit failure statuses."""
        if signature_status == "NOT_CONFIGURED" and not signature_b64:
            return SignatureVerificationStatus.NOT_CONFIGURED, "SIGNING_NOT_CONFIGURED"
        if not signature_b64:
            return SignatureVerificationStatus.NOT_SIGNED, "SIGNATURE_MISSING"
        if algorithm != SUPPORTED_SIGNATURE_ALGORITHM:
            return (
                SignatureVerificationStatus.UNSUPPORTED,
                f"UNSUPPORTED_ALGORITHM:{algorithm or 'none'}",
            )
        if not self._keys:
            return SignatureVerificationStatus.NOT_CONFIGURED, "KEYRING_EMPTY"
        if not key_id or key_id not in self._keys:
            return SignatureVerificationStatus.UNKNOWN_KEY, f"UNKNOWN_KEY_ID:{key_id or 'none'}"
        try:
            sig_bytes = base64.b64decode(signature_b64.encode("ascii"), validate=True)
        except Exception:
            return SignatureVerificationStatus.INVALID, "CORRUPTED_SIGNATURE_ENCODING"
        try:
            self._keys[key_id].verify(sig_bytes, payload)
        except InvalidSignature:
            return SignatureVerificationStatus.INVALID, "SIGNATURE_VERIFICATION_FAILED"
        return SignatureVerificationStatus.VERIFIED, None
