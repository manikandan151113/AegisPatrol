"""AegisPatrol Person B — Digital Evidence Infrastructure (Phase B2.1)."""

from backend.evidence.manifest import (
    AuditLogger,
    SignatureProvider,
    build_manifest,
    verify_manifest,
)
from backend.evidence.models import (
    ArtifactType,
    AuditAction,
    AuditEvent,
    EvidenceManifest,
    EvidenceProvenance,
    EvidenceRecord,
    VerificationReport,
    VerificationStatus,
)
from backend.evidence.signing import (
    SUPPORTED_SIGNATURE_ALGORITHM,
    Ed25519SignatureProvider,
    PublicKeyRing,
    SignatureVerificationStatus,
    SigningError,
    compute_public_key_fingerprint,
    export_public_key_pem,
    generate_ed25519_keypair,
    load_private_key_pem,
    save_private_key_pem,
)
from backend.evidence.store import (
    EvidenceConflictError,
    EvidenceSecurityError,
    EvidenceSizeError,
    EvidenceStorageError,
    EvidenceStore,
)
from backend.evidence.verifier import verify_and_read_evidence, verify_evidence_record

__all__ = [
    "ArtifactType",
    "AuditAction",
    "AuditEvent",
    "AuditLogger",
    "Ed25519SignatureProvider",
    "EvidenceConflictError",
    "EvidenceManifest",
    "EvidenceProvenance",
    "EvidenceRecord",
    "EvidenceSecurityError",
    "EvidenceSizeError",
    "EvidenceStorageError",
    "EvidenceStore",
    "PublicKeyRing",
    "SUPPORTED_SIGNATURE_ALGORITHM",
    "SignatureProvider",
    "SignatureVerificationStatus",
    "SigningError",
    "VerificationReport",
    "VerificationStatus",
    "build_manifest",
    "compute_public_key_fingerprint",
    "export_public_key_pem",
    "generate_ed25519_keypair",
    "load_private_key_pem",
    "save_private_key_pem",
    "verify_and_read_evidence",
    "verify_evidence_record",
    "verify_manifest",
]
