"""Tests for Ed25519 signing, key rotation, manifest verification, and hash-chained audit logs."""

from __future__ import annotations

import base64
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from uuid import uuid4

import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives import serialization

from backend.evidence import (
    ArtifactType,
    AuditAction,
    AuditLogger,
    Ed25519SignatureProvider,
    EvidenceManifest,
    EvidenceProvenance,
    EvidenceStore,
    PublicKeyRing,
    SignatureVerificationStatus,
    SigningError,
    build_manifest,
    generate_ed25519_keypair,
    load_private_key_pem,
    save_private_key_pem,
    verify_manifest,
)


def _prov() -> EvidenceProvenance:
    return EvidenceProvenance(collection_method="unit_test", source_url="https://example.test/")


def test_private_key_save_load_passphrase_and_repo_refusal(tmp_path: Path) -> None:
    priv, pub_pem, fp = generate_ed25519_keypair()
    assert len(fp) == 64

    # Refuse writing inside a directory tree containing .git
    fake_repo = tmp_path / "repo"
    (fake_repo / ".git").mkdir(parents=True)
    with pytest.raises(SigningError, match="source-controlled"):
        save_private_key_pem(priv, fake_repo / "priv.pem")

    # Save encrypted outside repo & reload
    key_path = tmp_path / "keys" / "signer_v1.pem"
    save_private_key_pem(priv, key_path, passphrase=b"s3cr3t-pass!")
    with pytest.raises(SigningError):
        load_private_key_pem(key_path, passphrase=b"wrong-pass")
    reloaded = load_private_key_pem(key_path, passphrase=b"s3cr3t-pass!")
    provider = Ed25519SignatureProvider(reloaded, key_id="key-v1", key_version="1")
    assert provider.public_key_fingerprint == fp
    assert provider.public_key_pem == pub_pem

    # Reject non-Ed25519 (RSA) key
    rsa_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    rsa_path = tmp_path / "keys" / "rsa.pem"
    rsa_path.parent.mkdir(parents=True, exist_ok=True)
    rsa_path.write_bytes(
        rsa_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    with pytest.raises(SigningError, match="expected Ed25519"):
        load_private_key_pem(rsa_path)


def test_manifest_ed25519_signing_verification_matrix_and_key_rotation(tmp_path: Path) -> None:
    store = EvidenceStore(evidence_root=tmp_path / "evidence")
    inv_id = uuid4()
    rec = store.store_bytes(
        investigation_id=inv_id,
        artifact_type=ArtifactType.HTML_SNAPSHOT,
        content=b"<html>signed</html>",
        extension="html",
        mime_type="text/html",
        provenance=_prov(),
    )

    priv1, pub1_pem, _ = generate_ed25519_keypair()
    priv2, pub2_pem, _ = generate_ed25519_keypair()
    signer1 = Ed25519SignatureProvider(priv1, key_id="k1", key_version="1")
    signer2 = Ed25519SignatureProvider(priv2, key_id="k2", key_version="2")

    ring = PublicKeyRing()
    ring.register_public_key_pem("k1", pub1_pem)

    # 1. Valid signature + reload from disk (simulates restart)
    manifest, rel = build_manifest(store, inv_id, [rec], signature_provider=signer1)
    loaded = EvidenceManifest.model_validate_json(
        store.resolve_artifact_path(rel).read_text(encoding="utf-8")
    )
    ok, reasons, _ = verify_manifest(store, loaded, signature_keyring=ring, require_signature=True)
    assert ok is True and reasons == []

    # 2. Modified manifest fails signature & digest
    tampered_m = loaded.model_copy(update={"manifest_id": uuid4()})
    ok_tm, reasons_tm, _ = verify_manifest(store, tampered_m, signature_keyring=ring)
    assert ok_tm is False
    assert any("SIGNATURE_INVALID" in r for r in reasons_tm)

    # 3. Modified evidence digest on disk fails artifact verification
    store.resolve_artifact_path(rec.storage_path).write_bytes(b"<html>evil</html>")
    ok_disk, reasons_disk, _ = verify_manifest(store, loaded, signature_keyring=ring)
    assert ok_disk is False
    assert any("ARTIFACT_CORRUPTED" in r for r in reasons_disk)
    store.resolve_artifact_path(rec.storage_path).write_bytes(b"<html>signed</html>")

    # 4. Incorrect public key
    wrong_ring = PublicKeyRing()
    wrong_ring.register_public_key_pem("k1", pub2_pem)
    ok_wk, reasons_wk, _ = verify_manifest(store, loaded, signature_keyring=wrong_ring)
    assert ok_wk is False and any("SIGNATURE_INVALID" in r for r in reasons_wk)

    # 5. Missing signature (unsigned flipped to SIGNED / require_signature)
    unsigned_m, _ = build_manifest(store, inv_id, [rec])
    ok_us, reasons_us, _ = verify_manifest(
        store, unsigned_m, signature_keyring=ring, require_signature=True
    )
    assert ok_us is False and any("SIGNATURE_NOT_CONFIGURED" in r for r in reasons_us)
    flipped = unsigned_m.model_copy(update={"signature_status": "SIGNED", "signature": None})
    ok_fl, reasons_fl, _ = verify_manifest(store, flipped, signature_keyring=ring)
    assert ok_fl is False and any("SIGNATURE_NOT_SIGNED" in r for r in reasons_fl)

    # 6. Empty keyring -> NOT_CONFIGURED
    ok_ek, reasons_ek, _ = verify_manifest(store, loaded, signature_keyring=PublicKeyRing())
    assert ok_ek is False and any("SIGNATURE_NOT_CONFIGURED" in r for r in reasons_ek)

    # 7. Corrupted signature bytes
    bad_sig = base64.b64encode(b"x" * 64).decode("ascii")
    ok_cs, reasons_cs, _ = verify_manifest(
        store, loaded.model_copy(update={"signature": bad_sig}), signature_keyring=ring
    )
    assert ok_cs is False and any("SIGNATURE_INVALID" in r for r in reasons_cs)

    # 8. Unsupported algorithm
    ok_ua, reasons_ua, _ = verify_manifest(
        store, loaded.model_copy(update={"signature_algorithm": "RSA-SHA1"}), signature_keyring=ring
    )
    assert ok_ua is False and any("SIGNATURE_UNSUPPORTED" in r for r in reasons_ua)

    # 9. Key rotation: register k2 alongside k1; both old and new manifests verify!
    m2, _ = build_manifest(store, inv_id, [rec], signature_provider=signer2)
    ok_unk, reasons_unk, _ = verify_manifest(store, m2, signature_keyring=ring)
    assert ok_unk is False and any("SIGNATURE_UNKNOWN_KEY" in r for r in reasons_unk)
    ring.register_public_key_pem("k2", pub2_pem)
    assert verify_manifest(store, loaded, signature_keyring=ring)[0] is True
    assert verify_manifest(store, m2, signature_keyring=ring)[0] is True

    # 10. Direct forged status without keyring caught for empty signature
    assert verify_manifest(store, unsigned_m.model_copy(update={"signature_status": "SIGNED"}))[0] is False
    assert SignatureVerificationStatus.VERIFIED.value == "VERIFIED"


def test_audit_log_hash_chain_tamper_detection_checkpoint_and_concurrency(tmp_path: Path) -> None:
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
        list(pool.map(write_one, range(10)))

    ok, reasons, count = audit.verify_audit_chain(inv_id)
    assert ok is True and reasons == [] and count == 10

    # Sign & verify checkpoint
    priv, pub_pem, _ = generate_ed25519_keypair()
    signer = Ed25519SignatureProvider(priv, key_id="audit-k1")
    ring = PublicKeyRing()
    ring.register_public_key_pem("audit-k1", pub_pem)
    cp = audit.sign_audit_checkpoint(inv_id, signer)
    assert audit.verify_audit_chain(inv_id, checkpoint=cp, signature_keyring=ring)[0] is True
    assert audit.verify_audit_checkpoint(inv_id, cp, signature_keyring=ring) == (True, [])

    # Wrong keyring rejected by verify_audit_checkpoint
    wrong_ring = PublicKeyRing()
    _, other_pub, _ = generate_ed25519_keypair()
    wrong_ring.register_public_key_pem("audit-k1", other_pub)
    ok_wk, reasons_wk = audit.verify_audit_checkpoint(inv_id, cp, signature_keyring=wrong_ring)
    assert ok_wk is False and any("CHECKPOINT_SIGNATURE_INVALID" in r for r in reasons_wk)

    # Oversized private key PEM refused
    big_key = tmp_path / "oversized.pem"
    big_key.write_bytes(b"A" * 70_000)
    with pytest.raises(SigningError, match="exceeds max"):
        load_private_key_pem(big_key)

    # Tampered checkpoint rejected
    bad_cp = dict(cp, head_hash="f" * 64)
    ok_bcp, reasons_bcp, _ = audit.verify_audit_chain(inv_id, checkpoint=bad_cp, signature_keyring=ring)
    assert ok_bcp is False and any("CHECKPOINT" in r for r in reasons_bcp)

    log_path = audit._log_path(inv_id)
    orig_lines = log_path.read_text(encoding="utf-8").splitlines()

    # Delete middle line -> sequence gap + broken previous_hash
    log_path.write_text("\n".join([orig_lines[0], *orig_lines[2:]]) + "\n", encoding="utf-8")
    ok_del, reasons_del, _ = audit.verify_audit_chain(inv_id)
    assert ok_del is False and any("SEQUENCE_GAP_OR_REORDER" in r for r in reasons_del)

    # Reorder lines
    reordered = [orig_lines[1], orig_lines[0], *orig_lines[2:]]
    log_path.write_text("\n".join(reordered) + "\n", encoding="utf-8")
    ok_ro, reasons_ro, _ = audit.verify_audit_chain(inv_id)
    assert ok_ro is False and any("SEQUENCE_GAP_OR_REORDER" in r for r in reasons_ro)

    # Duplicate line
    log_path.write_text("\n".join([*orig_lines, orig_lines[-1]]) + "\n", encoding="utf-8")
    ok_dup, reasons_dup, _ = audit.verify_audit_chain(inv_id)
    assert ok_dup is False and any("DUPLICATE_EVENT_ID" in r for r in reasons_dup)

    # Tamper payload bytes inside line 0
    tampered = [orig_lines[0].replace('"idx":', '"idx":99'), *orig_lines[1:]]
    log_path.write_text("\n".join(tampered) + "\n", encoding="utf-8")
    ok_t, reasons_t, _ = audit.verify_audit_chain(inv_id)
    assert ok_t is False
