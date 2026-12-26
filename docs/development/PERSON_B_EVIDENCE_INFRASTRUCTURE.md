# Person B — Digital Evidence Infrastructure (Phase B2.1 + Hardening)

## 1. Architecture (`backend/evidence/`)

| Module | Responsibility |
| --- | --- |
| `models.py` | Pydantic v2 models (`EvidenceRecord`, `EvidenceManifest` with `hash_scope="manifest_v2"` & signature metadata, `VerificationReport`, `AuditEvent` with `sequence`/`previous_hash`/`entry_hash`, `EvidenceProvenance`, `ArtifactType`, `VerificationStatus`, `AuditAction`) |
| `store.py` | `EvidenceStore` — write-once (`O_CREAT \| O_EXCL`, `0o600` POSIX) local storage, UUIDv4 validation, path-traversal/UNC/drive/dangling-symlink protection, bounded `read_bytes_safe()` with `dir_fd` + `O_NOFOLLOW`, and exact-byte SHA-256 computation |
| `verifier.py` | `verify_and_read_evidence()` and `verify_evidence_record()` — single-read bounded `O_NOFOLLOW` SHA-256 verification (`VERIFIED`, `CORRUPTED`, `UNVERIFIED`) |
| `signing.py` | `Ed25519SignatureProvider`, `PublicKeyRing` (key rotation), `SignatureVerificationStatus` (`NOT_CONFIGURED`, `NOT_SIGNED`, `VERIFIED`, `INVALID`, `UNKNOWN_KEY`, `UNSUPPORTED`), `generate_ed25519_keypair()`, `save_private_key_pem()` (refuses `.git` trees, `0o600` POSIX, optional passphrase), `load_private_key_pem()` |
| `manifest.py` | `build_manifest()`, `verify_manifest()` (`manifest_v2` root-identity hash + optional keyring & `require_signature` verification), and `AuditLogger` (hash-chained JSONL, ref-counted per-path thread lock, POSIX `fcntl.flock(LOCK_EX)`, `verify_audit_chain()`, `sign_audit_checkpoint()`) |

## 2. Storage Layout

```text
evidence/
└── investigations/
    └── {investigation_id}/
        ├── page_content/       # html_snapshot, http_headers, redirect_chain
        ├── screenshots/        # screenshot
        ├── infrastructure/     # dns_record, whois_record (RDAP/ASN), tls_certificate
        ├── payment/            # payment_page_dom, payment_analysis_json (additive internal)
        ├── manifests/          # manifest_{manifest_id}.json
        └── audit/              # audit_log.jsonl (hash-chained)
```

## 3. Hashing vs. Digital Signatures vs. Legal Authority
- **SHA-256 digest:** Verifies bytes match a previously recorded hash; it is **not** a digital signature.
- **Ed25519 signature:** Binds canonical manifest bytes (`manifest_sha256`, `manifest_id`, `investigation_id`, `hash_scope`, key metadata) to possession of the signing private key.
- **Identity & admissibility:** A cryptographic signature does **not** by itself prove real-world signer identity, institutional authority, or legal admissibility without external key governance and chain-of-custody procedures.

## 4. Manifest v2 & Audit Chain Verification
- `manifest_v2` hashes `investigation_id`, `manifest_id`, `hash_scope`, and canonical sorted unique entries (preventing empty-manifest identity tampering, reordering, replacement, removal, and duplicate `evidence_id`s). Legacy manifests without `manifest_v2` fail closed rather than silently verifying.
- `verify_manifest(..., signature_keyring=ring, require_signature=True)` distinguishes `NOT_CONFIGURED`, `NOT_SIGNED`, `VERIFIED`, `INVALID`, `UNKNOWN_KEY`, and `UNSUPPORTED`, and rejects `signature_status="SIGNED"` with an empty signature even without a keyring.
- `AuditLogger` appends hash-chained entries (`GENESIS_AUDIT_HASH` -> `entry_hash = sha256(canonical_entry)`), detects truncation, missing sequence numbers, reordering, duplicates, broken `previous_hash`, and modified payloads via `verify_audit_chain()`, and supports `sign_audit_checkpoint(provider)`.
- **Honest local-attacker caveat:** A hash chain without an externally stored signed checkpoint can still be rewritten end-to-end by a privileged local attacker with write access to `audit_log.jsonl`.

## 5. Platform Limitations
- **POSIX (Linux/macOS):** `dir_fd`, `O_NOFOLLOW`, `0o700`/`0o600`, and `fcntl.flock(LOCK_EX)` protect file operations and cross-process JSONL appends.
- **Windows:** `dir_fd`, `O_NOFOLLOW`, and `fcntl.flock` are unavailable; only thread-level locking and pre-open `is_symlink()` checks apply locally. Verify POSIX behavior on Linux CI (`ubuntu-latest`).
