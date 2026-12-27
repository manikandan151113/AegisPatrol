# Person B — Known Limitations & External Dependencies

## 1. External Approvals (`BLOCKED_BY_APPROVAL`)
- **Official 16 Payment Red-Flag Specification:** `project-context/10_PAYMENT_RED_FLAGS.md` remains `TBD` (`TBD_PAY_01`–`TBD_PAY_04`). All 16 internal slots (`PAYMENT_SLOT_01`..`PAYMENT_SLOT_16`) default to `UNCONFIGURED` / `NOT_ASSESSABLE` with zero invented criteria, weights, or thresholds.
- **Shared Contract Updates:** Adding `PARTIAL` status, additive `ArtifactType.PAYMENT_ANALYSIS_JSON`, `manifest_v2`/Ed25519 metadata fields, and `UUID`-vs-`str` conventions require team PR approval across `05_API_CONTRACT.md` and `06_DATABASE_SCHEMA.md`.

## 2. External Environment & Runtime Dependencies (`BLOCKED_BY_EXTERNAL_DEPENDENCY`)
- **Real Tesseract OCR Execution:** `tesseract` is not installed on Windows or WSL2 Ubuntu (no silent install performed). Both `blank.png` smoke and rendered-text (`"AEGIS PAY DEMO UPI 1234"`) tests skip honestly locally after validating invalid-path failure handling. Actual OCR text accuracy remains unverified until `tesseract` runs locally or in GitHub Actions `backend-linux-checks`.
- **Local WSL2 Linux Chromium / Python 3.13:** WSL2 Ubuntu 26.04 provides Python `3.14.4` (no `3.13`, no `pip`/`ensurepip`) and lacks 4 Chromium shared libraries (`libnspr4.so`, `libnss3.so`, `libnssutil3.so`, `libasound.so.2`) requiring `sudo`. The authoritative CI setup (`pip` + `playwright install --with-deps chromium` on Python `3.13`) is configured in `.github/workflows/tests.yml` (`PENDING_VERIFICATION` until pushed).
- **OS/Container Egress Firewall:** `LocalEgressProxy` enforces application-layer DNS rebinding and subresource `30x` redirect blocking for routed HTTPX/Chromium traffic. Deployment templates under [docs/development/deployment/](file:///e:/tnp/docs/development/deployment/) are **not active** until deployed by an operator.
- **Audit Log & Key Custody:** Local hash-chained `audit_log.jsonl` detects corruption, truncation, reordering, duplicates, and naive edits, but cannot stop a privileged local administrator from rewriting the file without exporting `sign_audit_checkpoint()` output to external append-only/WORM storage. Ed25519 signatures prove key possession, not legal identity; production keys require KMS/HSM or offline custody outside Git.

## 3. Pending Live Verification (`PENDING_VERIFICATION`)
- **Live GitHub Actions CI:** `.github/workflows/tests.yml` passed PyYAML (`6.0.3`), `bash -n`, and inline Python `ast.parse`, but has not run on GitHub runners (no push authorized).
- **Full Person A Application Mounting:** Real ORM model verification, disposable SQLite sessions (`PRAGMA foreign_keys=ON`), and FastAPI `TestClient` mounting all passed (`14/14`), but mounting `build_investigation_router()` inside Person A's `backend/main.py` (and fixing Person A's `backend/database/_init_.py` typo) remains pending the shared integration PR.

## 4. Platform & Scope Constraints
- **Windows Symlinks & Locking:** Windows lacks POSIX `dir_fd`, `O_NOFOLLOW`, and `fcntl.flock`; 4 symlink tests skip with `WinError 1314` on unprivileged Windows (all 4 passed on WSL2 Ubuntu ext4).
- **Live External Infrastructure Lookups:** Passive DNS, RDAP, and TLS collectors are verified via synthetic/local fixtures and mock transports (no live scanning of suspicious targets).
