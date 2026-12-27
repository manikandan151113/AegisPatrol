# Person B — Deployment Security Configuration (Windows & Linux)

> **Important:** Configuration templates in this folder (`egress_firewall_linux.nft`, `egress_firewall_windows.ps1`) are **NOT active** by default. Firewall enforcement exists only after an operator deploys and tests them in the target runtime environment.

## 1. Defense-in-Depth Network Architecture
1. **Application Layer (Active in Code):**
   - `backend/investigation/egress_proxy.py` (`LocalEgressProxy`) binds strictly to `127.0.0.1:0` (ephemeral loopback port).
   - Shared across HTTPX pre-flight checks, `RdapClient`, and Playwright Chromium.
   - Enforces single DNS resolution via `BoundedDnsResolver`, rejects mixed public+private A/AAAA responses, pins outbound sockets to the exact validated IP literal (preserving `Host` and TLS SNI), restricts ports (`{80, 443}` default), allows only passive `GET`/`HEAD` (`405 METHOD_BLOCKED`), enforces `Connection: close`, caps response/tunnel bytes (`413 RESPONSE_TOO_LARGE`), and signals synthesized errors via `X-Aegis-Proxy-Error`.
   - Chromium launches with `--proxy-bypass-list=<-loopback>` and `--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE 127.0.0.1` and fails closed (`EGRESS_PROXY_UNAVAILABLE`) if the proxy cannot start or dies.
2. **OS / Container Layer (Operator Deployment Requirement):**
   - **Linux (Recommended):** Run the investigation worker under a dedicated unprivileged account (`aegis-worker`) or isolated container network namespace and load [egress_firewall_linux.nft](file:///e:/tnp/docs/development/deployment/egress_firewall_linux.nft). Note: replace `<APPROVED_DNS_IP>` with your recursive resolver IP so DNS queries are also scoped.
   - **Windows:** Review [egress_firewall_windows.ps1](file:///e:/tnp/docs/development/deployment/egress_firewall_windows.ps1) (dry-run by default). Apply only on a dedicated worker host, and account for Chromium child/helper binaries (`chrome.exe`, headless shell). Prefer Linux containers for strong multi-process isolation.

## 2. Proxy Lifecycle, Timeouts & Resource Limits
- **Startup failure:** Investigation aborts cleanly before browser launch (`EGRESS_PROXY_UNAVAILABLE`).
- **Shutdown / restart:** `LocalEgressProxy.close()` closes the listening socket, cancels and awaits all active client tasks, releases the owned `BoundedDnsResolver`, and clears the port. Re-starting binds a new ephemeral port cleanly.
- **Default resource caps:**
  - `connect_timeout = 10.0s`, `read_timeout = 30.0s`, `dns_timeout = 5.0s`
  - `max_response_bytes = 10_000_000`, `max_tunnel_bytes = 20_000_000`, `MAX_HEADER_BYTES = 65_536`
  - `max_dns_workers = 8`, `max_dns_in_flight = 16`
  - `RDAP max_response_bytes = 512_000`, bounded LRU+TTL cache (`256` entries, `3600s` TTL)
  - `Pipeline max_concurrent_investigations` enforced via `asyncio.Semaphore`

## 3. Key Governance & Audit Checkpoint Custody
- **Private key storage:** Generate Ed25519 keys explicitly with `generate_ed25519_keypair()`, save outside Git using `save_private_key_pem(..., passphrase=...)` (refuses `.git` ancestors, symlinks, overwrite; enforces `0o600` on POSIX), and load via explicit path (`load_private_key_pem()`, capped at `64 KB`).
- **Key rotation:** Register both old and new public keys in `PublicKeyRing` under distinct `key_id`s so archived manifests remain verifiable while new manifests use the rotated key.
- **Distinctions:**
  - *Local hash chain (`audit_log.jsonl`):* detects accidental corruption, truncation, reordering, duplicates, and naive edits — **cannot** stop a privileged host administrator from rewriting the entire file.
  - *Ed25519 digital signature:* binds canonical manifest/checkpoint bytes to private-key possession — **does not** prove legal identity or admissibility without external governance.
  - *Production requirement:* Export `AuditLogger.sign_audit_checkpoint()` output to an **externally protected append-only store** (e.g., WORM object storage, SIEM, or separate audit host) and manage signing keys via approved KMS/HSM/offline custody.

## 4. Tesseract OCR Installation Instructions (Manual Approval Required)
- **Windows:** Download an approved offline Tesseract OCR installer (e.g., UB Mannheim build) or install via `winget install UB-Mannheim.TesseractOCR` with operator approval; add its folder to `PATH` or set `TESSERACT_CMD` to the trusted executable path.
- **Ubuntu/Debian Linux:** `sudo apt-get update && sudo apt-get install -y tesseract-ocr`
- **Health check:** `python -c "from backend.investigation.ocr_extractor import detect_ocr_capability; print(detect_ocr_capability())"`
