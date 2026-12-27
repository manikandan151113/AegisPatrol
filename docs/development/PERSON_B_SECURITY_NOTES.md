# Person B — Security Notes, Residual Risks & Production Deployment Controls

## 1. Enforced Controls
1. **URL & Scheme Validation (`backend/investigation/url_safety.py`):** Only `http://` and `https://` allowed; embedded credentials, control characters, malformed ports, and malformed bracketed IPv6 literals (`http://[::1]./`, `http://[gggg::1]/`) raise structured `UrlSafetyError`.
2. **SSRF & IP Filtering (`url_safety.py`):** Blocks `localhost`, `.internal`, `.local` (including trailing-dot and Unicode dot variants normalized via IDNA/UTS-46 before checks), loopback (`127.0.0.0/8`, `::1`), RFC1918 private IPv4, IPv6 ULA (`fc00::/7`), link-local / cloud metadata (`169.254.169.254`, `169.254.0.0/16`, `fe80::/10`), IPv4-mapped IPv6 (`::ffff:127.0.0.1`), transition/tunneling ranges (`64:ff9b::/96`, `64:ff9b:1::/48`, `2002::/16`, `2001::/32`), multicast, CGNAT (`100.64.0.0/10`), documentation (`2001:db8::/32`), and reserved ranges. Default allowed destination ports: `{80, 443}`.
3. **Bounded DNS Resolution (`BoundedDnsResolver` in `url_safety.py`):** Semaphore-bounded thread pool with per-lookup timeouts (`DNS_TIMEOUT`) and admission saturation (`DNS_BUSY`), preventing unbounded OS resolver thread accumulation on hung lookups.
4. **Pinned-IP Local Egress Proxy (`backend/investigation/egress_proxy.py`):**
   - Loopback-only HTTP/HTTPS `CONNECT` proxy shared by HTTPX pre-flight checks, `RdapClient`, and Playwright Chromium.
   - Resolves DNS **once** at connect time via `BoundedDnsResolver`, rejects **mixed** public+private A/AAAA answers, and opens sockets directly to the **exact validated IP literal** (zero second DNS lookup) while preserving HTTP `Host` header and TLS SNI.
   - Enforces allowed destination ports (`PORT_BLOCKED`), passive HTTP methods (`GET`/`HEAD` only; `405 METHOD_BLOCKED` otherwise), `Connection: close`, header/response/tunnel byte limits (`413 RESPONSE_TOO_LARGE` when over cap), and explicit `X-Aegis-Proxy-Error` headers so callers never confuse proxy errors with reachable origin pages.
   - Chromium launches fail closed (`EGRESS_PROXY_UNAVAILABLE`) if the proxy fails to bind, and runs with `--proxy-bypass-list=<-loopback>` and `--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE 127.0.0.1`.
   - Server-side `30x` redirects on subresources (e.g., `<script src="/hop-to-metadata"> -> 169.254.169.254`) are blocked at connect time inside `LocalEgressProxy` and merged into `InvestigationResult.blocked_subrequests`.
5. **Redirect & Browser Hardening (`url_safety.py`, `browser.py`):**
   - Streaming pre-flight check (`client.stream("GET", ...)`, `follow_redirects=False`), `<= 5` redirects, loop detection, and malformed `Location` header mapping to `INVALID_REDIRECT`.
   - `accept_downloads=False`, `service_workers="block"`, popup auto-closure via tracked tasks, nested `try/finally` guaranteeing `browser.close()` even if `context.close()` raises, WebSocket/non-HTTP(S) abort, passive form inspection only, and CAPTCHA detection without bypass.
   - Response headers sanitized before artifact persistence (`set-cookie`, `cookie`, `authorization`, `proxy-authorization`, `x-api-key` redacted).
6. **Evidence, Manifest, Signing & Audit Controls (`backend/evidence/`):**
   - Write-once `O_CREAT | O_EXCL` storage, UUIDv4 validation, path-traversal/dangling-symlink rejection, POSIX `dir_fd` + `O_NOFOLLOW` + `0o600`/`0o700`, single-read `verify_and_read_evidence()`.
   - `manifest_v2` canonical hashing binds `manifest_id`, `investigation_id`, `hash_scope`, and sorted unique entries.
   - Optional Ed25519 digital signatures (`backend/evidence/signing.py`) with key-rotation-aware `PublicKeyRing`, explicit verification statuses (`NOT_CONFIGURED`, `NOT_SIGNED`, `VERIFIED`, `INVALID`, `UNKNOWN_KEY`, `UNSUPPORTED`), and private-key write guard refusing `.git` trees.
   - Hash-chained JSONL audit log (`sequence`, `previous_hash`, `entry_hash`) with per-path ref-counted thread locks, POSIX `fcntl.flock(LOCK_EX)`, `verify_audit_chain()`, and `sign_audit_checkpoint()`.
7. **Cross-Investigation Provenance (`payment_flag_service.py`, `payment_flag_engine.py`):**
   - Rejects cross-investigation `payment_result`, `visual_result`, `qr_result`, `ocr_result`, and `VerificationReport` objects; forbids implicit trust when verification is absent.
   - Passes deeply immutable `MappingProxyType`/tuple/frozen evaluator snapshots; flags invalid/corrupted/unverified/duplicate evaluator references and prevents misleading `COMPLETED` status.
8. **Passive Infrastructure Intelligence (`infra_*.py`):**
   - DNS queries passive public records; rDNS rejects private/blocked IPs; RDAP routes through `LocalEgressProxy` and validates every redirect URL; TLS connects directly to the pinned validated IP literal with SNI.

## 2. Remaining Platform Limitations & Production Controls
- **OS/Container Network Boundary (Defense-in-Depth):** `LocalEgressProxy` closes application-level DNS rebinding (`F-01`) and subresource `30x` redirect (`F-04`) gaps for Python HTTPX and Chromium traffic configured through it. Production deployments against untrusted external targets **should additionally** enforce container/OS egress firewall rules (blocking RFC1918, loopback, link-local, and metadata CIDRs at the network namespace/firewall layer) in case of Chromium proxy-bypass bugs or third-party subprocesses.
- **Windows Filesystem & Locking Limitations:** Windows `os.open()` lacks POSIX `dir_fd` and `O_NOFOLLOW`, and Windows lacks POSIX `fcntl.flock`; narrow local TOCTOU and cross-process JSONL locking guarantees apply natively on POSIX/Linux (verify via Linux CI).
- **Local Audit Log Authority:** Hash chaining detects accidental corruption, truncation, reordering, and naive edits, but a privileged local attacker with write access can rewrite the entire file **unless** signed checkpoints (`sign_audit_checkpoint()`) are stored externally in append-only/off-host storage.
- **Key Management:** Ed25519 private keys must be provisioned outside Git with OS access controls/passphrases and institutional backup/rotation procedures; a digital signature proves key possession, not legal identity or admissibility by itself.
- **Real OCR Binary:** `tesseract.exe` is not installed on this Windows host; real Tesseract execution remains environment-blocked until installed.
- **Live External Services:** Live DNS/RDAP/TLS against untrusted websites and GitHub Actions `ubuntu-latest` CI runs have not been executed locally.
