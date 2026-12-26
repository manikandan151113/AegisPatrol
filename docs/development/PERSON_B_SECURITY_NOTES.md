# Person B — Security Notes, Residual Risks & Production Deployment Blocker (Phase B1)

## 1. Enforced Controls
1. **URL & Scheme Validation (`url_safety.py`):** Only `http://` and `https://` allowed; embedded credentials, control characters, and malformed ports rejected.
2. **SSRF & IP Filtering (`url_safety.py`):** Blocks `localhost`, `.internal`, `.local`, loopback (`127.0.0.0/8`, `::1`), RFC1918 private IPv4, IPv6 ULA (`fc00::/7`), link-local / cloud metadata (`169.254.169.254`, `169.254.0.0/16`, `fe80::/10`), IPv4-mapped IPv6 (`::ffff:127.0.0.1`), IPv6 transition/tunneling ranges (`64:ff9b::/96`, `64:ff9b:1::/48`, `2002::/16`, `2001::/32`), multicast, and reserved ranges.
3. **Redirect Validation (`url_safety.py`):** Pre-flight `httpx` check (`follow_redirects=False`) validates every redirect hop against SSRF rules, caps redirects (`<= 5`), and detects loops.
4. **Browser Restrictions (`browser.py`):**
   - `accept_downloads=False`, `service_workers="block"`, popups auto-closed.
   - WebSockets (`ws://`, `wss://`) and non-HTTP(S) subrequests aborted and surfaced in `InvestigationResult.blocked_subrequests` and `errors`.
   - Initial `http`/`https` subrequests validated via `validate_url_safety`; blocked attempts surfaced in `InvestigationResult.blocked_subrequests`.
   - Forms inspected structurally only — never filled or submitted; CAPTCHAs flagged as `CAPTCHA_GATED` / `NOT_ASSESSABLE` and never bypassed.
   - HTML snapshot size bounded by `max_html_bytes` (default 2 MB); oversized pages produce `HTML_SIZE_EXCEEDED` and `PARTIAL` / `NOT_ASSESSABLE`.
5. **Evidence Path Traversal Protection (`browser.py`):** `investigation_id` must be a valid `UUID` and resolved paths are verified to stay inside `evidence/`.

## 2. DNS Rebinding / TOCTOU & Subresource Redirect Limitations
- **DNS Rebinding / TOCTOU:** Both `httpx` pre-flight checks and Playwright's Chromium network stack perform their own DNS resolution at TCP connect time. **DNS pre-validation and Playwright route interception alone do NOT provide complete SSRF protection against DNS rebinding.**
- **Subresource Redirects:** Playwright's `page.route()` does not reliably re-intercept server-side `30x` redirects on subresources (e.g., `<script>` or `<iframe>` returning `302 -> 169.254.169.254`).

## 3. Egress Isolation Evaluation (Production Deployment Blocker)
- **Evaluation:** Implementing a full OS-level firewall or hardened egress HTTP/CONNECT proxy inside a single developer workstation phase is outside Phase B1's portable Python scope.
- **Production Deployment Blocker:** **Do not deploy AegisPatrol against untrusted external targets in production** until outbound traffic from the investigation worker/browser is routed through a dedicated, SSRF-enforcing egress proxy (or container/OS network policy) that blocks all private, loopback, link-local, and metadata IP ranges at the socket/IP layer after DNS resolution.
