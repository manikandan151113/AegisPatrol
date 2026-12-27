---
name: security-testing
description: SSRF, DNS rebinding, redirect, parser, path-traversal, browser-safety, and evidence-integrity testing procedures using local controlled fixtures.
---

# Security Testing Skill

Use this skill when writing or running tests in `tests/security/` and `tests/unit/`.

## Golden Rule
**Never** conduct intrusive or live tests against external suspicious websites. Use local controlled mock HTTP/DNS fixtures only.

## Mandatory Security Test Matrix
1. **URL Parser & Scheme Edge Cases:** Reject `file://`, `ftp://`, `javascript:`, `data:`, embedded credentials (`user:pass@`), whitespace/control chars, and malformed URLs.
2. **Private & Reserved IP Blocking (IPv4 & IPv6):**
   - `localhost`, `127.0.0.1`, `127.0.0.2`, `0.0.0.0`
   - `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`
   - Link-local & cloud metadata (`169.254.169.254`, `fe80::1`)
   - IPv6 loopback (`::1`), IPv4-mapped IPv6 (`::ffff:127.0.0.1`), ULA (`fc00::/7`)
3. **DNS Resolution & Rebinding Edge Cases:**
   - DNS resolution failure (`NXDOMAIN` / timeout) -> clean blocked/failed state.
   - Mixed public + private DNS answers -> reject entire target.
   - Simulated DNS rebinding (public IP on first lookup, private IP on second) -> verify fail-closed / documented isolation boundary.
4. **Redirect Validation:**
   - Redirect from public mock target to `http://127.0.0.1/...` or `http://169.254.169.254/...` -> blocked immediately.
   - Multi-hop redirect chains (`<= MAX_REDIRECTS`) vs. exceeding `MAX_REDIRECTS` vs. redirect loops.
5. **Resource Exhaustion & Malformed Responses:**
   - Browser/HTTP timeout handling.
   - Oversized response truncation/rejection.
   - Missing `<title>`, invalid HTML, unavailable server.
6. **Evidence Integrity & Path Traversal:**
   - Reject `../` or non-UUID `investigation_id` / `evidence_id` paths.
   - Verify tampered artifact bytes trigger `CORRUPTED` status.
7. **Dependency & Static Checks:** Run `pip-audit` / `ruff` / `mypy` when installed and report exact results.
