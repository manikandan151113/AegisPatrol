"""Passive, SSRF-safe RDAP client for domain and IP/ASN registration metadata.

Features:
- Configurable RDAP providers with default rdap.org bootstrap (HTTPS only).
- Validates EVERY referral/redirect/provider URL via validate_url_safety() before fetching.
- Bounded TTL cache, simple rate limiting, bounded retries with limits, connect/read timeouts.
- Respects privacy redactions; never infers identity of anonymous registrants.
"""

from __future__ import annotations

import re
import asyncio
import threading
import time
from collections import OrderedDict
from typing import Any
from urllib.parse import quote

import httpx

from backend.investigation.egress_proxy import LocalEgressProxy
from backend.investigation.infra_models import AsnRecord, CollectorStatus, RdapRecord, utc_now
from backend.investigation.url_safety import (
    DEFAULT_SAFETY_POLICY,
    DnsResolver,
    NetworkSafetyPolicy,
    UrlSafetyError,
    default_dns_resolver,
    validate_url_safety,
)

DEFAULT_DOMAIN_RDAP_BASE = "https://rdap.org/domain/"
DEFAULT_IP_RDAP_BASE = "https://rdap.org/ip/"
MAX_RDAP_RESPONSE_BYTES = 512_000


class _BoundedTtlCache:
    """Simple thread-safe LRU + TTL cache for passive RDAP responses."""

    def __init__(self, *, max_entries: int = 256, ttl_seconds: float = 3600.0) -> None:
        self._max_entries = max(1, max_entries)
        self._ttl = max(1.0, ttl_seconds)
        self._data: OrderedDict[str, tuple[float, Any]] = OrderedDict()
        self._lock = threading.Lock()

    def get(self, key: str) -> Any | None:
        now = time.monotonic()
        with self._lock:
            item = self._data.get(key)
            if item is None:
                return None
            expires_at, value = item
            if now >= expires_at:
                del self._data[key]
                return None
            self._data.move_to_end(key)
            return value

    def set(self, key: str, value: Any) -> None:
        now = time.monotonic()
        with self._lock:
            self._data[key] = (now + self._ttl, value)
            self._data.move_to_end(key)
            while len(self._data) > self._max_entries:
                self._data.popitem(last=False)


class _SimpleRateLimiter:
    """Thread-safe minimum-interval rate limiter for external RDAP endpoints."""

    def __init__(self, min_interval_seconds: float = 0.2) -> None:
        self._min_interval = max(0.0, min_interval_seconds)
        self._last_call = 0.0
        self._lock = threading.Lock()

    async def wait_turn_async(self) -> None:
        if self._min_interval <= 0:
            return
        delay = 0.0
        with self._lock:
            now = time.monotonic()
            elapsed = now - self._last_call
            if elapsed < self._min_interval:
                delay = self._min_interval - elapsed
                self._last_call = now + delay
            else:
                self._last_call = now
        if delay > 0:
            await asyncio.sleep(delay)

    def wait_turn(self) -> None:
        if self._min_interval <= 0:
            return
        with self._lock:
            now = time.monotonic()
            elapsed = now - self._last_call
            if elapsed < self._min_interval:
                time.sleep(self._min_interval - elapsed)
            self._last_call = time.monotonic()


def _extract_vcard_fn(entity: dict[str, Any]) -> str | None:
    vcard = entity.get("vcardArray")
    if not isinstance(vcard, list) or len(vcard) < 2 or not isinstance(vcard[1], list):
        return None
    for entry in vcard[1]:
        if isinstance(entry, list) and len(entry) >= 4 and str(entry[0]).lower() == "fn":
            val = str(entry[3]).strip()
            if val and "redacted" not in val.lower():
                return val[:256]
    return None


def _abuse_contacts(entities: Any, depth: int = 0) -> list[str]:
    """Emails of entities whose published role is "abuse" (often nested under the registrar)."""
    found: list[str] = []
    for ent in entities if isinstance(entities, list) and depth < 3 else []:
        if not isinstance(ent, dict):
            continue
        vcard = ent.get("vcardArray")
        if "abuse" in {str(r).lower() for r in (ent.get("roles") or [])} and isinstance(vcard, list) and len(vcard) > 1:
            for entry in vcard[1] if isinstance(vcard[1], list) else []:
                if isinstance(entry, list) and len(entry) >= 4 and str(entry[0]).lower() == "email":
                    email = str(entry[3]).strip().lower()
                    if re.fullmatch(r"[\w.+\-]{1,64}@[\w\-]+(?:\.[\w\-]+)+", email) and email not in found:
                        found.append(email[:254])
        found.extend(e for e in _abuse_contacts(ent.get("entities"), depth + 1) if e not in found)
    return found[:5]


def _parse_rdap_domain(data: dict[str, Any], target: str, source_url: str) -> RdapRecord:
    events = data.get("events") if isinstance(data.get("events"), list) else []
    reg_at = exp_at = upd_at = None
    for ev in events:
        if not isinstance(ev, dict):
            continue
        action = str(ev.get("eventAction", "")).lower()
        date_val = str(ev.get("eventDate", "")).strip() or None
        if action == "registration":
            reg_at = date_val
        elif action == "expiration":
            exp_at = date_val
        elif action in ("last changed", "last update of rdap database"):
            upd_at = upd_at or date_val

    nameservers: list[str] = []
    for ns in data.get("nameservers") or []:
        if isinstance(ns, dict) and ns.get("ldhName"):
            nameservers.append(str(ns["ldhName"]).strip().lower()[:255])

    statuses = [str(s)[:64] for s in (data.get("status") or []) if s][:32]

    registrar = None
    registrant_summary = None
    for ent in data.get("entities") or []:
        if not isinstance(ent, dict):
            continue
        roles = {str(r).lower() for r in (ent.get("roles") or [])}
        if "registrar" in roles and registrar is None:
            registrar = _extract_vcard_fn(ent)
        if "registrant" in roles and registrant_summary is None:
            remarks_text = " ".join(
                str(rm.get("title", "")) + " " + " ".join(str(x) for x in (rm.get("description") or []))
                for rm in (ent.get("remarks") or [])
                if isinstance(rm, dict)
            ).lower()
            if "redacted" in remarks_text:
                registrant_summary = None
            else:
                registrant_summary = _extract_vcard_fn(ent)

    port43 = str(data.get("port43", "")).strip()[:128] or None
    return RdapRecord(
        target=target,
        target_type="domain",
        registrar=registrar,
        registered_at=reg_at,
        expires_at=exp_at,
        updated_at=upd_at,
        nameservers=nameservers[:32],
        statuses=statuses,
        registrant_summary=registrant_summary,
        abuse_contacts=_abuse_contacts(data.get("entities")),
        registry=port43,
        rdap_source_url=source_url[:512],
        queried_at=utc_now(),
        status=CollectorStatus.COMPLETED,
    )


def _parse_rdap_ip_and_asn(
    data: dict[str, Any],
    target_ip: str,
    source_url: str,
) -> tuple[RdapRecord, AsnRecord | None, str | None]:
    name = str(data.get("name", "")).strip()[:128] or None
    country = str(data.get("country", "")).strip()[:16] or None
    handle = str(data.get("handle", "")).strip()[:128] or None
    statuses = [str(s)[:64] for s in (data.get("status") or []) if s][:32]

    org = None
    for ent in data.get("entities") or []:
        if not isinstance(ent, dict):
            continue
        roles = {str(r).lower() for r in (ent.get("roles") or [])}
        if "registrant" in roles or "administrative" in roles:
            org = org or _extract_vcard_fn(ent)

    asn_str = None
    cidrs: list[str] = []
    for c in data.get("cidr0_cidrs") or []:
        if isinstance(c, dict):
            prefix = c.get("v4prefix") or c.get("v6prefix")
            length = c.get("length")
            if prefix is not None and length is not None:
                cidrs.append(f"{prefix}/{length}"[:64])

    for key in ("originAutnums", "autnums"):
        vals = data.get(key)
        if isinstance(vals, list) and vals:
            raw_asn = str(vals[0]).strip().upper()
            asn_str = raw_asn if raw_asn.startswith("AS") else f"AS{raw_asn}"
            break

    rdap = RdapRecord(
        target=target_ip,
        target_type="ip",
        registrar=None,
        nameservers=[],
        statuses=statuses,
        registrant_summary=org or name,
        abuse_contacts=_abuse_contacts(data.get("entities")),
        registry=str(data.get("port43", "")).strip()[:128] or handle,
        rdap_source_url=source_url[:512],
        queried_at=utc_now(),
        status=CollectorStatus.COMPLETED,
    )
    asn_rec = None
    if asn_str or org or cidrs:
        asn_rec = AsnRecord(
            asn=asn_str or "UNKNOWN",
            organization=org or name,
            announced_prefixes=cidrs[:64],
            registry=rdap.registry,
            country=country,
            source=f"rdap:{source_url[:96]}",
            retrieved_at=utc_now(),
        )
    net_alloc = cidrs[0] if cidrs else handle
    return rdap, asn_rec, net_alloc


class RdapClient:
    """Configurable passive RDAP client with SSRF checks, caching, retries, and rate limits."""

    def __init__(
        self,
        *,
        domain_base_urls: tuple[str, ...] = (DEFAULT_DOMAIN_RDAP_BASE,),
        ip_base_urls: tuple[str, ...] = (DEFAULT_IP_RDAP_BASE,),
        timeout_seconds: float = 8.0,
        max_retries: int = 1,
        rate_limit_seconds: float = 0.2,
        cache_ttl_seconds: float = 3600.0,
        cache_max_entries: int = 256,
        policy: NetworkSafetyPolicy = DEFAULT_SAFETY_POLICY,
        resolver: DnsResolver = default_dns_resolver,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self._domain_bases = domain_base_urls
        self._ip_bases = ip_base_urls
        self._timeout = timeout_seconds
        self._max_retries = max(0, min(3, max_retries))
        self._limiter = _SimpleRateLimiter(rate_limit_seconds)
        self._cache = _BoundedTtlCache(max_entries=cache_max_entries, ttl_seconds=cache_ttl_seconds)
        self._policy = policy
        self._resolver = resolver
        self._transport = transport

    async def _fetch_rdap_json(self, url: str) -> tuple[dict[str, Any] | None, str | None]:
        """Validate URL and every redirect hop strictly via SSRF checks before fetching JSON."""
        current_url = url
        for attempt in range(self._max_retries + 1):
            try:
                validate_url_safety(current_url, policy=self._policy, resolver=self._resolver)
            except UrlSafetyError as exc:
                return None, f"RDAP_URL_BLOCKED:{exc.code}"

            await self._limiter.wait_turn_async()
            try:
                if self._transport is not None:
                    async with httpx.AsyncClient(
                        transport=self._transport,
                        follow_redirects=False,
                        timeout=httpx.Timeout(self._timeout),
                        trust_env=False,
                    ) as client:
                        resp_json, err = await self._follow_safe_rdap(client, current_url)
                else:
                    async with LocalEgressProxy(
                        policy=self._policy,
                        resolver=self._resolver,
                        connect_timeout=min(self._timeout, 5.0),
                        read_timeout=self._timeout,
                        max_response_bytes=MAX_RDAP_RESPONSE_BYTES,
                    ) as proxy:
                        async with httpx.AsyncClient(
                            proxy=proxy.proxy_url,
                            follow_redirects=False,
                            timeout=httpx.Timeout(self._timeout),
                            trust_env=False,
                        ) as client:
                            resp_json, err = await self._follow_safe_rdap(client, current_url)
            except Exception as exc:
                err = f"RDAP_REQUEST_FAILED: {exc}"
                resp_json = None

            if resp_json is not None:
                return resp_json, None
            if err and err in ("RDAP_RATE_LIMITED", "RDAP_TIMEOUT") and attempt < self._max_retries:
                continue
            return None, err
        return None, "RDAP_RETRY_EXHAUSTED"

    async def _follow_safe_rdap(
        self, client: httpx.AsyncClient, start_url: str
    ) -> tuple[dict[str, Any] | None, str | None]:
        from urllib.parse import urljoin

        url = start_url
        visited: set[str] = {url}
        for _ in range(4):
            try:
                async with client.stream(
                    "GET", url, headers={"Accept": "application/rdap+json, application/json"}
                ) as resp:
                    status = resp.status_code
                    location = resp.headers.get("location")
                    proxy_err = resp.headers.get("x-aegis-proxy-error")
                    if proxy_err:
                        return None, f"RDAP_PROXY_BLOCKED:{proxy_err}"
                    if status in (301, 302, 303, 307, 308):
                        if not location:
                            return None, "RDAP_INVALID_REDIRECT"
                        next_url = urljoin(url, location)
                        if next_url in visited:
                            return None, "RDAP_REDIRECT_LOOP"
                        validate_url_safety(next_url, policy=self._policy, resolver=self._resolver)
                        visited.add(next_url)
                        url = next_url
                        continue
                    if status == 404:
                        return None, "RDAP_NOT_FOUND"
                    if status == 429:
                        return None, "RDAP_RATE_LIMITED"
                    if status >= 400:
                        return None, f"RDAP_HTTP_{status}"
                    chunks: list[bytes] = []
                    total = 0
                    async for chunk in resp.aiter_bytes():
                        total += len(chunk)
                        if total > MAX_RDAP_RESPONSE_BYTES:
                            return None, "RDAP_RESPONSE_TOO_LARGE"
                        chunks.append(chunk)
                    import json

                    parsed = json.loads(b"".join(chunks).decode("utf-8"))
                    if not isinstance(parsed, dict):
                        return None, "RDAP_INVALID_PAYLOAD"
                    return parsed, None
            except httpx.TimeoutException:
                return None, "RDAP_TIMEOUT"
            except UrlSafetyError as exc:
                return None, f"RDAP_URL_BLOCKED:{exc.code}"
            except Exception as exc:
                return None, f"RDAP_PARSE_OR_NET_ERROR: {exc}"[:256]
        return None, "RDAP_TOO_MANY_REDIRECTS"

    async def lookup_domain(self, domain: str) -> RdapRecord:
        clean = domain.strip().lower().rstrip(".")
        cache_key = f"domain:{clean}"
        cached = self._cache.get(cache_key)
        if isinstance(cached, RdapRecord):
            return cached

        last_err = "RDAP_UNAVAILABLE"
        for base in self._domain_bases:
            url = f"{base.rstrip('/')}/{quote(clean, safe='.-')}"
            data, err = await self._fetch_rdap_json(url)
            if data is not None:
                rec = _parse_rdap_domain(data, clean, url)
                self._cache.set(cache_key, rec)
                return rec
            last_err = err or last_err

        status = CollectorStatus.UNAVAILABLE if last_err in ("RDAP_NOT_FOUND", "RDAP_RATE_LIMITED") else CollectorStatus.FAILED
        return RdapRecord(
            target=clean,
            target_type="domain",
            status=status,
            error=last_err[:512],
            queried_at=utc_now(),
        )

    async def lookup_ip(self, ip_address: str) -> tuple[RdapRecord, AsnRecord | None, str | None]:
        clean = ip_address.strip()
        cache_key = f"ip:{clean}"
        cached = self._cache.get(cache_key)
        if isinstance(cached, tuple):
            return cached

        last_err = "RDAP_UNAVAILABLE"
        for base in self._ip_bases:
            url = f"{base.rstrip('/')}/{quote(clean, safe='.:')}"
            data, err = await self._fetch_rdap_json(url)
            if data is not None:
                result = _parse_rdap_ip_and_asn(data, clean, url)
                self._cache.set(cache_key, result)
                return result
            last_err = err or last_err

        status = CollectorStatus.UNAVAILABLE if last_err in ("RDAP_NOT_FOUND", "RDAP_RATE_LIMITED") else CollectorStatus.FAILED
        return (
            RdapRecord(
                target=clean,
                target_type="ip",
                status=status,
                error=last_err[:512],
                queried_at=utc_now(),
            ),
            None,
            None,
        )
