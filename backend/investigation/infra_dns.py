"""Passive DNS intelligence collector using dnspython with strict bounds."""

from __future__ import annotations

import ipaddress
from typing import Callable, Literal

import dns.exception
import dns.resolver
import dns.reversename

from backend.investigation.infra_models import CollectorStatus, DnsRecordItem, utc_now
from backend.investigation.url_safety import DEFAULT_SAFETY_POLICY, NetworkSafetyPolicy, is_ip_blocked

DnsRecordType = Literal["A", "AAAA", "CNAME", "MX", "NS", "TXT", "CAA"]
DEFAULT_RECORD_TYPES: tuple[DnsRecordType, ...] = ("A", "AAAA", "CNAME", "MX", "NS", "TXT", "CAA")

# Injectable query function: (domain, record_type, timeout_seconds) -> (values, ttl)
DnsQueryFn = Callable[[str, str, float], tuple[list[str], int | None]]


def _default_dns_query(domain: str, record_type: str, timeout_seconds: float) -> tuple[list[str], int | None]:
    resolver = dns.resolver.Resolver(configure=True)
    resolver.timeout = timeout_seconds
    resolver.lifetime = timeout_seconds
    answer = resolver.resolve(domain, record_type, raise_on_no_answer=False)
    if answer.rrset is None:
        return [], None
    values: list[str] = []
    for rdata in answer.rrset:
        text = rdata.to_text().strip()
        if text:
            values.append(text[:512])
    ttl = int(answer.rrset.ttl) if answer.rrset.ttl is not None else None
    return values[:100], ttl


def collect_dns_records(
    hostname: str,
    *,
    record_types: tuple[DnsRecordType, ...] = DEFAULT_RECORD_TYPES,
    timeout_seconds: float = 5.0,
    query_fn: DnsQueryFn | None = None,
    source_label: str = "dnspython_passive",
) -> list[DnsRecordItem]:
    """Query passive DNS record types safely without crashing on NXDOMAIN or malformed answers."""
    clean_host = hostname.strip().lower().rstrip(".")
    fn = query_fn or _default_dns_query
    items: list[DnsRecordItem] = []

    for rtype in record_types:
        now = utc_now()
        try:
            values, ttl = fn(clean_host, rtype, timeout_seconds)
            norm_vals = [str(v).strip()[:512] for v in values if str(v).strip()][:100]
            items.append(
                DnsRecordItem(
                    domain=clean_host,
                    record_type=rtype,
                    values=norm_vals,
                    ttl=ttl,
                    queried_at=now,
                    source=source_label,
                    status=CollectorStatus.COMPLETED,
                    error=None,
                )
            )
        except dns.resolver.NXDOMAIN:
            items.append(
                DnsRecordItem(
                    domain=clean_host,
                    record_type=rtype,
                    values=[],
                    queried_at=now,
                    source=source_label,
                    status=CollectorStatus.NOT_ASSESSABLE,
                    error="NXDOMAIN",
                )
            )
        except dns.resolver.NoAnswer:
            items.append(
                DnsRecordItem(
                    domain=clean_host,
                    record_type=rtype,
                    values=[],
                    queried_at=now,
                    source=source_label,
                    status=CollectorStatus.COMPLETED,
                    error=None,
                )
            )
        except (dns.exception.Timeout, TimeoutError):
            items.append(
                DnsRecordItem(
                    domain=clean_host,
                    record_type=rtype,
                    values=[],
                    queried_at=now,
                    source=source_label,
                    status=CollectorStatus.FAILED,
                    error="DNS_TIMEOUT",
                )
            )
        except dns.resolver.NoNameservers as exc:
            items.append(
                DnsRecordItem(
                    domain=clean_host,
                    record_type=rtype,
                    values=[],
                    queried_at=now,
                    source=source_label,
                    status=CollectorStatus.UNAVAILABLE,
                    error=f"NO_NAMESERVERS: {exc}"[:512],
                )
            )
        except Exception as exc:
            items.append(
                DnsRecordItem(
                    domain=clean_host,
                    record_type=rtype,
                    values=[],
                    queried_at=now,
                    source=source_label,
                    status=CollectorStatus.FAILED,
                    error=f"DNS_QUERY_ERROR: {exc}"[:512],
                )
            )
    return items


def lookup_reverse_dns(
    ip_address: str,
    *,
    timeout_seconds: float = 5.0,
    policy: NetworkSafetyPolicy = DEFAULT_SAFETY_POLICY,
    query_fn: DnsQueryFn | None = None,
) -> str | None:
    """Perform passive PTR lookup strictly for permitted (non-blocked) IP addresses."""
    blocked, _ = is_ip_blocked(ip_address, policy=policy)
    if blocked:
        return None
    try:
        ip_obj = ipaddress.ip_address(ip_address)
        ptr_name = dns.reversename.from_address(str(ip_obj)).to_text()
    except ValueError:
        return None
    fn = query_fn or _default_dns_query
    try:
        values, _ = fn(ptr_name, "PTR", timeout_seconds)
        if values:
            return str(values[0]).strip().rstrip(".")[:255] or None
    except Exception:
        return None
    return None
