"""Unit & mock-server tests for passive infrastructure intelligence modules (Phase B2)."""

from __future__ import annotations

import datetime as dt
import ipaddress
import json
import socket
import ssl
import threading
from pathlib import Path
from uuid import uuid4

import dns.exception
import dns.resolver
import httpx
import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from backend.evidence import EvidenceStore
from backend.investigation.infra_dns import collect_dns_records, lookup_reverse_dns
from backend.investigation.infra_hosting import classify_hosting_infrastructure
from backend.investigation.infra_models import (
    AsnRecord,
    CollectorStatus,
    DnsRecordItem,
    HostingClassification,
    IpIntelligenceRecord,
    TlsCertificateRecord,
    TlsValidationStatus,
)
from backend.investigation.infra_rdap import RdapClient
from backend.investigation.infra_service import InfrastructureInvestigationService
from backend.investigation.infra_tls import _parse_der_certificate, collect_tls_certificate
from backend.investigation.url_safety import DEFAULT_SAFETY_POLICY, NetworkSafetyPolicy


def _make_self_signed_der(
    cn: str, *, days_before: int = 1, days_after: int = 30
) -> bytes:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    now = dt.datetime.now(dt.timezone.utc)
    subject = issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(days=days_before))
        .not_valid_after(now + dt.timedelta(days=days_after))
        .add_extension(
            x509.SubjectAlternativeName([x509.DNSName(cn)]), critical=False
        )
        .sign(key, hashes.SHA256())
    )
    return cert.public_bytes(serialization.Encoding.DER)


def test_dns_collector_handles_records_nxdomain_timeout_and_errors() -> None:
    def fake_query(domain: str, rtype: str, timeout: float) -> tuple[list[str], int | None]:
        if rtype == "A":
            return ["93.184.216.34"], 300
        if rtype == "AAAA":
            raise dns.resolver.NoAnswer()
        if rtype == "CNAME":
            raise dns.resolver.NXDOMAIN()
        if rtype == "MX":
            raise dns.exception.Timeout()
        if rtype == "NS":
            raise dns.resolver.NoNameservers()
        if rtype == "TXT":
            raise RuntimeError("malformed packet")
        return ["0 issue \"letsencrypt.org\""], 600

    items = collect_dns_records("Example.Test.", query_fn=fake_query)
    by_type = {i.record_type: i for i in items}
    assert by_type["A"].values == ["93.184.216.34"] and by_type["A"].ttl == 300
    assert by_type["AAAA"].status == CollectorStatus.COMPLETED and by_type["AAAA"].values == []
    assert by_type["CNAME"].status == CollectorStatus.NOT_ASSESSABLE and by_type["CNAME"].error == "NXDOMAIN"
    assert by_type["MX"].status == CollectorStatus.FAILED and by_type["MX"].error == "DNS_TIMEOUT"
    assert by_type["NS"].status == CollectorStatus.UNAVAILABLE
    assert by_type["TXT"].status == CollectorStatus.FAILED
    assert by_type["CAA"].status == CollectorStatus.COMPLETED

    # Reverse DNS strictly refuses private/loopback/metadata IPs
    assert lookup_reverse_dns("127.0.0.1", query_fn=lambda d, r, t: (["bad.local"], 10)) is None
    assert lookup_reverse_dns("93.184.216.34", query_fn=lambda d, r, t: (["ptr.example."], 60)) == "ptr.example"


def test_tls_parsing_and_ssrf_block() -> None:
    der_ok = _make_self_signed_der("shop.example.test")
    parsed = _parse_der_certificate(
        der_ok,
        hostname="shop.example.test",
        port=443,
        tls_version="TLSv1.3",
        validation_status=TlsValidationStatus.VALID,
        validation_detail=None,
    )
    assert parsed.san_list == ["shop.example.test"]
    assert parsed.sha256_fingerprint is not None and len(parsed.sha256_fingerprint) == 64
    assert parsed.validation_status == TlsValidationStatus.VALID

    blocked = collect_tls_certificate("localhost", "127.0.0.1", policy=DEFAULT_SAFETY_POLICY)
    assert blocked.validation_status == TlsValidationStatus.UNAVAILABLE
    assert blocked.validation_detail is not None and "SSRF_BLOCKED" in blocked.validation_detail


@pytest.mark.asyncio
async def test_rdap_client_parses_domain_ip_respects_redaction_cache_and_blocks_ssrf() -> None:
    calls = {"domain": 0, "ip": 0}
    pub_resolver = lambda h, p: ["93.184.216.34"]

    def handler(req: httpx.Request) -> httpx.Response:
        if "/domain/example.test" in req.url.path:
            calls["domain"] += 1
            return httpx.Response(
                200,
                json={
                    "events": [
                        {"eventAction": "registration", "eventDate": "2020-01-01T00:00:00Z"},
                        {"eventAction": "expiration", "eventDate": "2030-01-01T00:00:00Z"},
                    ],
                    "nameservers": [{"ldhName": "ns1.example.test"}],
                    "status": ["client transfer prohibited"],
                    "entities": [
                        {"roles": ["registrar"], "vcardArray": ["vcard", [["fn", {}, "text", "Example Registrar"]]]},
                        {
                            "roles": ["registrant"],
                            "remarks": [{"title": "REDACTED FOR PRIVACY"}],
                            "vcardArray": ["vcard", [["fn", {}, "text", "REDACTED FOR PRIVACY"]]],
                        },
                    ],
                    "port43": "whois.example.test",
                },
            )
        if "/ip/93.184.216.34" in req.url.path:
            calls["ip"] += 1
            return httpx.Response(
                200,
                json={
                    "name": "EXAMPLE-NET",
                    "country": "US",
                    "handle": "NET-93-184-216-0-1",
                    "cidr0_cidrs": [{"v4prefix": "93.184.216.0", "length": 24}],
                    "originAutnums": ["15133"],
                    "entities": [{"roles": ["registrant"], "vcardArray": ["vcard", [["fn", {}, "text", "Edgecast Inc."]]]}],
                },
            )
        if "/domain/evil-redirect.test" in req.url.path:
            return httpx.Response(302, headers={"location": "http://169.254.169.254/latest/meta-data/"})
        return httpx.Response(404)

    rdap = RdapClient(
        rate_limit_seconds=0.0,
        max_retries=0,
        resolver=pub_resolver,
        transport=httpx.MockTransport(handler),
    )
    d1 = await rdap.lookup_domain("example.test")
    d2 = await rdap.lookup_domain("example.test")  # cached
    assert d1.registrar == "Example Registrar"
    assert d1.registrant_summary is None  # privacy redaction respected
    assert d2.registered_at == "2020-01-01T00:00:00Z"
    assert calls["domain"] == 1

    ip_rec, asn_rec, net_alloc = await rdap.lookup_ip("93.184.216.34")
    assert ip_rec.status == CollectorStatus.COMPLETED
    assert asn_rec is not None and asn_rec.asn == "AS15133"
    assert net_alloc == "93.184.216.0/24"

    evil = await rdap.lookup_domain("evil-redirect.test")
    assert evil.status == CollectorStatus.FAILED
    assert evil.error is not None and "SSRF_BLOCKED" in evil.error


def test_hosting_classifier_neutral_and_evidence_based() -> None:
    empty = classify_hosting_infrastructure()
    assert empty.classification == HostingClassification.INSUFFICIENT_EVIDENCE

    cdn = classify_hosting_infrastructure(response_headers={"cf-ray": "abc-DEL", "server": "cloudflare"})
    assert cdn.classification == HostingClassification.CDN

    cloud = classify_hosting_infrastructure(asn_records=[AsnRecord(asn="AS16509", organization="Amazon AWS")])
    assert cloud.classification == HostingClassification.CLOUD_INFRASTRUCTURE

    shared = classify_hosting_infrastructure(asn_records=[AsnRecord(asn="AS47583", organization="Hostinger International")])
    assert shared.classification == HostingClassification.SHARED_HOSTING

    proxy = classify_hosting_infrastructure(response_headers={"via": "1.1 varnish"})
    assert proxy.classification == HostingClassification.REVERSE_PROXY

    unknown = classify_hosting_infrastructure(
        ip_records=[IpIntelligenceRecord(ip_address="93.184.216.34", ip_version=4, classification="public")]
    )
    assert unknown.classification == HostingClassification.UNKNOWN


@pytest.mark.asyncio
async def test_infrastructure_service_preserves_partial_results_and_blocks_private_targets(
    tmp_path: Path,
) -> None:
    store = EvidenceStore(evidence_root=tmp_path)

    def dns_fn(domain: str, rtype: str, timeout: float) -> tuple[list[str], int | None]:
        if rtype == "A":
            return ["93.184.216.34"], 120
        return [], None

    def tls_fn(host: str, ip: str, port: int, timeout: float, policy: NetworkSafetyPolicy) -> TlsCertificateRecord:
        return TlsCertificateRecord(
            hostname=host,
            port=port,
            issuer="CN=Test CA",
            sha256_fingerprint="a" * 64,
            validation_status=TlsValidationStatus.VALID,
        )

    rdap = RdapClient(
        rate_limit_seconds=0.0,
        max_retries=0,
        resolver=lambda h, p: ["93.184.216.34"],
        transport=httpx.MockTransport(lambda req: httpx.Response(503)),
    )
    svc = InfrastructureInvestigationService(
        evidence_store=store,
        dns_query_fn=dns_fn,
        rdap_client=rdap,
        tls_collector=tls_fn,
    )
    res = await svc.investigate("https://shop.example.test/", response_headers={"cf-ray": "123"})
    # RDAP failed (503), yet DNS + TLS + hosting classification are all preserved!
    assert res.overall_status == CollectorStatus.PARTIAL
    assert len(res.evidence_ids) == 3  # dns, whois/rdap, tls artifacts
    assert res.hosting_assessment is not None
    assert res.hosting_assessment.classification == HostingClassification.CDN
    assert res.coverage.collectors_succeeded == 2
    assert res.coverage.collectors_failed == 1

    blocked = await svc.investigate("http://127.0.0.1/")
    assert blocked.overall_status == CollectorStatus.FAILED
    assert any("SSRF_BLOCKED" in e for e in blocked.errors)
