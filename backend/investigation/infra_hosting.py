"""Transparent heuristic hosting/CDN/reverse-proxy classifier (never a fraud label)."""

from __future__ import annotations

from backend.investigation.infra_models import (
    AsnRecord,
    DnsRecordItem,
    HostingAssessment,
    HostingClassification,
    IpIntelligenceRecord,
    utc_now,
)

# Neutral provider signature patterns (infrastructure identification != maliciousness).
CDN_MARKERS = (
    ("cloudflare", "Cloudflare"),
    ("akamai", "Akamai"),
    ("fastly", "Fastly"),
    ("cloudfront", "Amazon CloudFront"),
    ("incapsula", "Imperva/Incapsula"),
    ("sucuri", "Sucuri"),
    ("bunnycdn", "BunnyCDN"),
    ("jsdelivr", "jsDelivr"),
)
CLOUD_MARKERS = (
    ("amazon", "Amazon Web Services"),
    ("aws", "Amazon Web Services"),
    ("google cloud", "Google Cloud"),
    ("google llc", "Google Cloud/Infrastructure"),
    ("microsoft", "Microsoft Azure"),
    ("azure", "Microsoft Azure"),
    ("digitalocean", "DigitalOcean"),
    ("linode", "Akamai/Linode"),
    ("hetzner", "Hetzner"),
    ("ovh", "OVHcloud"),
    ("vultr", "Vultr"),
    ("oracle", "Oracle Cloud"),
)
SHARED_HOSTING_MARKERS = (
    ("hostinger", "Hostinger"),
    ("godaddy", "GoDaddy"),
    ("bluehost", "Bluehost"),
    ("namecheap", "Namecheap"),
    ("hostgator", "HostGator"),
    ("siteground", "SiteGround"),
)


def classify_hosting_infrastructure(
    *,
    dns_records: list[DnsRecordItem] | None = None,
    ip_records: list[IpIntelligenceRecord] | None = None,
    asn_records: list[AsnRecord] | None = None,
    response_headers: dict[str, str] | None = None,
) -> HostingAssessment:
    """Classify hosting/CDN characteristics strictly from observed passive signals."""
    observations: list[str] = []
    headers_lc = {k.lower(): str(v).lower() for k, v in (response_headers or {}).items()}
    cnames: list[str] = []
    for rec in dns_records or []:
        if rec.record_type == "CNAME":
            cnames.extend(v.lower() for v in rec.values)
    asn_orgs = [a.organization.lower() for a in (asn_records or []) if a.organization]
    rdns = [i.reverse_dns.lower() for i in (ip_records or []) if i.reverse_dns]

    has_any_signal = bool(cnames or asn_orgs or rdns or headers_lc or ip_records)
    if not has_any_signal:
        return HostingAssessment(
            classification=HostingClassification.INSUFFICIENT_EVIDENCE,
            supporting_observations=[],
            reasoning="No DNS, ASN, reverse-DNS, or HTTP header observations available.",
            assessed_at=utc_now(),
        )

    # 1. Explicit CDN / reverse proxy headers
    if "cf-ray" in headers_lc or "cloudflare" in headers_lc.get("server", ""):
        observations.append("HTTP header indicates Cloudflare proxy/CDN.")
    if "x-amz-cf-id" in headers_lc:
        observations.append("HTTP header x-amz-cf-id indicates Amazon CloudFront CDN.")
    if "x-fastly-request-id" in headers_lc or "fastly" in headers_lc.get("via", ""):
        observations.append("HTTP header indicates Fastly CDN.")
    if "akamai" in headers_lc.get("server", "") or "x-akamai-transformed" in headers_lc:
        observations.append("HTTP header indicates Akamai CDN.")

    for cname in cnames:
        for marker, label in CDN_MARKERS:
            if marker in cname:
                observations.append(f"CNAME {cname} matches {label} CDN pattern.")

    for text in [*asn_orgs, *rdns]:
        for marker, label in CDN_MARKERS:
            if marker in text:
                observations.append(f"ASN/rDNS '{text[:120]}' matches {label}.")

    if observations:
        return HostingAssessment(
            classification=HostingClassification.CDN,
            supporting_observations=list(dict.fromkeys(observations))[:32],
            reasoning="Observed passive CDN/edge-proxy indicators across headers, CNAME, ASN, or rDNS.",
            assessed_at=utc_now(),
        )

    # 2. Shared hosting indicators
    for text in [*asn_orgs, *rdns]:
        for marker, label in SHARED_HOSTING_MARKERS:
            if marker in text:
                observations.append(f"ASN/rDNS '{text[:120]}' matches {label} shared-hosting pattern.")
    if observations:
        return HostingAssessment(
            classification=HostingClassification.SHARED_HOSTING,
            supporting_observations=list(dict.fromkeys(observations))[:32],
            reasoning="ASN/rDNS matches known shared-hosting provider; ownership cannot be inferred.",
            assessed_at=utc_now(),
        )

    # 3. Cloud infrastructure indicators
    for text in [*asn_orgs, *rdns]:
        for marker, label in CLOUD_MARKERS:
            if marker in text:
                observations.append(f"ASN/rDNS '{text[:120]}' matches {label} cloud infrastructure.")
    if observations:
        return HostingAssessment(
            classification=HostingClassification.CLOUD_INFRASTRUCTURE,
            supporting_observations=list(dict.fromkeys(observations))[:32],
            reasoning="ASN/rDNS matches known cloud infrastructure provider.",
            assessed_at=utc_now(),
        )

    # 4. Reverse proxy header hint without known CDN vendor
    if "x-forwarded-for" in headers_lc or "via" in headers_lc:
        return HostingAssessment(
            classification=HostingClassification.REVERSE_PROXY,
            supporting_observations=["Observed Via/X-Forwarded-For HTTP header."],
            reasoning="HTTP response indicates an intermediary proxy.",
            assessed_at=utc_now(),
        )

    # 5. Public IP / ASN observed with no CDN/cloud/shared hint -> UNKNOWN (not fabricating direct hosting)
    if ip_records or asn_records:
        return HostingAssessment(
            classification=HostingClassification.UNKNOWN,
            supporting_observations=[
                f"Observed {len(ip_records or [])} IP record(s) and {len(asn_records or [])} ASN record(s)."
            ],
            reasoning="Public IP/ASN observed but insufficient heuristic signal to classify hosting tier.",
            assessed_at=utc_now(),
        )

    return HostingAssessment(
        classification=HostingClassification.INSUFFICIENT_EVIDENCE,
        supporting_observations=[],
        reasoning="Available passive observations did not support hosting classification.",
        assessed_at=utc_now(),
    )
