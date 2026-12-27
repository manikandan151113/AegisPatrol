"""Unified passive infrastructure investigation service (Phase B2).

Coordinates destination safety validation, DNS, public IP / rDNS, RDAP (domain & IP/ASN),
pinned-IP TLS inspection, hosting/CDN classification, evidence persistence, and coverage.
Individual collector failures never erase results from other collectors.
"""

from __future__ import annotations

import ipaddress
import json
from typing import Callable
from urllib.parse import urlsplit
from uuid import UUID, uuid4

from backend.evidence import (
    ArtifactType,
    AuditAction,
    AuditLogger,
    EvidenceConflictError,
    EvidenceProvenance,
    EvidenceSecurityError,
    EvidenceSizeError,
    EvidenceStorageError,
    EvidenceStore,
)
from backend.investigation.infra_dns import (
    DnsQueryFn,
    collect_dns_records,
    lookup_reverse_dns,
)
from backend.investigation.infra_hosting import classify_hosting_infrastructure
from backend.investigation.infra_models import (
    AsnRecord,
    CollectorStatus,
    InfrastructureCoverage,
    InfrastructureFinding,
    InfrastructureResult,
    IpIntelligenceRecord,
    RdapRecord,
    TlsCertificateRecord,
    TlsValidationStatus,
    utc_now,
)
from backend.investigation.infra_rdap import RdapClient
from backend.investigation.infra_tls import collect_tls_certificate
from backend.investigation.models import FindingStatus
from backend.investigation.url_safety import (
    DEFAULT_SAFETY_POLICY,
    DnsResolver,
    NetworkSafetyPolicy,
    UrlSafetyError,
    default_dns_resolver,
    is_ip_blocked,
    normalize_url,
)

TlsCollectorFn = Callable[[str, str, int, float, NetworkSafetyPolicy], TlsCertificateRecord]


def _classify_ip_label(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> str:
    if ip_obj.is_loopback:
        return "loopback"
    if ip_obj.is_link_local:
        return "link_local"
    if ip_obj.is_private:
        return "private"
    if ip_obj.is_multicast:
        return "multicast"
    if ip_obj.is_reserved or ip_obj.is_unspecified:
        return "reserved"
    return "public" if ip_obj.is_global else "non_global"


class InfrastructureInvestigationService:
    """Orchestrates passive, SSRF-safe infrastructure intelligence collection."""

    def __init__(
        self,
        *,
        evidence_store: EvidenceStore | None = None,
        audit_logger: AuditLogger | None = None,
        policy: NetworkSafetyPolicy = DEFAULT_SAFETY_POLICY,
        resolver: DnsResolver = default_dns_resolver,
        dns_query_fn: DnsQueryFn | None = None,
        rdap_client: RdapClient | None = None,
        tls_collector: TlsCollectorFn | None = None,
        timeout_seconds: float = 8.0,
    ) -> None:
        self._store = evidence_store
        self._audit = audit_logger
        self._policy = policy
        self._resolver = resolver
        self._dns_query_fn = dns_query_fn
        self._rdap = rdap_client or RdapClient(
            timeout_seconds=timeout_seconds,
            policy=policy,
            resolver=resolver,
        )
        self._tls_collector = tls_collector
        self._timeout = timeout_seconds

    @property
    def evidence_root(self):
        return self._store.root if self._store is not None else None

    def _persist_artifact(
        self,
        investigation_id: UUID,
        artifact_type: ArtifactType,
        payload: dict[str, object],
        method: str,
        source_url: str | None,
        errors: list[str],
    ) -> UUID | None:
        if self._store is None:
            return None
        try:
            content = json.dumps(payload, sort_keys=True, indent=2, default=str).encode("utf-8")
            rec = self._store.store_bytes(
                investigation_id=investigation_id,
                artifact_type=artifact_type,
                content=content,
                extension="json",
                mime_type="application/json",
                provenance=EvidenceProvenance(
                    collection_method=method,
                    source_url=source_url,
                    collector="backend.investigation.infra_service",
                ),
            )
            if self._audit is not None:
                self._audit.record_event(
                    investigation_id=investigation_id,
                    evidence_id=rec.evidence_id,
                    action=AuditAction.EVIDENCE_CREATED,
                    actor="infra_service",
                    details={"artifact_type": artifact_type.value, "sha256_hash": rec.sha256_hash},
                )
            return rec.evidence_id
        except (
            EvidenceSecurityError,
            EvidenceConflictError,
            EvidenceSizeError,
            EvidenceStorageError,
        ) as exc:
            errors.append(f"INFRA_EVIDENCE_PERSIST_FAILED:{artifact_type.value}:{exc}")
            return None

    async def investigate(
        self,
        target_url_or_host: str,
        *,
        investigation_id: UUID | None = None,
        response_headers: dict[str, str] | None = None,
        run_dns: bool = True,
        run_rdap: bool = True,
        run_tls: bool = True,
        tls_port: int = 443,
    ) -> InfrastructureResult:
        inv_id = investigation_id or uuid4()
        errors: list[str] = []
        evidence_ids: list[UUID] = []
        limitations = [
            "Infrastructure intelligence is strictly passive and observational; shared hosting, CDN, or valid TLS does not indicate ownership or trustworthiness.",
            "RDAP privacy redactions are respected; anonymous registrant identity is never inferred.",
            "IP geolocation is omitted unless supplied by a verified external source (never fabricated).",
        ]

        raw = target_url_or_host.strip()
        candidate_url = raw if "://" in raw else f"https://{raw}/"
        try:
            normalized_url = normalize_url(candidate_url)
            parsed = urlsplit(normalized_url)
            hostname = (parsed.hostname or "").rstrip(".")
        except UrlSafetyError as exc:
            return InfrastructureResult(
                investigation_id=inv_id,
                target_hostname=raw[:255],
                target_url=None,
                overall_status=CollectorStatus.FAILED,
                errors=[f"{exc.code}: {exc.message}"],
                limitations=limitations,
                collected_at=utc_now(),
            )

        is_ip_literal = False
        public_ips: list[str] = []
        try:
            ip_obj = ipaddress.ip_address(hostname)
            is_ip_literal = True
            blocked, reason = is_ip_blocked(str(ip_obj), policy=self._policy)
            if blocked:
                return InfrastructureResult(
                    investigation_id=inv_id,
                    target_hostname=hostname,
                    target_url=normalized_url,
                    overall_status=CollectorStatus.FAILED,
                    errors=[f"SSRF_BLOCKED: {reason}"],
                    limitations=limitations,
                    collected_at=utc_now(),
                )
            public_ips.append(str(ip_obj))
        except ValueError:
            pass

        collectors_run = 0
        collectors_succeeded = 0
        collectors_failed = 0
        collectors_unavailable = 0
        unavailable_collectors: list[str] = []

        # 1. DNS intelligence
        dns_records = []
        dns_ev_id: UUID | None = None
        if run_dns and not is_ip_literal:
            collectors_run += 1
            dns_records = collect_dns_records(
                hostname,
                timeout_seconds=self._timeout,
                query_fn=self._dns_query_fn,
            )
            ok_dns = [r for r in dns_records if r.status == CollectorStatus.COMPLETED]
            fail_dns = [r for r in dns_records if r.status == CollectorStatus.FAILED]
            if ok_dns:
                collectors_succeeded += 1
            elif fail_dns:
                collectors_failed += 1
                errors.append(f"DNS_COLLECTOR_FAILED: {fail_dns[0].error}")
            else:
                collectors_unavailable += 1
                unavailable_collectors.append("dns")

            # Extract validated IPs from A/AAAA records (fail closed on blocked IPs)
            for rec in dns_records:
                if rec.record_type in ("A", "AAAA"):
                    for val in rec.values:
                        blocked, _ = is_ip_blocked(val, policy=self._policy)
                        if not blocked and val not in public_ips:
                            public_ips.append(val)
                        elif blocked:
                            errors.append(f"DNS_RETURNED_BLOCKED_IP:{val}")

            dns_ev_id = self._persist_artifact(
                inv_id,
                ArtifactType.DNS_RECORD,
                {"hostname": hostname, "records": [r.model_dump(mode="json") for r in dns_records]},
                "passive_dns",
                normalized_url,
                errors,
            )
            if dns_ev_id is not None:
                evidence_ids.append(dns_ev_id)
        elif run_dns and is_ip_literal:
            unavailable_collectors.append("dns_skipped_for_ip_literal")

        # 2. IP & rDNS intelligence
        ip_records: list[IpIntelligenceRecord] = []
        asn_records: list[AsnRecord] = []
        rdap_records: list[RdapRecord] = []
        rdap_ev_id: UUID | None = None

        for ip_str in public_ips[:5]:
            ip_obj = ipaddress.ip_address(ip_str)
            rdns = lookup_reverse_dns(
                ip_str,
                timeout_seconds=self._timeout,
                policy=self._policy,
                query_fn=self._dns_query_fn,
            )
            ip_records.append(
                IpIntelligenceRecord(
                    ip_address=ip_str,
                    ip_version=4 if ip_obj.version == 4 else 6,
                    classification=_classify_ip_label(ip_obj),
                    reverse_dns=rdns,
                    geo_metadata={},
                    source="passive_ip_and_ptr",
                    retrieved_at=utc_now(),
                )
            )

        # 3. RDAP (domain + IP/ASN)
        if run_rdap:
            collectors_run += 1
            rdap_ok = False
            if not is_ip_literal:
                dom_rdap = await self._rdap.lookup_domain(hostname)
                rdap_records.append(dom_rdap)
                if dom_rdap.status == CollectorStatus.COMPLETED:
                    rdap_ok = True
                elif dom_rdap.error:
                    errors.append(f"RDAP_DOMAIN:{dom_rdap.error}")

            for idx, ip_rec in enumerate(ip_records[:3]):
                ip_rdap, asn_rec, net_alloc = await self._rdap.lookup_ip(ip_rec.ip_address)
                rdap_records.append(ip_rdap)
                if ip_rdap.status == CollectorStatus.COMPLETED:
                    rdap_ok = True
                elif ip_rdap.error:
                    errors.append(f"RDAP_IP:{ip_rec.ip_address}:{ip_rdap.error}")
                if asn_rec is not None:
                    asn_records.append(asn_rec)
                    ip_records[idx] = ip_rec.model_copy(
                        update={
                            "asn": asn_rec.asn,
                            "network_allocation": net_alloc,
                            "registry": asn_rec.registry,
                            "source": asn_rec.source,
                        }
                    )

            if rdap_ok:
                collectors_succeeded += 1
            elif any(r.status == CollectorStatus.FAILED for r in rdap_records):
                collectors_failed += 1
                unavailable_collectors.append("rdap")
            else:
                collectors_unavailable += 1
                unavailable_collectors.append("rdap")

            if rdap_records:
                rdap_ev_id = self._persist_artifact(
                    inv_id,
                    ArtifactType.WHOIS_RECORD,
                    {
                        "hostname": hostname,
                        "rdap_records": [r.model_dump(mode="json") for r in rdap_records],
                        "asn_records": [a.model_dump(mode="json") for a in asn_records],
                    },
                    "passive_rdap",
                    normalized_url,
                    errors,
                )
                if rdap_ev_id is not None:
                    evidence_ids.append(rdap_ev_id)

        # 4. TLS certificate inspection (pinned validated IP + SNI)
        tls_record: TlsCertificateRecord | None = None
        tls_ev_id: UUID | None = None
        if run_tls:
            collectors_run += 1
            if not public_ips:
                collectors_unavailable += 1
                unavailable_collectors.append("tls")
                tls_record = TlsCertificateRecord(
                    hostname=hostname,
                    port=tls_port,
                    validation_status=TlsValidationStatus.UNAVAILABLE,
                    validation_detail="NO_VALIDATED_PUBLIC_IP",
                    collected_at=utc_now(),
                )
            else:
                pinned_ip = public_ips[0]
                if self._tls_collector is not None:
                    tls_record = self._tls_collector(
                        hostname, pinned_ip, tls_port, self._timeout, self._policy
                    )
                else:
                    tls_record = collect_tls_certificate(
                        hostname,
                        pinned_ip,
                        port=tls_port,
                        timeout_seconds=self._timeout,
                        policy=self._policy,
                    )
                if tls_record.validation_status in (
                    TlsValidationStatus.VALID,
                    TlsValidationStatus.EXPIRED,
                    TlsValidationStatus.NOT_YET_VALID,
                    TlsValidationStatus.HOSTNAME_MISMATCH,
                    TlsValidationStatus.VERIFICATION_FAILED,
                ):
                    collectors_succeeded += 1
                else:
                    collectors_unavailable += 1
                    unavailable_collectors.append("tls")

                tls_ev_id = self._persist_artifact(
                    inv_id,
                    ArtifactType.TLS_CERTIFICATE,
                    tls_record.model_dump(mode="json"),
                    "passive_tls",
                    f"https://{hostname}:{tls_port}/",
                    errors,
                )
                if tls_ev_id is not None:
                    evidence_ids.append(tls_ev_id)

        # 5. Hosting / CDN classification
        hosting = classify_hosting_infrastructure(
            dns_records=dns_records,
            ip_records=ip_records,
            asn_records=asn_records,
            response_headers=response_headers,
        )

        # 6. Structured InfrastructureFinding records (aligned with 05_API_CONTRACT.md)
        findings: list[InfrastructureFinding] = []
        if dns_records:
            a_vals = [v for r in dns_records if r.record_type in ("A", "AAAA") for v in r.values]
            findings.append(
                InfrastructureFinding(
                    investigation_id=inv_id,
                    criterion_code="INFRA_DNS_RESOLUTION",
                    title="Passive DNS Records Collected",
                    status=FindingStatus.PRESENT if a_vals else FindingStatus.NOT_ASSESSABLE,
                    not_assessable_reason=None if a_vals else "NO_A_OR_AAAA_RECORDS",
                    severity_hint="low" if a_vals else "unknown",
                    evidence_ids=[dns_ev_id] if dns_ev_id else [],
                    details={"record_count": len(dns_records), "ip_count": len(public_ips)},
                )
            )
        if tls_record is not None:
            tls_ev = [tls_ev_id] if tls_ev_id else []
            if tls_record.validation_status == TlsValidationStatus.VALID:
                findings.append(
                    InfrastructureFinding(
                        investigation_id=inv_id,
                        criterion_code="INFRA_TLS_CERTIFICATE",
                        title="TLS Certificate Observed",
                        status=FindingStatus.PRESENT,
                        severity_hint="low",
                        evidence_ids=tls_ev,
                        details={
                            "validation_status": tls_record.validation_status.value,
                            "issuer": tls_record.issuer,
                            "sha256_fingerprint": tls_record.sha256_fingerprint,
                        },
                    )
                )
            elif tls_record.validation_status == TlsValidationStatus.UNAVAILABLE:
                findings.append(
                    InfrastructureFinding(
                        investigation_id=inv_id,
                        criterion_code="INFRA_TLS_CERTIFICATE",
                        title="TLS Certificate Observed",
                        status=FindingStatus.NOT_ASSESSABLE,
                        not_assessable_reason="TLS_UNAVAILABLE",
                        severity_hint="unknown",
                        evidence_ids=tls_ev,
                        details={"validation_detail": tls_record.validation_detail},
                    )
                )
            elif "local issuer certificate" in (tls_record.validation_detail or "") and (
                tls_record.validation_status == TlsValidationStatus.VERIFICATION_FAILED
            ):
                # The chain couldn't be built here (e.g. a missing intermediate): unknown, not proven bad.
                findings.append(
                    InfrastructureFinding(
                        investigation_id=inv_id,
                        criterion_code="INFRA_TLS_CERTIFICATE",
                        title="TLS Certificate Observed",
                        status=FindingStatus.NOT_ASSESSABLE,
                        not_assessable_reason="TLS_CHAIN_UNVERIFIED",
                        severity_hint="unknown",
                        evidence_ids=tls_ev,
                        details={
                            "validation_status": tls_record.validation_status.value,
                            "validation_detail": tls_record.validation_detail,
                        },
                    )
                )
            else:
                findings.append(
                    InfrastructureFinding(
                        investigation_id=inv_id,
                        criterion_code="INFRA_TLS_CERTIFICATE",
                        title="TLS Certificate Validation Issue",
                        status=FindingStatus.PRESENT,
                        severity_hint="medium",
                        evidence_ids=tls_ev,
                        details={
                            "validation_status": tls_record.validation_status.value,
                            "validation_detail": tls_record.validation_detail,
                        },
                    )
                )
        if rdap_records:
            dom_rec = next((r for r in rdap_records if r.target_type == "domain"), None)
            findings.append(
                InfrastructureFinding(
                    investigation_id=inv_id,
                    criterion_code="INFRA_RDAP_REGISTRATION",
                    title="RDAP Domain Registration Metadata",
                    status=(
                        FindingStatus.PRESENT
                        if dom_rec is not None and dom_rec.status == CollectorStatus.COMPLETED
                        else FindingStatus.NOT_ASSESSABLE
                    ),
                    not_assessable_reason=(
                        None
                        if dom_rec is not None and dom_rec.status == CollectorStatus.COMPLETED
                        else (dom_rec.error if dom_rec and dom_rec.error else "RDAP_UNAVAILABLE")
                    ),
                    severity_hint="low" if dom_rec and dom_rec.status == CollectorStatus.COMPLETED else "unknown",
                    evidence_ids=[rdap_ev_id] if rdap_ev_id else [],
                    details={
                        "registrar": dom_rec.registrar if dom_rec else None,
                        "registered_at": dom_rec.registered_at if dom_rec else None,
                    },
                )
            )

        cov_pct = (
            round((collectors_succeeded / collectors_run) * 100.0, 2) if collectors_run > 0 else 0.0
        )
        coverage = InfrastructureCoverage(
            collectors_run=collectors_run,
            collectors_succeeded=collectors_succeeded,
            collectors_failed=collectors_failed,
            collectors_unavailable=collectors_unavailable,
            coverage_percentage=cov_pct,
            unavailable_collectors=list(dict.fromkeys(unavailable_collectors)),
        )

        if collectors_run == 0:
            overall = CollectorStatus.NOT_RUN
        elif collectors_succeeded == collectors_run:
            overall = CollectorStatus.COMPLETED
        elif collectors_succeeded > 0:
            overall = CollectorStatus.PARTIAL
        elif collectors_failed > 0:
            overall = CollectorStatus.FAILED
        else:
            overall = CollectorStatus.UNAVAILABLE

        return InfrastructureResult(
            investigation_id=inv_id,
            target_hostname=hostname,
            target_url=normalized_url,
            overall_status=overall,
            dns_records=dns_records,
            ip_records=ip_records,
            asn_records=asn_records,
            rdap_records=rdap_records,
            tls_certificate=tls_record,
            hosting_assessment=hosting,
            findings=findings,
            evidence_ids=evidence_ids,
            coverage=coverage,
            errors=errors,
            limitations=limitations,
            collected_at=utc_now(),
        )
