"""Unified Person B backend pipeline orchestrating B1, B2.1, B2.2, B2.3, and B2.4."""

from __future__ import annotations

import asyncio
import os
from pathlib import Path
from uuid import UUID, uuid4

from backend.evidence import (
    ArtifactType,
    AuditAction,
    AuditLogger,
    EvidenceConflictError,
    EvidenceProvenance,
    EvidenceRecord,
    EvidenceSecurityError,
    EvidenceSizeError,
    EvidenceStorageError,
    EvidenceStore,
    SignatureProvider,
    VerificationReport,
    VerificationStatus,
    build_manifest,
    verify_evidence_record,
)
from backend.investigation.infra_models import CollectorStatus, InfrastructureResult
from backend.investigation.infra_service import InfrastructureInvestigationService
from backend.investigation.models import (
    CollectionStatus,
    EvidenceMetadata,
    InvestigationRequest,
    InvestigationResult,
)
from backend.investigation.ocr_extractor import OcrRunnerProtocol
from backend.investigation.payment_flag_models import PaymentFlagEvaluationResult
from backend.investigation.payment_flag_registry import PaymentFlagRegistry
from backend.investigation.payment_flag_service import PaymentFlagService
from backend.investigation.payment_models import (
    ExtractedPaymentIndicator,
    ExtractionStatus,
    PaymentExtractionResult,
)
from backend.investigation.payment_normalizer import deduplicate_indicators
from backend.investigation.payment_service import PaymentExtractionService
from backend.investigation.pipeline_models import (
    AuditSummary,
    EvidenceVerificationSummary,
    PersonBPipelineResult,
    PipelineStatus,
    utc_now,
)
from backend.investigation.service import WebsiteInvestigationService
from backend.investigation.visual_payment_service import (
    VisualPaymentResult,
    VisualPaymentService,
    VisualPaymentStatus,
)

PIPELINE_LIMITATIONS = [
    "Playwright route interception does not fully prevent DNS rebinding/TOCTOU without isolated egress enforcement.",
    "Real Tesseract OCR accuracy depends on local installation of the Tesseract executable; absent binaries return OCR_ENGINE_UNAVAILABLE.",
    "All 16 payment red-flag slots default to UNCONFIGURED/NOT_ASSESSABLE until authoritative specifications are supplied.",
    "Local JSONL audit logs are operationally traceable but not cryptographically tamper-proof; signing is NOT_CONFIGURED by default.",
]

_META_TO_ARTIFACT_TYPE: dict[str, ArtifactType] = {
    "html_snapshot": ArtifactType.HTML_SNAPSHOT,
    "screenshot": ArtifactType.SCREENSHOT,
    "http_headers": ArtifactType.HTTP_HEADERS,
    "redirect_chain": ArtifactType.REDIRECT_CHAIN,
}

_META_TO_MIME: dict[str, str] = {
    "html_snapshot": "text/html; charset=utf-8",
    "screenshot": "image/png",
    "http_headers": "application/json",
    "redirect_chain": "application/json",
}


def _metadata_to_record(meta: EvidenceMetadata, source_url: str | None) -> EvidenceRecord:
    """Convert B1 EvidenceMetadata into canonical B2.1 EvidenceRecord without new UUIDs."""
    return EvidenceRecord(
        evidence_id=meta.evidence_id,
        investigation_id=meta.investigation_id,
        artifact_type=_META_TO_ARTIFACT_TYPE.get(meta.artifact_type, ArtifactType.HTML_SNAPSHOT),
        storage_path=meta.storage_path,
        mime_type=_META_TO_MIME.get(meta.artifact_type, "application/octet-stream"),
        byte_size=meta.byte_size,
        sha256_hash=meta.sha256_hash,
        created_at=meta.collected_at,
        provenance=EvidenceProvenance(
            collection_method=meta.collection_method,
            source_url=source_url,
        ),
        verification_status=VerificationStatus(meta.verification_status),
    )


def _summarize_verification(reports: list[VerificationReport]) -> EvidenceVerificationSummary:
    if not reports:
        return EvidenceVerificationSummary(overall_status="NOT_AVAILABLE")

    verified = sum(1 for r in reports if r.status == VerificationStatus.VERIFIED)
    corrupted = sum(1 for r in reports if r.status == VerificationStatus.CORRUPTED)
    unverified = sum(1 for r in reports if r.status == VerificationStatus.UNVERIFIED)

    if corrupted > 0 and verified == 0:
        overall = "CORRUPTED"
    elif corrupted > 0 or unverified > 0:
        overall = "PARTIAL" if verified > 0 else "UNVERIFIED"
    else:
        overall = "VERIFIED"

    return EvidenceVerificationSummary(
        overall_status=overall,  # type: ignore[arg-type]
        total_records=len(reports),
        verified_count=verified,
        corrupted_count=corrupted,
        unverified_count=unverified,
        reports=reports,
    )


class PersonBPipeline:
    """Coordinated end-to-end entry point for AegisPatrol Person B modules."""

    def __init__(
        self,
        *,
        evidence_root: Path = Path("evidence"),
        evidence_store: EvidenceStore | None = None,
        audit_logger: AuditLogger | None = None,
        website_service: WebsiteInvestigationService | None = None,
        payment_service: PaymentExtractionService | None = None,
        visual_service: VisualPaymentService | None = None,
        flag_service: PaymentFlagService | None = None,
        flag_registry: PaymentFlagRegistry | None = None,
        ocr_runner: OcrRunnerProtocol | None = None,
        configured_tesseract_cmd: str | None = None,
        infra_service: InfrastructureInvestigationService | None = None,
        signature_provider: SignatureProvider | None = None,
        max_concurrent_investigations: int = 2,
    ) -> None:
        self._store = evidence_store or EvidenceStore(evidence_root=evidence_root)
        self._audit = audit_logger or AuditLogger(self._store)
        self._website_service = website_service or WebsiteInvestigationService(
            evidence_root=self._store.root
        )
        self._infra_service = infra_service
        self._signature_provider = signature_provider
        self._concurrency_sem = asyncio.Semaphore(max(1, max_concurrent_investigations))
        self._payment_service = payment_service or PaymentExtractionService(
            evidence_store=self._store, audit_logger=self._audit
        )
        self._visual_service = visual_service or VisualPaymentService(
            evidence_store=self._store,
            audit_logger=self._audit,
            ocr_runner=ocr_runner,
            configured_tesseract_cmd=configured_tesseract_cmd,
        )
        self._flag_service = flag_service or PaymentFlagService(
            registry=flag_registry,
            evidence_store=self._store,
        )
        self._assert_consistent_evidence_roots()

    def _assert_consistent_evidence_roots(self) -> None:
        expected = os.path.normcase(str(self._store.root.resolve(strict=False)))
        checks: list[tuple[str, Path | None]] = [
            ("audit_logger", self._audit.evidence_root),
            ("website_service", self._extract_service_root(self._website_service)),
            ("payment_service", self._extract_service_root(self._payment_service)),
            ("visual_service", self._extract_service_root(self._visual_service)),
            ("flag_service", self._extract_service_root(self._flag_service)),
        ]
        if self._infra_service is not None:
            checks.append(("infra_service", self._extract_service_root(self._infra_service)))
        nested_roots = getattr(self._flag_service, "nested_evidence_roots", ())
        for label, root in nested_roots:
            checks.append((label, root))

        for label, root in checks:
            if root is None:
                continue
            actual = os.path.normcase(str(Path(root).resolve(strict=False)))
            if actual != expected:
                raise ValueError(
                    f"Mismatched evidence_root for {label}: {root} != {self._store.root}"
                )

    @staticmethod
    def _extract_service_root(service: object) -> Path | None:
        root = getattr(service, "evidence_root", None)
        if root is not None:
            return Path(root)
        # Fallback solely for duck-typed test doubles that expose _store without evidence_root.
        svc_store = getattr(service, "_store", None)
        if svc_store is not None:
            fallback_root = getattr(svc_store, "root", None)
            if fallback_root is not None:
                return Path(fallback_root)
        return None

    def _record_terminal_audit(
        self,
        investigation_id: UUID,
        status_label: str,
        reason: str,
    ) -> None:
        try:
            self._audit.record_event(
                investigation_id=investigation_id,
                action=AuditAction.EVIDENCE_ACCESS_FAILED,
                actor="person_b_pipeline",
                details={
                    "pipeline_status": status_label,
                    "reason": reason[:512],
                },
            )
        except (EvidenceSecurityError, EvidenceStorageError, OSError) as exc:
            import logging

            logging.getLogger(__name__).warning(
                "Failed to record terminal pipeline audit event for %s (%s): %s",
                investigation_id,
                status_label,
                exc,
            )

    async def run(
        self,
        request: InvestigationRequest,
        *,
        run_infrastructure: bool = False,
        run_payment: bool = True,
        run_visual: bool = True,
        run_flags: bool = True,
        persist_payment_artifact: bool = True,
        generate_manifest: bool = True,
        verify_evidence: bool = True,
    ) -> PersonBPipelineResult:
        """Execute B1 -> (opt infra) -> B2.2/B2.3 -> B2.4 -> manifest/sign & verify."""
        async with self._concurrency_sem:
            return await self._run_bounded(
                request,
                run_infrastructure=run_infrastructure,
                run_payment=run_payment,
                run_visual=run_visual,
                run_flags=run_flags,
                persist_payment_artifact=persist_payment_artifact,
                generate_manifest=generate_manifest,
                verify_evidence=verify_evidence,
            )

    async def _run_bounded(
        self,
        request: InvestigationRequest,
        *,
        run_infrastructure: bool = False,
        run_payment: bool = True,
        run_visual: bool = True,
        run_flags: bool = True,
        persist_payment_artifact: bool = True,
        generate_manifest: bool = True,
        verify_evidence: bool = True,
    ) -> PersonBPipelineResult:
        started_at = utc_now()
        errors: list[str] = []
        stage_partial = False

        # Stage 1: B1 Passive Website Investigation
        try:
            website_result: InvestigationResult | None = await self._website_service.investigate(
                request
            )
        except Exception as exc:
            inv_id = uuid4()
            errors.append(f"B1_WEBSITE_FAILED: {exc}")
            self._record_terminal_audit(inv_id, "FAILED", errors[0])
            return PersonBPipelineResult(
                investigation_id=inv_id,
                overall_status=PipelineStatus.FAILED,
                evidence_verification=_summarize_verification([]),
                audit_summary=self._read_audit_summary(inv_id),
                errors=errors,
                limitations=list(PIPELINE_LIMITATIONS),
                started_at=started_at,
                completed_at=utc_now(),
            )

        inv_id: UUID = website_result.investigation_id
        for w_err in website_result.errors:
            errors.append(f"WEBSITE_{w_err.code}: {w_err.message}")

        # Early exit for blocked or failed targets (no website snapshot collected)
        if website_result.collection_status == CollectionStatus.BLOCKED:
            self._record_terminal_audit(
                inv_id, "BLOCKED", errors[0] if errors else "TARGET_BLOCKED"
            )
            return PersonBPipelineResult(
                investigation_id=inv_id,
                overall_status=PipelineStatus.BLOCKED,
                website_investigation=website_result,
                evidence_verification=_summarize_verification([]),
                audit_summary=self._read_audit_summary(inv_id),
                errors=errors,
                limitations=list(PIPELINE_LIMITATIONS),
                started_at=started_at,
                completed_at=utc_now(),
            )

        if website_result.collection_status == CollectionStatus.FAILED or website_result.website is None:
            self._record_terminal_audit(
                inv_id, "FAILED", errors[0] if errors else "WEBSITE_CAPTURE_FAILED"
            )
            return PersonBPipelineResult(
                investigation_id=inv_id,
                overall_status=PipelineStatus.FAILED,
                website_investigation=website_result,
                evidence_verification=_summarize_verification([]),
                audit_summary=self._read_audit_summary(inv_id),
                errors=errors,
                limitations=list(PIPELINE_LIMITATIONS),
                started_at=started_at,
                completed_at=utc_now(),
            )

        if website_result.collection_status == CollectionStatus.PARTIAL:
            stage_partial = True

        source_url = website_result.website.final_url or website_result.website.requested_url

        # Convert B1 EvidenceMetadata to B2.1 EvidenceRecord preserving exact IDs/hashes
        records_by_id: dict[UUID, EvidenceRecord] = {}
        for meta in website_result.evidence:
            records_by_id[meta.evidence_id] = _metadata_to_record(meta, source_url)

        # Stage 1b: Optional passive infrastructure intelligence (DNS/IP/ASN/RDAP/TLS/CDN)
        infra_result: InfrastructureResult | None = None
        if run_infrastructure and self._infra_service is not None:
            try:
                infra_result = await self._infra_service.investigate(
                    source_url,
                    investigation_id=inv_id,
                    response_headers=website_result.website.response_headers,
                )
                errors.extend(infra_result.errors)
                if infra_result.overall_status in (
                    CollectorStatus.PARTIAL,
                    CollectorStatus.FAILED,
                    CollectorStatus.UNAVAILABLE,
                ):
                    stage_partial = True
                # Include persisted infra evidence records in records_by_id
                if infra_result.evidence_ids:
                    inv_dir = self._store.safe_investigation_dir(inv_id)
                    infra_dir = inv_dir / "infrastructure"
                    if infra_dir.is_dir():
                        for ev_id in infra_result.evidence_ids:
                            if ev_id in records_by_id:
                                continue
                            matches = list(infra_dir.glob(f"{ev_id}.*"))
                            if not matches:
                                continue
                            mpath = matches[0]
                            rel = mpath.resolve().relative_to(self._store.root.resolve()).as_posix()
                            raw_b = self._store.read_bytes_safe(rel)
                            import hashlib as _hl

                            a_type = ArtifactType.DNS_RECORD
                            method = "passive_dns"
                            for inf_f in infra_result.findings:
                                if ev_id in inf_f.evidence_ids:
                                    if inf_f.criterion_code == "INFRA_TLS_CERTIFICATE":
                                        a_type = ArtifactType.TLS_CERTIFICATE
                                        method = "passive_tls"
                                    elif inf_f.criterion_code == "INFRA_RDAP_REGISTRATION":
                                        a_type = ArtifactType.WHOIS_RECORD
                                        method = "passive_rdap"
                                    break
                            records_by_id[ev_id] = EvidenceRecord(
                                evidence_id=ev_id,
                                investigation_id=inv_id,
                                artifact_type=a_type,
                                storage_path=rel,
                                mime_type="application/json",
                                byte_size=len(raw_b),
                                sha256_hash=_hl.sha256(raw_b).hexdigest(),
                                created_at=infra_result.collected_at,
                                provenance=EvidenceProvenance(
                                    collection_method=method,
                                    source_url=source_url,
                                    collector="backend.investigation.infra_service",
                                ),
                            )
            except Exception as exc:
                stage_partial = True
                errors.append(f"INFRASTRUCTURE_FAILED: {exc}")

        # Stage 2 & 3: B2.3 Visual (QR + OCR) and B2.2 Payment Extraction
        visual_result: VisualPaymentResult | None = None
        payment_result: PaymentExtractionResult | None = None
        raw_indicators: list[ExtractedPaymentIndicator] = []

        if run_visual:
            try:
                visual_result = self._visual_service.process_investigation(
                    website_result,
                    enabled=True,
                    persist_payment_artifact=persist_payment_artifact and run_payment,
                )
                errors.extend(visual_result.errors)
                if visual_result.overall_status in (
                    VisualPaymentStatus.PARTIAL,
                    VisualPaymentStatus.UNAVAILABLE,
                    VisualPaymentStatus.FAILED,
                ) or (
                    visual_result.overall_status == VisualPaymentStatus.NO_CONTENT
                    and request.options.capture_screenshot
                ):
                    stage_partial = True
                if run_payment and visual_result.payment_result is not None:
                    payment_result = visual_result.payment_result
                raw_indicators.extend(visual_result.indicators)
            except Exception as exc:
                stage_partial = True
                errors.append(f"B2_3_VISUAL_FAILED: {exc}")

        # Run B2.2 directly if visual was disabled or did not supply payment_result
        if run_payment and payment_result is None:
            try:
                payment_result = self._payment_service.extract_from_investigation(
                    website_result,
                    enabled=True,
                    persist_artifact=persist_payment_artifact,
                    verify_source_evidence=True,
                )
                for p_err in payment_result.errors:
                    errors.append(f"PAYMENT_{p_err.code}: {p_err.message}")
                if payment_result.extraction_status != ExtractionStatus.COMPLETED:
                    stage_partial = True
                raw_indicators.extend(payment_result.indicators)
            except Exception as exc:
                stage_partial = True
                errors.append(f"B2_2_PAYMENT_FAILED: {exc}")

        # Add persisted derived payment analysis artifact record if created (preserving exact UUID & hash)
        if payment_result is not None:
            p_sum = payment_result.extraction_summary
            if (
                p_sum.evidence_artifact_id is not None
                and p_sum.evidence_artifact_path is not None
                and p_sum.evidence_artifact_sha256 is not None
                and p_sum.evidence_artifact_id not in records_by_id
            ):
                byte_size: int | None = p_sum.evidence_artifact_byte_size
                if byte_size is None:
                    try:
                        byte_size = len(self._store.read_bytes_safe(p_sum.evidence_artifact_path))
                    except (EvidenceSecurityError, EvidenceSizeError, OSError) as exc:
                        stage_partial = True
                        errors.append(
                            f"PAYMENT_ARTIFACT_STAT_FAILED: Unable to verify byte size for "
                            f"{p_sum.evidence_artifact_path}: {exc}"
                        )
                if byte_size is not None:
                    records_by_id[p_sum.evidence_artifact_id] = EvidenceRecord(
                        evidence_id=p_sum.evidence_artifact_id,
                        investigation_id=inv_id,
                        artifact_type=ArtifactType.PAYMENT_ANALYSIS_JSON,
                        storage_path=p_sum.evidence_artifact_path,
                        mime_type="application/json",
                        byte_size=byte_size,
                        sha256_hash=p_sum.evidence_artifact_sha256,
                        created_at=payment_result.extracted_at,
                        provenance=EvidenceProvenance(
                            collection_method="deterministic_payment_extraction",
                            source_url=source_url,
                            collector="backend.investigation.payment_service",
                        ),
                    )

        unified_indicators, _ = deduplicate_indicators(raw_indicators)
        evidence_records = sorted(
            records_by_id.values(), key=lambda r: (str(r.evidence_id), r.storage_path)
        )

        # Stage 4: Evidence Verification (reuse single-read reports from Stage 2/3 when available)
        pre_verified: dict[UUID, VerificationReport] = {}
        if visual_result is not None and visual_result.source_verification is not None:
            pre_verified[visual_result.source_verification.evidence_id] = (
                visual_result.source_verification
            )
        if payment_result is not None and payment_result.source_verification is not None:
            pre_verified[payment_result.source_verification.evidence_id] = (
                payment_result.source_verification
            )

        ver_reports: list[VerificationReport] = []
        corrupted_ids: set[UUID] = set()
        unverified_ids: set[UUID] = set()
        valid_ev_ids: set[UUID] = set()
        if verify_evidence:
            for rec in evidence_records:
                rep = pre_verified.get(rec.evidence_id)
                if rep is None:
                    rep = verify_evidence_record(self._store, rec, audit_logger=self._audit)
                ver_reports.append(rep)
                if rep.status == VerificationStatus.VERIFIED:
                    valid_ev_ids.add(rec.evidence_id)
                elif rep.status == VerificationStatus.CORRUPTED:
                    corrupted_ids.add(rec.evidence_id)
                    stage_partial = True
                else:
                    unverified_ids.add(rec.evidence_id)
                    stage_partial = True
        else:
            valid_ev_ids = {rec.evidence_id for rec in evidence_records}

        verification_summary = _summarize_verification(ver_reports)

        # Stage 5: B2.4 16-slot Payment Red-Flag Framework
        flag_result: PaymentFlagEvaluationResult | None = None
        if run_flags:
            try:
                flag_result = self._flag_service.assess_from_results(
                    investigation_id=inv_id,
                    payment_result=payment_result,
                    visual_result=visual_result,
                    available_evidence_ids=valid_ev_ids,
                    corrupted_evidence_ids=corrupted_ids,
                )
                if flag_result.framework_status == "FAILED":
                    stage_partial = True
            except Exception as exc:
                stage_partial = True
                errors.append(f"B2_4_FLAGS_FAILED: {exc}")

        # Stage 6: Deterministic Manifest Generation (with optional Ed25519 signing)
        manifest = None
        manifest_path: str | None = None
        sig_status = "NOT_CONFIGURED"
        if generate_manifest and evidence_records:
            try:
                manifest, manifest_path = build_manifest(
                    self._store,
                    inv_id,
                    evidence_records,
                    audit_logger=self._audit,
                    signature_provider=self._signature_provider,
                )
                sig_status = manifest.signature_status
            except (EvidenceSecurityError, EvidenceConflictError, EvidenceStorageError, OSError) as exc:
                stage_partial = True
                errors.append(f"MANIFEST_FAILED: {exc}")

        overall = PipelineStatus.PARTIAL if (stage_partial or errors) else PipelineStatus.COMPLETED

        return PersonBPipelineResult(
            investigation_id=inv_id,
            overall_status=overall,
            website_investigation=website_result,
            infrastructure=infra_result,
            payment_extraction=payment_result,
            visual_payment_analysis=visual_result,
            payment_flag_assessments=flag_result,
            unified_indicators=unified_indicators,
            evidence_records=evidence_records,
            manifest=manifest,
            manifest_path=manifest_path,
            signature_status=sig_status,
            evidence_verification=verification_summary,
            audit_summary=self._read_audit_summary(inv_id),
            errors=errors,
            limitations=list(PIPELINE_LIMITATIONS),
            started_at=started_at,
            completed_at=utc_now(),
        )

    def _read_audit_summary(self, investigation_id: UUID) -> AuditSummary:
        try:
            events = self._audit.read_events(investigation_id)
        except (EvidenceSecurityError, EvidenceStorageError, OSError) as exc:
            return AuditSummary(note=f"Audit log unreadable: {exc}"[:256])
        chain_ok, chain_issues, _ = self._audit.verify_audit_chain(investigation_id)
        actions = sorted({e.action.value for e in events})
        return AuditSummary(
            event_count=len(events),
            actions_recorded=actions,
            chain_verified=chain_ok,
            chain_issues=chain_issues[:20],
        )
