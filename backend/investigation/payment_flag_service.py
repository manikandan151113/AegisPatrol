"""Service integration connecting B2.2, B2.3, and the 16-slot B2.4 red-flag framework."""

from __future__ import annotations

from pathlib import Path
from uuid import UUID

from backend.evidence import EvidenceStore, VerificationStatus
from backend.investigation.models import InvestigationResult
from backend.investigation.payment_flag_engine import PaymentFlagEngine
from backend.investigation.payment_flag_models import PaymentFlagEvaluationResult
from backend.investigation.payment_flag_registry import PaymentFlagRegistry
from backend.investigation.payment_models import ExtractionStatus, PaymentExtractionResult
from backend.investigation.payment_service import PaymentExtractionService
from backend.investigation.visual_payment_service import VisualPaymentResult, VisualPaymentService


class PaymentFlagService:
    """Orchestrates deterministic 16-slot payment red-flag assessments over Person B outputs."""

    def __init__(
        self,
        *,
        registry: PaymentFlagRegistry | None = None,
        evidence_store: EvidenceStore | None = None,
        payment_service: PaymentExtractionService | None = None,
        visual_service: VisualPaymentService | None = None,
    ) -> None:
        self._registry = registry if registry is not None else PaymentFlagRegistry()
        self._engine = PaymentFlagEngine(self._registry)
        self._store = evidence_store
        self._payment_service = payment_service
        self._visual_service = visual_service

    @property
    def registry(self) -> PaymentFlagRegistry:
        return self._registry

    @property
    def evidence_root(self) -> Path | None:
        """Return configured EvidenceStore root if present."""
        return self._store.root if self._store is not None else None

    @property
    def nested_evidence_roots(self) -> tuple[tuple[str, Path], ...]:
        """Return read-only roots for injected nested payment and visual services."""
        roots: list[tuple[str, Path]] = []
        if self._payment_service is not None and self._payment_service.evidence_root is not None:
            roots.append(("flag_service.payment_service", self._payment_service.evidence_root))
        if self._visual_service is not None:
            roots.append(("flag_service.visual_service", self._visual_service.evidence_root))
        return tuple(roots)

    def assess_from_results(
        self,
        *,
        investigation_id: UUID,
        payment_result: PaymentExtractionResult | None = None,
        visual_result: VisualPaymentResult | None = None,
        available_evidence_ids: set[UUID] | None = None,
        corrupted_evidence_ids: set[UUID] | None = None,
    ) -> PaymentFlagEvaluationResult:
        """Assess all 16 slots from existing B2.2 and/or B2.3 results.

        Evidence IDs are trusted ONLY when supplied explicitly as verified in
        available_evidence_ids or backed by an explicit VerificationStatus.VERIFIED
        report (when available_evidence_ids is None). Missing verification reports
        (source_verification is None) are never promoted to VERIFIED.
        """
        upstream_errors: list[str] = []
        explicit_set_supplied = available_evidence_ids is not None
        valid_ev: set[UUID] = set(available_evidence_ids or ())
        corrupted_ev: set[UUID] = set(corrupted_evidence_ids or ())
        unverified_ev: set[UUID] = set()

        if payment_result is not None:
            if payment_result.investigation_id != investigation_id:
                upstream_errors.append(
                    f"CROSS_INVESTIGATION_PAYMENT_RESULT: expected={investigation_id}, "
                    f"actual={payment_result.investigation_id}"
                )
            else:
                p_ver = payment_result.source_verification
                if p_ver is not None:
                    if p_ver.investigation_id != investigation_id:
                        upstream_errors.append(
                            f"CROSS_INVESTIGATION_VERIFICATION_REPORT: payment report "
                            f"{p_ver.evidence_id} belongs to {p_ver.investigation_id}, "
                            f"not {investigation_id}"
                        )
                        unverified_ev.add(p_ver.evidence_id)
                    elif p_ver.status == VerificationStatus.CORRUPTED:
                        corrupted_ev.add(p_ver.evidence_id)
                    elif p_ver.status == VerificationStatus.UNVERIFIED:
                        unverified_ev.add(p_ver.evidence_id)
                    elif p_ver.status == VerificationStatus.VERIFIED and not explicit_set_supplied:
                        valid_ev.add(p_ver.evidence_id)
                for err in payment_result.errors:
                    upstream_errors.append(f"PAYMENT_{err.code}: {err.message}")
                    if "CORRUPTED" in err.code and err.evidence_id is not None:
                        corrupted_ev.add(err.evidence_id)
                    elif "UNVERIFIED" in err.code and err.evidence_id is not None:
                        unverified_ev.add(err.evidence_id)
                if payment_result.extraction_status == ExtractionStatus.FAILED:
                    upstream_errors.append("PAYMENT_EXTRACTION_FAILED")

        if visual_result is not None:
            if visual_result.investigation_id != investigation_id:
                upstream_errors.append(
                    f"CROSS_INVESTIGATION_VISUAL_RESULT: expected={investigation_id}, "
                    f"actual={visual_result.investigation_id}"
                )
                if visual_result.source_evidence_id is not None:
                    unverified_ev.add(visual_result.source_evidence_id)
            else:
                v_ver = visual_result.source_verification
                if v_ver is not None:
                    if v_ver.investigation_id != investigation_id:
                        upstream_errors.append(
                            f"CROSS_INVESTIGATION_VERIFICATION_REPORT: visual report "
                            f"{v_ver.evidence_id} belongs to {v_ver.investigation_id}, "
                            f"not {investigation_id}"
                        )
                        unverified_ev.add(v_ver.evidence_id)
                        if visual_result.source_evidence_id is not None:
                            unverified_ev.add(visual_result.source_evidence_id)
                    elif (
                        visual_result.source_evidence_id is not None
                        and v_ver.evidence_id != visual_result.source_evidence_id
                    ):
                        upstream_errors.append(
                            f"VERIFICATION_EVIDENCE_ID_MISMATCH: expected="
                            f"{visual_result.source_evidence_id}, actual={v_ver.evidence_id}"
                        )
                        unverified_ev.add(visual_result.source_evidence_id)
                    elif v_ver.status == VerificationStatus.CORRUPTED:
                        corrupted_ev.add(v_ver.evidence_id)
                    elif v_ver.status == VerificationStatus.UNVERIFIED:
                        unverified_ev.add(v_ver.evidence_id)
                    elif (
                        v_ver.status == VerificationStatus.VERIFIED
                        and not explicit_set_supplied
                    ):
                        valid_ev.add(v_ver.evidence_id)
                for err_msg in visual_result.errors:
                    upstream_errors.append(err_msg)
                    if (
                        err_msg.startswith("SOURCE_SCREENSHOT_CORRUPTED")
                        and visual_result.source_evidence_id is not None
                    ):
                        corrupted_ev.add(visual_result.source_evidence_id)
                    elif (
                        err_msg.startswith("SOURCE_SCREENSHOT_UNVERIFIED")
                        and visual_result.source_evidence_id is not None
                    ):
                        unverified_ev.add(visual_result.source_evidence_id)

        valid_ev -= corrupted_ev
        valid_ev -= unverified_ev

        return self._engine.evaluate(
            investigation_id=investigation_id,
            payment_result=payment_result,
            visual_result=visual_result,
            available_evidence_ids=valid_ev,
            corrupted_evidence_ids=corrupted_ev,
            upstream_errors=upstream_errors,
        )

    def assess_investigation(
        self,
        investigation: InvestigationResult,
        *,
        run_visual: bool = True,
    ) -> PaymentFlagEvaluationResult:
        """Run upstream B2.2/B2.3 services if configured, then evaluate all 16 slots."""
        pay_svc = self._payment_service or PaymentExtractionService(evidence_store=self._store)
        payment_result = pay_svc.extract_from_investigation(
            investigation,
            verify_source_evidence=self._store is not None,
        )

        visual_result: VisualPaymentResult | None = None
        if run_visual and self._visual_service is not None:
            visual_result = self._visual_service.process_investigation(investigation)

        # Trust only IDs backed by explicit VerificationStatus.VERIFIED reports matching investigation_id.
        verified_ev: set[UUID] = set()
        if (
            payment_result.source_verification is not None
            and payment_result.source_verification.status == VerificationStatus.VERIFIED
            and payment_result.source_verification.investigation_id == investigation.investigation_id
        ):
            verified_ev.add(payment_result.source_verification.evidence_id)
        if (
            visual_result is not None
            and visual_result.source_verification is not None
            and visual_result.source_verification.status == VerificationStatus.VERIFIED
            and visual_result.source_verification.investigation_id == investigation.investigation_id
        ):
            verified_ev.add(visual_result.source_verification.evidence_id)

        return self.assess_from_results(
            investigation_id=investigation.investigation_id,
            payment_result=payment_result,
            visual_result=visual_result,
            available_evidence_ids=verified_ev,
        )
