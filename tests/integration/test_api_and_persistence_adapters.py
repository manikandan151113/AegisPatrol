"""Integration tests for OCR capability, QR safety, 16-slot validator, API/DB adapters, and pipeline."""

from __future__ import annotations

import asyncio
import json
import shutil
from pathlib import Path
from typing import Any
from uuid import uuid4

import httpx
import pytest

from backend.evidence import (
    Ed25519SignatureProvider,
    EvidenceStore,
    PublicKeyRing,
    generate_ed25519_keypair,
    verify_manifest,
)
from backend.investigation.api_adapter import InvestigationApiController
from backend.investigation.infra_models import TlsCertificateRecord, TlsValidationStatus
from backend.investigation.infra_rdap import RdapClient
from backend.investigation.infra_service import InfrastructureInvestigationService
from backend.investigation.models import (
    CollectionStatus,
    InvestigationRequest,
    WebsiteAccessState,
)
from backend.investigation.ocr_extractor import detect_ocr_capability, extract_text_with_ocr
from backend.investigation.ocr_models import OcrStatus
from backend.investigation.payment_flag_registry import (
    PaymentFlagEvaluatorInput,
    PaymentFlagEvaluatorOutput,
    validate_configuration_bundle_json,
)
from backend.investigation.payment_flag_models import FlagAssessmentStatus
from backend.investigation.persistence_adapter import (
    PersistenceError,
    SqlAlchemySessionAdapter,
    build_persistence_bundle,
    map_collection_status_to_contract,
)
from backend.investigation.person_b_pipeline import PersonBPipeline
from backend.investigation.pipeline_models import PipelineStatus
from backend.investigation.qr_decoder import decode_qr_from_bytes
from tests.integration.test_person_b_pipeline import QR_FIXTURES, _FakeOcrRunner, _FakeWebsiteService

FIXTURES_FLAGS = Path(__file__).resolve().parent.parent / "fixtures" / "payment_flags"


def test_ocr_capability_detection_and_conditional_real_smoke() -> None:
    missing_wrapper = detect_ocr_capability(wrapper_loader=lambda: (None, "missing"))
    assert missing_wrapper["available"] is False
    assert missing_wrapper["status"] == OcrStatus.OCR_WRAPPER_UNAVAILABLE.value

    missing_bin = detect_ocr_capability(configured_tesseract_cmd="Z:\\no\\tesseract.exe")
    assert missing_bin["available"] is False
    assert missing_bin["status"] == OcrStatus.OCR_ENGINE_UNAVAILABLE.value

    if shutil.which("tesseract") is None:
        pytest.skip("Real Tesseract executable not installed on this host (environment-blocked).")
    real_res = extract_text_with_ocr(
        investigation_id=uuid4(),
        image_bytes=(QR_FIXTURES / "blank.png").read_bytes(),
    )
    assert real_res.extraction_status in (OcrStatus.COMPLETED, OcrStatus.NO_TEXT)


def test_real_tesseract_extracts_rendered_text_and_preserves_provenance() -> None:
    """Real Tesseract OCR test over a high-contrast synthetic text image (zero mocks)."""
    import io

    from PIL import Image, ImageDraw, ImageFont

    # Always verify failure behavior when executable path is invalid/unavailable.
    inv_id = uuid4()
    ev_id = uuid4()
    src_url = "https://synthetic-ocr.example.test/pay"
    img = Image.new("RGB", (900, 180), "white")
    font = ImageFont.load_default(size=48)
    draw = ImageDraw.Draw(img)
    draw.text((40, 60), "AEGIS PAY DEMO UPI 1234", fill="black", font=font)
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    img_bytes = buf.getvalue()

    missing_res = extract_text_with_ocr(
        investigation_id=inv_id,
        source_evidence_id=ev_id,
        source_url=src_url,
        image_bytes=img_bytes,
        configured_tesseract_cmd="Z:\\nonexistent\\tesseract.exe",
    )
    assert missing_res.extraction_status == OcrStatus.OCR_ENGINE_UNAVAILABLE
    assert missing_res.investigation_id == inv_id
    assert missing_res.source_evidence_id == ev_id
    assert missing_res.source_url == src_url

    if shutil.which("tesseract") is None:
        pytest.skip("Real Tesseract executable not installed on this host (environment-blocked).")

    real_res = extract_text_with_ocr(
        investigation_id=inv_id,
        source_evidence_id=ev_id,
        source_url=src_url,
        image_bytes=img_bytes,
    )
    assert real_res.extraction_status == OcrStatus.COMPLETED
    assert real_res.investigation_id == inv_id
    assert real_res.source_evidence_id == ev_id
    assert real_res.source_url == src_url
    normalized = " ".join(real_res.extracted_text.upper().split())
    for token in ("AEGIS", "PAY", "DEMO", "UPI", "1234"):
        assert token in normalized, f"Expected token {token!r} in OCR output {normalized!r}"


def test_qr_decoded_url_is_never_auto_navigated_and_flags_private_ip(monkeypatch: pytest.MonkeyPatch) -> None:
    import cv2

    monkeypatch.setattr(
        cv2.QRCodeDetector,
        "detectAndDecodeMulti",
        lambda self, img: (True, ["http://127.0.0.1/admin"], [None], None),
    )
    res = decode_qr_from_bytes(
        investigation_id=uuid4(),
        image_bytes=(QR_FIXTURES / "blank.png").read_bytes(),
    )
    assert len(res.results) == 1
    meta = res.results[0].metadata
    assert meta["auto_navigated"] is False
    assert meta["url_syntax_safe"] is False


def test_16_slot_validator_distinguishes_partial_and_full_readiness() -> None:
    class _NoopEval:
        def evaluate(self, data: PaymentFlagEvaluatorInput) -> PaymentFlagEvaluatorOutput:
            return PaymentFlagEvaluatorOutput(status=FlagAssessmentStatus.NOT_ASSESSABLE, reason="NOOP")

    synth_raw = (FIXTURES_FLAGS / "synthetic_configuration.json").read_text(encoding="utf-8")
    ok_partial, issues_p, rep_p = validate_configuration_bundle_json(
        synth_raw,
        evaluators={"synthetic_upi_present": _NoopEval()},
        require_all_16_slots=False,
    )
    assert ok_partial is True and issues_p == []
    assert rep_p["all_16_slots_configured"] is False
    assert rep_p["unconfigured_count"] == 14

    ok_strict, issues_s, _ = validate_configuration_bundle_json(
        synth_raw,
        evaluators={"synthetic_upi_present": _NoopEval()},
        require_all_16_slots=True,
    )
    assert ok_strict is False and any("INCOMPLETE_16_SLOT_CONFIGURATION" in i for i in issues_s)

    template = json.loads(synth_raw)["slots"][0]
    all_16 = [
        dict(template, slot_id=f"PAYMENT_SLOT_{i:02d}", official_criterion_id=f"SYN_{i:02d}")
        for i in range(1, 17)
    ]
    ok_full, issues_f, rep_f = validate_configuration_bundle_json(
        json.dumps({"schema_version": "1.0", "slots": all_16}),
        evaluators={"synthetic_upi_present": _NoopEval()},
        require_all_16_slots=True,
    )
    assert ok_full is True and issues_f == []
    assert rep_f["all_16_slots_configured"] is True
    assert rep_f["configured_count"] == 16

    # Verify import_config_file rejects incomplete bundles atomically and audits rejections.
    from backend.evidence import AuditLogger
    from backend.investigation.payment_flag_registry import PaymentFlagConfigError, PaymentFlagRegistry

    tmp_ev_root = Path(__file__).resolve().parents[1] / "fixtures" / "payment_flags" / "synthetic_configuration.json"
    import tempfile

    with tempfile.TemporaryDirectory() as td:
        ev_store = EvidenceStore(evidence_root=Path(td))
        audit = AuditLogger(ev_store)
        inv_id = uuid4()
        reg = PaymentFlagRegistry(evaluators={"synthetic_upi_present": _NoopEval()})
        with pytest.raises(PaymentFlagConfigError, match="INCOMPLETE_16_SLOT_CONFIGURATION"):
            reg.import_config_file(
                tmp_ev_root,
                require_all_16_slots=True,
                audit_logger=audit,
                investigation_id=inv_id,
            )
        assert reg.readiness_report()["unconfigured_count"] == 16
        events = audit.read_events(inv_id)
        assert len(events) == 1 and events[0].action.value == "EVIDENCE_ACCESS_FAILED"
        ok_imp = reg.import_config_file(tmp_ev_root, require_all_16_slots=False)
        assert ok_imp["configured_count"] == 1


@pytest.mark.asyncio
async def test_api_controller_pipeline_infra_signing_and_db_adapter(tmp_path: Path) -> None:
    store = EvidenceStore(evidence_root=tmp_path)
    priv, pub_pem, _ = generate_ed25519_keypair()
    signer = Ed25519SignatureProvider(priv, key_id="pipe-k1")
    ring = PublicKeyRing()
    ring.register_public_key_pem("pipe-k1", pub_pem)

    infra = InfrastructureInvestigationService(
        evidence_store=store,
        dns_query_fn=lambda d, r, t: (["93.184.216.34"], 120) if r == "A" else ([], None),
        rdap_client=RdapClient(
            rate_limit_seconds=0.0,
            max_retries=0,
            resolver=lambda h, p: ["93.184.216.34"],
            transport=httpx.MockTransport(lambda req: httpx.Response(200, json={"status": ["active"]})),
        ),
        tls_collector=lambda h, ip, port, timeout, pol: TlsCertificateRecord(
            hostname=h,
            port=port,
            sha256_fingerprint="b" * 64,
            validation_status=TlsValidationStatus.VALID,
        ),
    )
    ws = _FakeWebsiteService(
        store,
        html_bytes=b"<html><body>demo@upi</body></html>",
        screenshot_bytes=(QR_FIXTURES / "qr_upi.png").read_bytes(),
        visible_text="demo@upi",
    )
    pipeline = PersonBPipeline(
        evidence_store=store,
        website_service=ws,  # type: ignore[arg-type]
        infra_service=infra,
        ocr_runner=_FakeOcrRunner("demo@upi"),
        signature_provider=signer,
        max_concurrent_investigations=1,
    )

    committed: list[object] = []

    class _FakeQuery:
        def __init__(self, rows: list[Any]) -> None:
            self._rows = rows

        def filter(self, *args: Any) -> _FakeQuery:
            return self

        def first(self) -> Any:
            return self._rows[0] if self._rows else None

        def all(self) -> list[Any]:
            return list(self._rows)

    class _FakeSession:
        def __init__(self, fail_commit: bool = False) -> None:
            self._fail = fail_commit
            self.rolled_back = False
            self.closed = False

        def add(self, obj: Any) -> None:
            committed.append(obj)

        def query(self, model: Any) -> _FakeQuery:
            # No pre-existing rows matching arbitrary missing UUIDs.
            return _FakeQuery([])

        def commit(self) -> None:
            if self._fail:
                raise RuntimeError("disk full")

        def rollback(self) -> None:
            self.rolled_back = True

        def close(self) -> None:
            self.closed = True

    class _ModelBase:
        id = "id"
        investigation_id = "investigation_id"

        def __init__(self, **kw: Any) -> None:
            self.__dict__.update(kw)

    class _FakeInvModel(_ModelBase):
        pass

    class _FakeFindingModel(_ModelBase):
        pass

    class _FakeEvidenceModel(_ModelBase):
        pass

    adapter = SqlAlchemySessionAdapter(
        lambda: _FakeSession(False),
        investigation_model=_FakeInvModel,
        finding_model=_FakeFindingModel,
        evidence_model=_FakeEvidenceModel,
    )
    controller = InvestigationApiController(pipeline, persistence=adapter)

    # Validation error
    st_bad, body_bad = await controller.create_investigation({"target_url": ""})
    assert st_bad == 422 and body_bad["error"]["code"] == "VALIDATION_ERROR"

    # Full end-to-end controller create + detail read
    st_ok, body_ok = await controller.create_investigation(
        {"indicator_id": str(uuid4()), "target_url": "https://shop.example.test/"}
    )
    assert st_ok == 200
    assert body_ok["status"] == "COMPLETED"
    inv_id = body_ok["investigation_id"]

    st_det, det = await controller.get_investigation(inv_id)
    assert st_det == 200
    assert det["signature_status"] == "SIGNED"
    assert len(det["infrastructure_findings"]) >= 2
    assert len(det["payment_findings"]) == 16
    assert len(det["evidence"]) == 6  # html + screenshot + payment json + dns + whois + tls
    assert len(committed) > 0

    # Verify manifest signature independently
    cached = controller._results[next(iter(controller._results))]
    assert cached.manifest is not None
    assert cached.audit_summary.chain_verified is True
    assert verify_manifest(store, cached.manifest, signature_keyring=ring, require_signature=True)[0] is True

    # Invalid & missing UUID
    assert (await controller.get_investigation("not-a-uuid"))[0] == 422
    assert (await controller.get_investigation(str(uuid4())))[0] == 404

    # DB failure returns 500 (never fake success!)
    failing_adapter = SqlAlchemySessionAdapter(
        lambda: _FakeSession(True),
        investigation_model=lambda **kw: kw,
        finding_model=lambda **kw: kw,
        evidence_model=lambda **kw: kw,
    )
    fail_ctrl = InvestigationApiController(pipeline, persistence=failing_adapter)
    st_err, err_body = await fail_ctrl.create_investigation(
        {"indicator_id": str(uuid4()), "target_url": "https://shop.example.test/"}
    )
    assert st_err == 500 and err_body["error"]["code"] == "INTERNAL_ERROR"
    assert map_collection_status_to_contract(CollectionStatus.RUNNING) == "IN_PROGRESS"
    assert isinstance(PersistenceError("x"), Exception)


def test_website_access_state_classification() -> None:
    from backend.investigation.browser import _classify_website_access_state

    assert _classify_website_access_state(http_status=401, content_type="text/html", captcha_detected=False, visible_text="Login", has_errors=False) == WebsiteAccessState.AUTH_REQUIRED
    assert _classify_website_access_state(http_status=410, content_type="text/html", captcha_detected=False, visible_text="Gone", has_errors=False) == WebsiteAccessState.EXPIRED_OR_GONE
    assert _classify_website_access_state(http_status=403, content_type="text/html", captcha_detected=False, visible_text="Not available in your country", has_errors=False) == WebsiteAccessState.GEO_RESTRICTED
    assert _classify_website_access_state(http_status=200, content_type="application/pdf", captcha_detected=False, visible_text="x", has_errors=False) == WebsiteAccessState.UNSUPPORTED_CONTENT
    assert _classify_website_access_state(http_status=200, content_type="text/html", captcha_detected=False, visible_text="   ", has_errors=False) == WebsiteAccessState.EMPTY_PAGE
    assert _classify_website_access_state(http_status=200, content_type="text/html", captcha_detected=True, visible_text="captcha", has_errors=False) == WebsiteAccessState.CAPTCHA_PROTECTED
