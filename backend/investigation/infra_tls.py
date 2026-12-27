"""Passive TLS certificate collector pinning connections to validated IP literals."""

from __future__ import annotations

import hashlib
import socket
import ssl
from datetime import datetime, timezone

import certifi
from cryptography import x509
from cryptography.x509.oid import ExtensionOID

from backend.investigation.infra_models import (
    TlsCertificateRecord,
    TlsValidationStatus,
    utc_now,
)
from backend.investigation.url_safety import DEFAULT_SAFETY_POLICY, NetworkSafetyPolicy, is_ip_blocked


def _parse_der_certificate(
    der_bytes: bytes,
    *,
    hostname: str,
    port: int,
    tls_version: str | None,
    validation_status: TlsValidationStatus,
    validation_detail: str | None,
) -> TlsCertificateRecord:
    cert = x509.load_der_x509_certificate(der_bytes)
    subject = cert.subject.rfc4514_string()[:512]
    issuer = cert.issuer.rfc4514_string()[:512]
    san_list: list[str] = []
    try:
        san_ext = cert.extensions.get_extension_for_oid(ExtensionOID.SUBJECT_ALTERNATIVE_NAME)
        san_list = [str(name)[:255] for name in san_ext.value.get_values_for_type(x509.DNSName)][:200]  # type: ignore[attr-defined]
    except x509.ExtensionNotFound:
        san_list = []

    sig_alg = None
    try:
        sig_alg = cert.signature_algorithm_oid._name[:128]
    except Exception:
        sig_alg = None

    valid_from = getattr(cert, "not_valid_before_utc", None) or cert.not_valid_before.replace(tzinfo=timezone.utc)
    valid_until = getattr(cert, "not_valid_after_utc", None) or cert.not_valid_after.replace(tzinfo=timezone.utc)
    fingerprint = hashlib.sha256(der_bytes).hexdigest()

    return TlsCertificateRecord(
        hostname=hostname,
        port=port,
        subject=subject,
        issuer=issuer,
        san_list=san_list,
        valid_from=valid_from,
        valid_until=valid_until,
        serial_number=format(cert.serial_number, "x")[:128],
        sha256_fingerprint=fingerprint,
        signature_algorithm=sig_alg,
        tls_version=tls_version,
        validation_status=validation_status,
        validation_detail=validation_detail,
        collected_at=utc_now(),
    )


def _classify_ssl_error(exc: ssl.SSLCertVerificationError) -> TlsValidationStatus:
    msg = str(exc).lower()
    if "has expired" in msg or "expired" in msg:
        return TlsValidationStatus.EXPIRED
    if "not yet valid" in msg:
        return TlsValidationStatus.NOT_YET_VALID
    if "hostname mismatch" in msg or "doesn't match" in msg or "ip address mismatch" in msg:
        return TlsValidationStatus.HOSTNAME_MISMATCH
    return TlsValidationStatus.VERIFICATION_FAILED


def _connect_and_fetch_der(
    pinned_ip: str,
    port: int,
    hostname: str,
    *,
    timeout_seconds: float,
    verify: bool,
) -> tuple[bytes, str | None]:
    if verify:
        # Windows installs some public roots only on demand, so its store alone rejects valid sites.
        ctx = ssl.create_default_context()
        ctx.load_verify_locations(cafile=certifi.where())
    else:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE

    # Connect directly to the validated IP literal — zero second DNS lookup — while preserving SNI.
    with socket.create_connection((pinned_ip, port), timeout=timeout_seconds) as raw_sock:
        with ctx.wrap_socket(raw_sock, server_hostname=hostname) as tls_sock:
            der_bytes = tls_sock.getpeercert(binary_form=True)
            tls_version = tls_sock.version()
            if not der_bytes:
                raise ssl.SSLError("No peer certificate presented.")
            return der_bytes, tls_version


def collect_tls_certificate(
    hostname: str,
    pinned_ip: str,
    *,
    port: int = 443,
    timeout_seconds: float = 5.0,
    policy: NetworkSafetyPolicy = DEFAULT_SAFETY_POLICY,
) -> TlsCertificateRecord:
    """Passively inspect a TLS peer certificate using a pinned validated IP and SNI."""
    blocked, reason = is_ip_blocked(pinned_ip, policy=policy)
    if blocked:
        return TlsCertificateRecord(
            hostname=hostname,
            port=port,
            validation_status=TlsValidationStatus.UNAVAILABLE,
            validation_detail=f"SSRF_BLOCKED: {reason}"[:512],
            collected_at=utc_now(),
        )

    try:
        der_bytes, tls_version = _connect_and_fetch_der(
            pinned_ip, port, hostname, timeout_seconds=timeout_seconds, verify=True
        )
        return _parse_der_certificate(
            der_bytes,
            hostname=hostname,
            port=port,
            tls_version=tls_version,
            validation_status=TlsValidationStatus.VALID,
            validation_detail=None,
        )
    except ssl.SSLCertVerificationError as ver_exc:
        status = _classify_ssl_error(ver_exc)
        detail = str(ver_exc)[:512]
        # Perform read-only unverified handshake solely to record certificate metadata & precise reason.
        try:
            der_bytes, tls_version = _connect_and_fetch_der(
                pinned_ip, port, hostname, timeout_seconds=timeout_seconds, verify=False
            )
            record = _parse_der_certificate(
                der_bytes,
                hostname=hostname,
                port=port,
                tls_version=tls_version,
                validation_status=status,
                validation_detail=detail,
            )
            # Cross-check date window explicitly when generic verification error occurs.
            now = datetime.now(timezone.utc)
            if record.valid_until is not None and record.valid_until < now:
                return record.model_copy(update={"validation_status": TlsValidationStatus.EXPIRED})
            if record.valid_from is not None and record.valid_from > now:
                return record.model_copy(
                    update={"validation_status": TlsValidationStatus.NOT_YET_VALID}
                )
            return record
        except Exception:
            return TlsCertificateRecord(
                hostname=hostname,
                port=port,
                validation_status=status,
                validation_detail=detail,
                collected_at=utc_now(),
            )
    except (OSError, ssl.SSLError, TimeoutError) as exc:
        return TlsCertificateRecord(
            hostname=hostname,
            port=port,
            validation_status=TlsValidationStatus.UNAVAILABLE,
            validation_detail=str(exc)[:512],
            collected_at=utc_now(),
        )
