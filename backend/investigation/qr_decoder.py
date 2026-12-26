"""Local in-memory QR-code detector and decoder using OpenCV (Phase B2.3).

Strictly offline and passive: never opens URLs, never invokes OS URI handlers,
never writes temporary files, and enforces strict byte/pixel/dimension/count bounds.
"""

from __future__ import annotations

import io
import re
from urllib.parse import urlsplit
from uuid import UUID

import cv2
import numpy as np
from PIL import Image, UnidentifiedImageError

from backend.investigation.qr_models import (
    MAX_QR_PAYLOAD_LEN,
    BoundingBox,
    QrBatchResult,
    QrDecodeError,
    QrDecodeResult,
    QrDecodeStatus,
    QrPayloadType,
    utc_now,
)

DEFAULT_MAX_IMAGE_BYTES = 10_000_000
DEFAULT_MAX_IMAGE_PIXELS = 20_000_000
DEFAULT_MAX_DIMENSION = 8192
DEFAULT_MAX_QR_RESULTS = 20

URI_SCHEME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*://")
ALLOWED_IMAGE_FORMATS = frozenset({"PNG", "JPEG", "WEBP", "BMP", "TIFF"})


def classify_qr_payload(payload: str) -> QrPayloadType:
    """Classify decoded QR payload neutrally without opening or executing it."""
    stripped = payload.strip()
    if not stripped:
        return QrPayloadType.UNKNOWN

    lowered = stripped.lower()
    if lowered.startswith("upi://pay?") or lowered == "upi://pay":
        return QrPayloadType.UPI_URI

    parsed = urlsplit(stripped)
    scheme = parsed.scheme.lower()
    if scheme == "https" and parsed.hostname:
        return QrPayloadType.HTTPS_URL
    if scheme == "http" and parsed.hostname:
        return QrPayloadType.HTTP_URL
    if URI_SCHEME_RE.match(stripped):
        return QrPayloadType.OTHER_URI
    return QrPayloadType.TEXT


def validate_image_bytes(
    image_bytes: bytes,
    *,
    max_image_bytes: int = DEFAULT_MAX_IMAGE_BYTES,
    max_image_pixels: int = DEFAULT_MAX_IMAGE_PIXELS,
    max_dimension: int = DEFAULT_MAX_DIMENSION,
) -> tuple[tuple[int, int, str] | None, QrDecodeError | None]:
    """Validate encoded size, format, dimensions, and pixel count via Pillow header check."""
    if not image_bytes:
        return None, QrDecodeError(code="EMPTY_IMAGE", message="Image bytes are empty.")
    if len(image_bytes) > max_image_bytes:
        return None, QrDecodeError(
            code="IMAGE_TOO_LARGE",
            message=f"Image size ({len(image_bytes)} bytes) exceeds max ({max_image_bytes}).",
        )

    # Avoid mutating global Image.MAX_IMAGE_PIXELS; Pillow's default guard remains intact
    # while we enforce stricter caller-configured bounds from lazy header metadata.
    try:
        with Image.open(io.BytesIO(image_bytes)) as img:
            width, height = img.size
            fmt = (img.format or "").upper()
    except Image.DecompressionBombError as exc:
        return None, QrDecodeError(code="IMAGE_PIXEL_LIMIT", message=str(exc))
    except (UnidentifiedImageError, OSError, ValueError) as exc:
        return None, QrDecodeError(
            code="INVALID_OR_CORRUPT_IMAGE",
            message=f"Unable to parse image header: {exc}",
        )

    if fmt not in ALLOWED_IMAGE_FORMATS:
        return None, QrDecodeError(
            code="UNSUPPORTED_IMAGE_FORMAT",
            message=f"Unsupported image format: {fmt or 'unknown'}",
        )
    if width <= 0 or height <= 0:
        return None, QrDecodeError(code="INVALID_IMAGE_DIMENSIONS", message="Non-positive image size.")
    if width > max_dimension or height > max_dimension:
        return None, QrDecodeError(
            code="IMAGE_DIMENSION_LIMIT",
            message=f"Image dimensions ({width}x{height}) exceed max dimension ({max_dimension}).",
        )
    if width * height > max_image_pixels:
        return None, QrDecodeError(
            code="IMAGE_PIXEL_LIMIT",
            message=f"Image pixel count ({width * height}) exceeds max ({max_image_pixels}).",
        )
    return (width, height, fmt), None


def _points_to_bbox(points: np.ndarray | None, img_w: int, img_h: int) -> BoundingBox | None:
    if points is None:
        return None
    pts = np.asarray(points).reshape(-1, 2)
    if pts.size == 0:
        return None
    x_min = max(0, min(img_w, int(np.floor(pts[:, 0].min()))))
    y_min = max(0, min(img_h, int(np.floor(pts[:, 1].min()))))
    x_max = max(x_min, min(img_w, int(np.ceil(pts[:, 0].max()))))
    y_max = max(y_min, min(img_h, int(np.ceil(pts[:, 1].max()))))
    return BoundingBox(x=x_min, y=y_min, width=x_max - x_min, height=y_max - y_min)


def decode_qr_from_bytes(
    *,
    investigation_id: UUID,
    image_bytes: bytes,
    source_evidence_id: UUID | None = None,
    max_image_bytes: int = DEFAULT_MAX_IMAGE_BYTES,
    max_image_pixels: int = DEFAULT_MAX_IMAGE_PIXELS,
    max_dimension: int = DEFAULT_MAX_DIMENSION,
    max_results: int = DEFAULT_MAX_QR_RESULTS,
    max_payload_len: int = MAX_QR_PAYLOAD_LEN,
) -> QrBatchResult:
    """Detect and decode one or more QR codes from local image bytes in memory."""
    decoder_version = str(getattr(cv2, "__version__", "unknown"))
    errors: list[QrDecodeError] = []

    dims, err = validate_image_bytes(
        image_bytes,
        max_image_bytes=max_image_bytes,
        max_image_pixels=max_image_pixels,
        max_dimension=max_dimension,
    )
    if err is not None or dims is None:
        return QrBatchResult(
            investigation_id=investigation_id,
            source_evidence_id=source_evidence_id,
            decode_status=QrDecodeStatus.REJECTED,
            errors=[err] if err is not None else [],
            decoder_version=decoder_version,
            decoded_at=utc_now(),
        )

    img_w, img_h, _ = dims
    arr = np.frombuffer(image_bytes, dtype=np.uint8)
    mat = cv2.imdecode(arr, cv2.IMREAD_COLOR)
    if mat is None:
        return QrBatchResult(
            investigation_id=investigation_id,
            source_evidence_id=source_evidence_id,
            decode_status=QrDecodeStatus.FAILED,
            errors=[
                QrDecodeError(
                    code="OPENCV_DECODE_FAILED",
                    message="OpenCV failed to decode image bytes.",
                )
            ],
            decoder_version=decoder_version,
            decoded_at=utc_now(),
        )

    detector = cv2.QRCodeDetector()
    raw_items: list[tuple[str, np.ndarray | None]] = []

    # Try multi-QR decoding first; fall back to single-QR if multi returns nothing.
    try:
        retval, decoded_info, points, _ = detector.detectAndDecodeMulti(mat)
        if retval and decoded_info:
            for idx, payload in enumerate(decoded_info):
                pts = points[idx] if points is not None and idx < len(points) else None
                raw_items.append((payload or "", pts))
    except cv2.error as exc:
        errors.append(QrDecodeError(code="MULTI_QR_ERROR", message=str(exc)))

    if not any(p for p, _ in raw_items):
        try:
            payload, single_pts, _ = detector.detectAndDecode(mat)
            if payload:
                raw_items = [(payload, single_pts)]
        except cv2.error as exc:
            errors.append(QrDecodeError(code="SINGLE_QR_ERROR", message=str(exc)))

    results: list[QrDecodeResult] = []
    seen_payloads: set[str] = set()
    now = utc_now()

    for idx, (payload, pts) in enumerate(raw_items):
        if len(results) >= max_results:
            errors.append(
                QrDecodeError(
                    code="QR_COUNT_LIMIT_REACHED",
                    message=f"Truncated QR results at max_results={max_results}.",
                )
            )
            break

        if not payload:
            errors.append(
                QrDecodeError(
                    code="QR_UNDECODABLE",
                    message=f"Detected QR region {idx} could not be decoded.",
                )
            )
            continue

        if len(payload) > max_payload_len:
            errors.append(
                QrDecodeError(
                    code="QR_PAYLOAD_TOO_LONG",
                    message=f"QR payload length ({len(payload)}) exceeds max ({max_payload_len}).",
                )
            )
            continue

        is_dup = payload in seen_payloads
        seen_payloads.add(payload)
        payload_type = classify_qr_payload(payload)
        qr_meta: dict[str, str | int | float | bool | None] = {
            "duplicate_in_image": is_dup,
            "image_size": f"{img_w}x{img_h}",
            "auto_navigated": False,
        }
        # Annotate decoded HTTP/HTTPS URLs with passive syntax & literal-IP SSRF status without fetching.
        if payload_type in (QrPayloadType.HTTP_URL, QrPayloadType.HTTPS_URL):
            import ipaddress

            from backend.investigation.url_safety import UrlSafetyError, is_ip_blocked, normalize_url

            try:
                norm = normalize_url(payload)
                qr_meta["normalized_url"] = norm[:256]
                qr_meta["url_syntax_safe"] = True
                host = urlsplit(norm).hostname or ""
                try:
                    ipaddress.ip_address(host)
                    blocked, reason = is_ip_blocked(host)
                    if blocked:
                        qr_meta["url_syntax_safe"] = False
                        qr_meta["url_safety_error"] = reason or "SSRF_BLOCKED"
                except ValueError:
                    pass
            except UrlSafetyError as exc:
                qr_meta["url_syntax_safe"] = False
                qr_meta["url_safety_error"] = exc.code
        results.append(
            QrDecodeResult(
                investigation_id=investigation_id,
                source_evidence_id=source_evidence_id,
                payload=payload,
                payload_type=payload_type,
                decode_status=QrDecodeStatus.DECODED,
                bounding_box=_points_to_bbox(pts, img_w, img_h),
                decoder_version=decoder_version,
                decoded_at=now,
                metadata=qr_meta,
            )
        )

    if results:
        status = QrDecodeStatus.DECODED
    elif errors and any(e.code in ("MULTI_QR_ERROR", "SINGLE_QR_ERROR", "QR_PAYLOAD_TOO_LONG") for e in errors):
        status = QrDecodeStatus.FAILED
    else:
        status = QrDecodeStatus.NO_QR_FOUND

    return QrBatchResult(
        investigation_id=investigation_id,
        source_evidence_id=source_evidence_id,
        decode_status=status,
        results=results,
        errors=errors,
        decoder_version=decoder_version,
        decoded_at=now,
    )
