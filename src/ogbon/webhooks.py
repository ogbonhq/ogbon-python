"""Check that a webhook came from Ogbon.

Ogbon signs each webhook with your endpoint's signing secret (``whsec_...``) and sends::

    Ogbon-Signature: t=1765290000,v1=<hex HMAC-SHA256 of "t.body">
"""

from __future__ import annotations

import hashlib
import hmac
import json
import time
from typing import Any, Dict, List, Optional, Tuple, Union

from ._errors import SignatureVerificationError

SIGNATURE_HEADER = "Ogbon-Signature"
DEFAULT_TOLERANCE = 300


def _to_bytes(payload: Union[str, bytes, bytearray]) -> bytes:
    return payload.encode("utf-8") if isinstance(payload, str) else bytes(payload)


def parse_signature_header(header: str) -> Tuple[Optional[int], List[str]]:
    timestamp: Optional[int] = None
    signatures: List[str] = []
    for part in header.split(","):
        key, sep, value = part.partition("=")
        if not sep:
            continue
        key, value = key.strip(), value.strip()
        if key == "t":
            try:
                timestamp = int(value)
            except ValueError:
                timestamp = None
        elif key == "v1":
            signatures.append(value.lower())
    return timestamp, signatures


def compute_signature(secret: str, timestamp: int, payload: Union[str, bytes, bytearray]) -> str:
    signed = f"{timestamp}.".encode("utf-8") + _to_bytes(payload)
    return hmac.new(secret.encode("utf-8"), signed, hashlib.sha256).hexdigest()


def verify(
    payload: Union[str, bytes, bytearray],
    signature: Optional[str],
    secret: str,
    *,
    tolerance: int = DEFAULT_TOLERANCE,
    now: Optional[int] = None,
) -> Dict[str, Any]:
    """Check a webhook's signature and return its event.

    Pass the raw request body exactly as it arrived, the ``Ogbon-Signature`` header and your endpoint's signing
    secret. Raises :class:`SignatureVerificationError` if the webhook isn't from Ogbon or is older than
    ``tolerance`` seconds (``0`` turns the age check off).
    """
    if not secret:
        raise SignatureVerificationError("Pass your webhook signing secret.", code="missing_secret")
    if not signature:
        raise SignatureVerificationError(f"The {SIGNATURE_HEADER} header is missing.", code="missing_signature")

    timestamp, signatures = parse_signature_header(signature)
    if timestamp is None or not signatures:
        raise SignatureVerificationError(
            f"The {SIGNATURE_HEADER} header is not in the form t=...,v1=...", code="malformed_signature"
        )

    current = int(time.time()) if now is None else now
    if tolerance > 0 and abs(current - timestamp) > tolerance:
        raise SignatureVerificationError("The webhook is too old. Check your server's clock.", code="timestamp_out_of_range")

    expected = compute_signature(secret, timestamp, payload)
    if not any(hmac.compare_digest(sig, expected) for sig in signatures):
        raise SignatureVerificationError(
            "The webhook signature doesn't match. Check the signing secret and that the body is raw.",
            code="invalid_signature",
        )

    try:
        event = json.loads(_to_bytes(payload).decode("utf-8"))
    except (ValueError, UnicodeDecodeError) as exc:
        raise SignatureVerificationError("The webhook body is not JSON.", code="invalid_body") from exc
    if not isinstance(event, dict):
        raise SignatureVerificationError("The webhook body is not a JSON object.", code="invalid_body")
    return event
