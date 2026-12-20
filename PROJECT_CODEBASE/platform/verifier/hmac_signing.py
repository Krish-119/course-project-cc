"""HMAC-SHA256 canonical signing and verification for verifier receipts.

Byte-compatible with platform/shared/security.py and docs/11 §11.3:
    X-AIOps-Signature: hmac-sha256=<64-char-lowercase-hex>
"""

from __future__ import annotations

import hashlib
import hmac
import json
from typing import Any

SIGNATURE_HEADER = "X-AIOps-Signature"
SIGNATURE_PREFIX = "hmac-sha256="


def canonical_json_bytes(payload: Any) -> bytes:
    """Deterministic JSON encoding matching shared.models.canonical_json_bytes."""
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str).encode("utf-8")


def sign_receipt(payload: bytes | dict[str, Any], secret: str) -> tuple[bytes, str, str]:
    """Sign a verification receipt payload with HMAC-SHA256.

    Returns (canonical_body_bytes, hex_digest, header_value).
    """
    if not secret:
        raise ValueError("VERIFIER_HMAC_SECRET must be non-empty")
    raw = bytes(payload) if isinstance(payload, (bytes, bytearray)) else canonical_json_bytes(payload)
    digest = hmac.new(secret.encode("utf-8"), raw, hashlib.sha256).hexdigest()
    return raw, digest, f"{SIGNATURE_PREFIX}{digest}"


def verify_receipt_signature(
    payload: bytes | dict[str, Any], signature_header: str, secret: str
) -> bool:
    """Constant-time verification accepting raw 64-hex or 'hmac-sha256=<hex>'."""
    if not signature_header or not secret:
        return False
    provided = signature_header.strip()
    if provided.startswith(SIGNATURE_PREFIX):
        provided = provided[len(SIGNATURE_PREFIX) :].strip()
    if len(provided) != 64:
        return False
    _, expected, _ = sign_receipt(payload, secret)
    return hmac.compare_digest(expected, provided.lower())
