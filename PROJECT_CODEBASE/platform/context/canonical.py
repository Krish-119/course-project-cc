"""RFC 8785 canonical JSON serialization and SHA-256 context digest utilities."""

from __future__ import annotations

import hashlib
import json
import math
from typing import Any


def _normalize_value(value: Any) -> Any:
    """Normalize floats and nested structures deterministically for RFC 8785 hashing."""
    if isinstance(value, dict):
        return {str(k): _normalize_value(v) for k, v in sorted(value.items(), key=lambda kv: str(kv[0]))}
    if isinstance(value, list):
        return [_normalize_value(v) for v in value]
    if isinstance(value, float):
        if math.isnan(value) or math.isinf(value):
            raise ValueError("Non-finite float cannot be canonically hashed")
        if value == 0.0:
            return 0.0
        return round(value, 8)
    return value


def canonical_json_bytes(payload: dict[str, Any], exclude_digest: bool = True) -> bytes:
    """Serialize payload using deterministic RFC 8785-compatible canonical JSON."""
    data = {
        k: v
        for k, v in payload.items()
        if not (exclude_digest and k == "context_digest")
    }
    normalized = _normalize_value(data)
    encoded = json.dumps(
        normalized,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    )
    return encoded.encode("utf-8")


def compute_context_digest(payload: dict[str, Any]) -> str:
    """Compute `sha256:<64-hex>` over canonical JSON excluding `context_digest`."""
    digest = hashlib.sha256(canonical_json_bytes(payload, exclude_digest=True)).hexdigest()
    return f"sha256:{digest}"


def verify_context_digest(payload: dict[str, Any]) -> bool:
    """Return True iff payload's `context_digest` matches its canonical SHA-256."""
    expected = payload.get("context_digest")
    if not isinstance(expected, str):
        return False
    return compute_context_digest(payload) == expected
