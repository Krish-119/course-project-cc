"""Password hashing (bcrypt), JWT session tokens, HMAC-SHA256 signing, and secret redaction."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import hashlib
import hmac
import re
from typing import Any

import bcrypt
import jwt

from .models import canonical_json_bytes

SENSITIVE_KEYS = frozenset(
    {
        "password",
        "password_hash",
        "authorization",
        "cookie",
        "set-cookie",
        "token",
        "access_token",
        "secret",
        "hmac_secret",
        "x-csrf-token",
    }
)


def hash_password(password: str) -> str:
    """Hash a plaintext password using bcrypt (Python 3.12/3.13 compatible)."""
    pw_bytes = password.encode("utf-8")
    salt = bcrypt.gensalt(rounds=12)
    return bcrypt.hashpw(pw_bytes, salt).decode("utf-8")


def verify_password(password: str, password_hash: str) -> bool:
    try:
        return bcrypt.checkpw(password.encode("utf-8"), password_hash.encode("utf-8"))
    except (ValueError, TypeError):
        return False


def create_access_token(
    *,
    user_id: str,
    username: str,
    role: str,
    secret: str,
    algorithm: str = "HS256",
    expire_minutes: int = 480,
) -> str:
    now = datetime.now(timezone.utc)
    payload = {
        "sub": str(user_id),
        "username": username,
        "role": role,
        "iat": int(now.timestamp()),
        "exp": int((now + timedelta(minutes=expire_minutes)).timestamp()),
    }
    return jwt.encode(payload, secret, algorithm=algorithm)


def decode_access_token(token: str, *, secret: str, algorithm: str = "HS256") -> dict[str, Any]:
    return jwt.decode(token, secret, algorithms=[algorithm])


def sign_hmac_sha256(payload: bytes | dict[str, Any], secret: str) -> str:
    """Return lowercase hex HMAC-SHA256 digest over raw bytes or canonical JSON."""
    raw = payload if isinstance(payload, (bytes, bytearray)) else canonical_json_bytes(payload)
    return hmac.new(secret.encode("utf-8"), raw, hashlib.sha256).hexdigest()


def verify_hmac_sha256(payload: bytes | dict[str, Any], signature_header: str, secret: str) -> bool:
    """Constant-time verification accepting raw hex or 'hmac-sha256=<hex>' format."""
    if not signature_header:
        return False
    provided = signature_header.strip()
    if provided.startswith("hmac-sha256="):
        provided = provided.split("=", 1)[1].strip()
    if len(provided) != 64:
        return False
    expected = sign_hmac_sha256(payload, secret)
    return hmac.compare_digest(expected, provided.lower())


_SECRET_TEXT_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"(Bearer\s+)[A-Za-z0-9._~+/=-]+", re.IGNORECASE), r"\1[REDACTED]"),
    (re.compile(r"([a-z][a-z0-9+.-]*://[^:\s/]+:)[^@\s/]+(@)", re.IGNORECASE), r"\1[REDACTED]\2"),
    (re.compile(r"((?:password|passwd|secret|token|api_key|apikey|hmac_secret)\s*[:=]\s*)[^\s,;'\"]+", re.IGNORECASE), r"\1[REDACTED]"),
)


def redact_text(text: str) -> str:
    """Scrub inline Bearer tokens, URL passwords, and key=value secrets from text."""
    cleaned = text
    for pat, repl in _SECRET_TEXT_PATTERNS:
        cleaned = pat.sub(repl, cleaned)
    return cleaned


def redact_dict(data: Any) -> Any:
    """Recursively scrub credentials, cookies, tokens, and secrets before logging/auditing."""
    if isinstance(data, dict):
        return {
            k: ("[REDACTED]" if k.lower() in SENSITIVE_KEYS else redact_dict(v))
            for k, v in data.items()
        }
    if isinstance(data, list):
        return [redact_dict(item) for item in data]
    if isinstance(data, str):
        return redact_text(data)
    return data
