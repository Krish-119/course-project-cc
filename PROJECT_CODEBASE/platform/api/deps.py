"""Shared FastAPI dependencies: error envelope, cursor pagination, idempotency, and audit logging."""

from __future__ import annotations

import base64
from datetime import datetime
import json
from typing import Any
from uuid import UUID

import asyncpg
from fastapi import Request

from shared.db import DatabasePool
from shared.models import sha256_hex
from shared.security import redact_dict


class APIError(Exception):
    """Structured API error rendered in the standard {error: {...}} envelope."""

    def __init__(
        self,
        status_code: int,
        code: str,
        message: str,
        retryable: bool = False,
    ) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.code = code
        self.message = message
        self.retryable = retryable


def get_db(request: Request) -> DatabasePool:
    return request.app.state.db


def get_request_id(request: Request) -> str:
    return getattr(request.state, "request_id", "req_unknown")


def parse_uuid(value: str, field_name: str = "id") -> UUID:
    try:
        return UUID(value)
    except (ValueError, TypeError) as exc:
        raise APIError(422, "INVALID_UUID", f"Invalid UUID for {field_name}: {value}") from exc


def encode_cursor(ts: datetime, item_id: str | int | UUID) -> str:
    payload = json.dumps({"t": ts.isoformat(), "i": str(item_id)}, separators=(",", ":")).encode("utf-8")
    return base64.urlsafe_b64encode(payload).decode("ascii")


def decode_cursor(cursor: str | None) -> tuple[datetime, str] | None:
    if not cursor:
        return None
    try:
        raw = base64.urlsafe_b64decode(cursor.encode("ascii"))
        obj = json.loads(raw.decode("utf-8"))
        return datetime.fromisoformat(obj["t"]), str(obj["i"])
    except Exception as exc:
        raise APIError(422, "INVALID_CURSOR", "Malformed pagination cursor.") from exc


async def write_audit_event(
    conn_or_db: asyncpg.Connection | DatabasePool,
    *,
    actor_id: str,
    actor_role: str,
    action: str,
    target_type: str,
    target_id: str,
    outcome: str,
    request_id: str,
    metadata: dict[str, Any] | None = None,
) -> None:
    """Append an immutable, secret-redacted row to audit_events (BR-22)."""
    safe_meta = redact_dict(metadata or {})
    query = """
        INSERT INTO audit_events (
            actor_id, actor_role, action, target_type, target_id,
            outcome, request_id, metadata_json
        )
        VALUES ($1, $2, $3, $4, $5, $6, $7, $8::jsonb)
    """
    args = (
        str(actor_id),
        actor_role,
        action,
        target_type,
        str(target_id),
        outcome,
        request_id,
        json.dumps(safe_meta, default=str),
    )
    if isinstance(conn_or_db, DatabasePool):
        await conn_or_db.execute(query, *args)
    else:
        await conn_or_db.execute(query, *args)


async def check_idempotency(
    conn: asyncpg.Connection,
    *,
    scope: str,
    idempotency_key: str | None,
    payload: Any,
) -> tuple[str, dict[str, Any] | None, int | None]:
    """Check idempotency store; returns (request_hash, cached_body, cached_status) or raises 400/409."""
    if not idempotency_key or not idempotency_key.strip():
        raise APIError(422, "MISSING_IDEMPOTENCY_KEY", "Idempotency-Key header is required.")
    key = idempotency_key.strip()
    req_hash = sha256_hex(payload)
    row = await conn.fetchrow(
        """
        SELECT request_hash, status_code, response_json
        FROM api_idempotency_keys
        WHERE scope = $1 AND idempotency_key = $2
        """,
        scope,
        key,
    )
    if row is None:
        return req_hash, None, None
    if row["request_hash"] != req_hash:
        raise APIError(
            409,
            "IDEMPOTENCY_KEY_CONFLICT",
            "Idempotency-Key was already used with a different request payload.",
        )
    resp_data = row["response_json"]
    if isinstance(resp_data, str):
        resp_data = json.loads(resp_data)
    return req_hash, resp_data, int(row["status_code"])


async def save_idempotency(
    conn: asyncpg.Connection,
    *,
    scope: str,
    idempotency_key: str,
    request_hash: str,
    status_code: int,
    response_body: dict[str, Any],
) -> None:
    await conn.execute(
        """
        INSERT INTO api_idempotency_keys (scope, idempotency_key, request_hash, status_code, response_json)
        VALUES ($1, $2, $3, $4, $5::jsonb)
        ON CONFLICT (scope, idempotency_key) DO NOTHING
        """,
        scope,
        idempotency_key.strip(),
        request_hash,
        status_code,
        json.dumps(response_body, default=str),
    )


def serialize_record(row: asyncpg.Record) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in dict(row).items():
        if isinstance(v, UUID):
            out[k] = str(v)
        elif isinstance(v, datetime):
            out[k] = v.isoformat()
        else:
            out[k] = v
    return out


async def approval_evidence_time(conn, incident_id, analysis_id):
    return await conn.fetchval("""
        SELECT LEAST(ar.analysis_cutoff_utc, COALESCE(j.window_end_utc, (dj.payload_json->>'window_end_utc')::timestamptz, ar.analysis_cutoff_utc))
        FROM analysis_runs ar
        LEFT JOIN analysis_jobs j ON j.job_id = ar.job_id
        LEFT JOIN durable_jobs dj ON dj.job_id = ar.durable_job_id
        WHERE ar.incident_id = $1 AND ar.analysis_id = $2 AND ar.decision = 'DIAGNOSED'
          AND ar.analysis_id = (SELECT analysis_id FROM analysis_runs
              WHERE incident_id = $1 ORDER BY created_at_utc DESC LIMIT 1)
        """, incident_id, analysis_id)
