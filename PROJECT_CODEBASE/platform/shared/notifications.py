"""Shared tenant-scoped transactional notification outbox and claim-before-I/O dispatcher (FR-036 / FR-037 / C04)."""

from __future__ import annotations

import ipaddress
import json
from typing import Any
from urllib.parse import urlparse
import uuid

import httpx


def validate_webhook_target_url(target_ref: str) -> None:
    """Reject non-HTTP(S) schemes and metadata / link-local SSRF targets."""
    parsed = urlparse(str(target_ref or "").strip())
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ValueError("Notification webhook target_ref must be a valid http(s) URL.")
    host = parsed.hostname.lower()
    if host in ("metadata.google.internal", "metadata.goog") or host.endswith(".internal"):
        raise ValueError(f"SSRF guard blocked internal metadata host '{host}'.")
    try:
        ip = ipaddress.ip_address(host)
        if ip.is_link_local or ip.is_multicast or ip.is_unspecified:
            raise ValueError(f"SSRF guard blocked link-local/disallowed IP '{host}'.")
    except ValueError as exc:
        if str(exc).startswith("SSRF guard"):
            raise


async def enqueue_incident_notification(
    conn: Any,
    *,
    incident_id: str | uuid.UUID,
    app_id: str,
    event_type: str,
    payload: dict[str, Any],
    dedupe_key: str,
    tenant_id: str | None = None,
) -> tuple[str | None, int]:
    """Transactionally enqueue outbox_events + tenant-scoped notification_deliveries with dedupe."""
    resolved_tenant = tenant_id
    if not resolved_tenant:
        resolved_tenant = await conn.fetchval(
            "SELECT tenant_id FROM applications WHERE application_id = $1 LIMIT 1",
            app_id,
        ) or "tenant-default"

    ev_id = uuid.uuid4()
    inserted_ev = await conn.fetchval(
        """
        INSERT INTO outbox_events (
            event_id, aggregate_type, aggregate_id, event_type, payload_json, status, dedupe_key
        )
        VALUES ($1, 'Incident', $2, $3, $4::jsonb, 'PENDING', $5)
        ON CONFLICT (dedupe_key) WHERE dedupe_key IS NOT NULL
        DO NOTHING
        RETURNING event_id
        """,
        ev_id,
        str(incident_id),
        event_type,
        json.dumps({"tenant_id": resolved_tenant, **payload}, default=str),
        dedupe_key[:160],
    )
    if inserted_ev is None:
        return None, 0

    channels = await conn.fetch(
        """
        SELECT channel_id
        FROM notification_channels
        WHERE tenant_id = $1 AND enabled = TRUE
        ORDER BY channel_id
        """,
        resolved_tenant,
    )
    queued = 0
    inc_uuid = uuid.UUID(str(incident_id)) if not isinstance(incident_id, uuid.UUID) else incident_id
    for ch in channels:
        del_id = await conn.fetchval(
            """
            INSERT INTO notification_deliveries (event_id, channel_id, incident_id, status)
            VALUES ($1, $2, $3, 'QUEUED')
            ON CONFLICT (event_id, channel_id) DO NOTHING
            RETURNING delivery_id
            """,
            inserted_ev,
            ch["channel_id"],
            inc_uuid,
        )
        if del_id is not None:
            queued += 1

    if queued == 0:
        await conn.execute(
            """
            UPDATE outbox_events
            SET status = 'DISPATCHED', dispatched_utc = NOW()
            WHERE event_id = $1 AND status = 'PENDING'
            """,
            inserted_ev,
        )
    return str(inserted_ev), queued


async def dispatch_pending_deliveries(
    db: Any,
    *,
    limit: int = 20,
    max_attempts: int = 3,
    respect_backoff: bool = False,
) -> list[dict[str, Any]]:
    """Claim due deliveries before HTTP I/O, send with stable delivery keys, and settle state cleanly."""
    backoff_clause = (
        "AND (d.status = 'QUEUED' OR d.updated_at_utc <= NOW() - ((POWER(2, LEAST(COALESCE(d.attempts, 1), 4))::text || ' seconds')::interval))"
        if respect_backoff
        else ""
    )
    rows = await db.fetch(
        f"""
        WITH claimed AS (
            SELECT d.delivery_id
            FROM notification_deliveries d
            JOIN notification_channels c ON c.channel_id = d.channel_id
            WHERE d.status IN ('QUEUED', 'RETRY_PENDING')
              AND c.enabled = TRUE
              {backoff_clause}
            ORDER BY d.created_at_utc ASC
            LIMIT {int(limit)}
            FOR UPDATE OF d SKIP LOCKED
        ),
        updated AS (
            UPDATE notification_deliveries d
            SET status = 'IN_FLIGHT',
                attempts = COALESCE(d.attempts, 0) + 1,
                updated_at_utc = NOW()
            FROM claimed
            WHERE d.delivery_id = claimed.delivery_id
            RETURNING d.delivery_id, d.event_id, d.incident_id, d.channel_id, d.attempts
        )
        SELECT u.delivery_id, u.event_id, u.incident_id, u.attempts,
               c.target_ref, c.channel_type, e.event_type, e.payload_json
        FROM updated u
        JOIN notification_channels c ON c.channel_id = u.channel_id
        JOIN outbox_events e ON e.event_id = u.event_id
        """
    )
    if not rows:
        return []

    results: list[dict[str, Any]] = []
    touched_events: set[Any] = set()
    async with httpx.AsyncClient(timeout=3.0) as client:
        for r in rows:
            did = r["delivery_id"]
            ev_id = r["event_id"]
            attempts = int(r["attempts"] or 1)
            delivery_key = f"delivery-{did}-event-{ev_id}"
            touched_events.add(ev_id)

            if r["channel_type"] in ("WEBHOOK", "SLACK_WEBHOOK"):
                try:
                    validate_webhook_target_url(str(r["target_ref"]))
                except ValueError as exc:
                    await db.execute(
                        """
                        UPDATE notification_deliveries
                        SET status = 'FAILED', error_class = 'SSRF_BLOCKED', last_response = $2, updated_at_utc = NOW()
                        WHERE delivery_id = $1 AND status = 'IN_FLIGHT'
                        """,
                        did,
                        str(exc),
                    )
                    results.append({"delivery_id": str(did), "status": "FAILED", "error": str(exc), "attempts": attempts})
                    continue

            try:
                raw_payload = r["payload_json"]
                if isinstance(raw_payload, str):
                    try:
                        raw_payload = json.loads(raw_payload)
                    except json.JSONDecodeError:
                        pass
                resp = await client.post(
                    r["target_ref"],
                    headers={
                        "X-AIOps-Delivery-Key": delivery_key,
                        "Idempotency-Key": delivery_key,
                    },
                    json={
                        "delivery_id": str(did),
                        "delivery_key": delivery_key,
                        "event_id": ev_id if isinstance(ev_id, int) else str(ev_id),
                        "event_type": r["event_type"],
                        "payload": raw_payload,
                    },
                )
                ok = 200 <= resp.status_code < 300
                retryable = resp.status_code >= 500 or resp.status_code == 429
                if ok:
                    status = "SENT"
                    err_cls = None
                elif retryable:
                    status = "RETRY_PENDING" if attempts < max_attempts else "DEAD_LETTER"
                    err_cls = "PLT-02"
                else:
                    status = "FAILED"
                    err_cls = "PLT-02"
                await db.execute(
                    """
                    UPDATE notification_deliveries
                    SET status = $2::varchar,
                        error_class = $3,
                        last_response = $4,
                        updated_at_utc = NOW()
                    WHERE delivery_id = $1 AND status = 'IN_FLIGHT'
                    """,
                    did,
                    status,
                    err_cls,
                    f"HTTP {resp.status_code}",
                )
                results.append(
                    {"delivery_id": str(did), "status": status, "code": resp.status_code, "attempts": attempts}
                )
            except (httpx.ReadTimeout, httpx.RemoteProtocolError) as exc:
                status = "RETRY_PENDING" if attempts < max_attempts else "OUTCOME_UNKNOWN"
                await db.execute(
                    """
                    UPDATE notification_deliveries
                    SET status = $2::varchar,
                        error_class = 'AMBIGUOUS_DELIVERY',
                        last_response = $3,
                        updated_at_utc = NOW()
                    WHERE delivery_id = $1 AND status = 'IN_FLIGHT'
                    """,
                    did,
                    status,
                    f"{type(exc).__name__}: {exc}",
                )
                results.append({"delivery_id": str(did), "status": status, "error": str(exc), "attempts": attempts})
            except Exception as exc:
                status = "RETRY_PENDING" if attempts < max_attempts else "DEAD_LETTER"
                await db.execute(
                    """
                    UPDATE notification_deliveries
                    SET status = $2::varchar,
                        error_class = 'PLT-02',
                        last_response = $3,
                        updated_at_utc = NOW()
                    WHERE delivery_id = $1 AND status = 'IN_FLIGHT'
                    """,
                    did,
                    status,
                    f"{type(exc).__name__}: {exc}",
                )
                results.append({"delivery_id": str(did), "status": status, "error": str(exc), "attempts": attempts})

    for ev_id in touched_events:
        pending = await db.fetchval(
            """
            SELECT COUNT(*) FROM notification_deliveries
            WHERE event_id = $1 AND status IN ('QUEUED', 'IN_FLIGHT', 'RETRY_PENDING')
            """,
            ev_id,
        )
        if int(pending or 0) == 0:
            failed = await db.fetchval(
                """
                SELECT COUNT(*) FROM notification_deliveries
                WHERE event_id = $1 AND status IN ('FAILED', 'OUTCOME_UNKNOWN', 'DEAD_LETTER')
                """,
                ev_id,
            )
            ev_status = "FAILED" if int(failed or 0) > 0 else "DISPATCHED"
            await db.execute(
                """
                UPDATE outbox_events
                SET status = $2::varchar,
                    attempts = attempts + 1,
                    dispatched_utc = CASE WHEN $2::text = 'DISPATCHED' THEN NOW() ELSE dispatched_utc END
                WHERE event_id = $1
                """,
                ev_id,
                ev_status,
            )
    return results
