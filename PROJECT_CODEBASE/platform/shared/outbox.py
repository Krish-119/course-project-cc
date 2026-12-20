"""Transactional outbox, idempotent consumer receipts, and fenced SKIP LOCKED durable_jobs (W3)."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json
from typing import Any

RETRYABLE_ERROR_CLASSES = {"TRANSIENT", "DEPENDENCY_UNAVAILABLE", "RATE_LIMITED"}


async def append_outbox_event(
    conn: Any,
    *,
    aggregate_type: str,
    aggregate_id: str,
    event_type: str,
    payload: dict[str, Any],
) -> str:
    row = await conn.fetchrow(
        """
        INSERT INTO outbox_events (aggregate_type, aggregate_id, event_type, payload_json, status)
        VALUES ($1, $2, $3, $4::text::jsonb, 'PENDING')
        RETURNING event_id
        """,
        aggregate_type,
        aggregate_id,
        event_type,
        json.dumps(payload),
    )
    return str(row["event_id"])


async def record_consumer_receipt(conn: Any, *, event_id: str, consumer_name: str) -> bool:
    """Return True if this consumer has NOT processed event_id yet; False if duplicate replay."""
    res = await conn.fetchrow(
        """
        INSERT INTO consumer_receipts (event_id, consumer_name)
        VALUES ($1::uuid, $2)
        ON CONFLICT (event_id, consumer_name) DO NOTHING
        RETURNING event_id
        """,
        event_id,
        consumer_name,
    )
    return res is not None


async def enqueue_durable_job(
    conn: Any,
    *,
    dedupe_key: str,
    job_type: str,
    aggregate_type: str,
    aggregate_id: str,
    payload: dict[str, Any],
    priority: int = 50,
    max_attempts: int = 3,
) -> tuple[str, bool]:
    """Idempotently enqueue work; returns (job_id, created_new)."""
    async with conn.transaction():
        row = await conn.fetchrow(
            """
            INSERT INTO durable_jobs (
                dedupe_key, job_type, aggregate_type, aggregate_id,
                payload_json, priority, max_attempts
            )
            VALUES ($1, $2, $3, $4, $5::text::jsonb, $6, $7)
            ON CONFLICT (dedupe_key) DO NOTHING
            RETURNING job_id
            """,
            dedupe_key,
            job_type,
            aggregate_type,
            aggregate_id,
            json.dumps(payload),
            priority,
            max_attempts,
        )
        if row:
            return str(row["job_id"]), True
        existing = await conn.fetchrow(
            "SELECT job_id FROM durable_jobs WHERE dedupe_key = $1", dedupe_key
        )
        return str(existing["job_id"]), False


async def claim_next_durable_job(
    conn: Any,
    *,
    worker_id: str,
    job_type: str | None = None,
    lease_seconds: int = 60,
) -> dict[str, Any] | None:
    """Atomically reclaim/dead-letter exhausted leases and claim next eligible job (C03 / S8-09)."""
    async with conn.transaction():
        # C03: Exhausted RUNNING leases whose attempt budget reached max_attempts move atomically to DEAD_LETTER
        await conn.execute(
            """
            UPDATE durable_jobs
            SET state = 'DEAD_LETTER',
                lease_owner = NULL,
                lease_until_utc = NULL,
                error_class = COALESCE(error_class, 'PERMANENT'),
                error_message = COALESCE(error_message, 'LEASE_EXPIRED_MAX_ATTEMPTS: lease expired after exhausting max_attempts'),
                updated_at_utc = NOW()
            WHERE state = 'RUNNING'
              AND lease_until_utc < NOW()
              AND attempts >= max_attempts
              AND ($1::text IS NULL OR job_type = $1)
            """,
            job_type,
        )

        row = await conn.fetchrow(
            """
            SELECT job_id, job_type, aggregate_type, aggregate_id, payload_json,
                   priority, state, attempts, max_attempts, lease_generation
            FROM durable_jobs
            WHERE (
                (state IN ('QUEUED', 'RETRY_PENDING') AND scheduled_at_utc <= NOW())
                OR (state = 'RUNNING' AND lease_until_utc < NOW())
            )
            AND attempts < max_attempts
            AND ($1::text IS NULL OR job_type = $1)
            ORDER BY priority DESC, scheduled_at_utc ASC
            LIMIT 1
            FOR UPDATE SKIP LOCKED
            """,
            job_type,
        )
        if not row:
            return None

        updated = await conn.fetchrow(
            """
            UPDATE durable_jobs
            SET state = 'RUNNING',
                lease_owner = $2,
                lease_generation = lease_generation + 1,
                lease_until_utc = NOW() + ($3 || ' seconds')::interval,
                attempts = attempts + 1,
                updated_at_utc = NOW()
            WHERE job_id = $1::uuid
              AND lease_generation = $4
              AND attempts < max_attempts
            RETURNING job_id, job_type, aggregate_type, aggregate_id, payload_json,
                      attempts, max_attempts, lease_owner, lease_generation, lease_until_utc
            """,
            row["job_id"],
            worker_id,
            str(lease_seconds),
            row["lease_generation"],
        )
        return dict(updated) if updated else None


async def finish_durable_job_in_tx(
    conn: Any,
    *,
    job_id: str,
    lease_owner: str,
    lease_generation: int,
    success: bool,
    error_class: str | None = None,
    error_message: str | None = None,
    backoff_seconds: int = 5,
    require_unexpired: bool = True,
) -> bool:
    """Lock & validate live ownership inside caller's active transaction, then complete or classify failure."""
    row = await conn.fetchrow(
        """
        SELECT attempts, max_attempts, lease_until_utc
        FROM durable_jobs
        WHERE job_id = $1::uuid
          AND lease_owner = $2
          AND lease_generation = $3
          AND state = 'RUNNING'
        FOR UPDATE
        """,
        job_id,
        lease_owner,
        lease_generation,
    )
    if not row:
        return False  # Fenced out by lease reassignment or completion!
    if require_unexpired and row["lease_until_utc"] is not None:
        is_fresh = await conn.fetchval(
            "SELECT lease_until_utc >= NOW() FROM durable_jobs WHERE job_id = $1::uuid",
            job_id,
        )
        if not is_fresh:
            return False

    if success:
        await conn.execute(
            """
            UPDATE durable_jobs
            SET state = 'SUCCEEDED', error_class = NULL, error_message = NULL, updated_at_utc = NOW()
            WHERE job_id = $1::uuid AND lease_owner = $2 AND lease_generation = $3 AND state = 'RUNNING'
            """,
            job_id,
            lease_owner,
            lease_generation,
        )
        return True

    eclass = error_class or "PERMANENT"
    if eclass == "AMBIGUOUS_EXTERNAL_OUTCOME":
        next_state = "RECONCILING"
        sched = datetime.now(timezone.utc)
    elif eclass in RETRYABLE_ERROR_CLASSES and int(row["attempts"]) < int(row["max_attempts"]):
        next_state = "RETRY_PENDING"
        sched = datetime.now(timezone.utc) + timedelta(seconds=backoff_seconds * int(row["attempts"]))
    else:
        next_state = "DEAD_LETTER"
        sched = datetime.now(timezone.utc)

    await conn.execute(
        """
        UPDATE durable_jobs
        SET state = $4,
            error_class = $5,
            error_message = $6,
            scheduled_at_utc = $7,
            updated_at_utc = NOW()
        WHERE job_id = $1::uuid AND lease_owner = $2 AND lease_generation = $3 AND state = 'RUNNING'
        """,
        job_id,
        lease_owner,
        lease_generation,
        next_state,
        eclass,
        error_message,
        sched,
    )
    return True


async def finish_durable_job(
    conn: Any,
    *,
    job_id: str,
    lease_owner: str,
    lease_generation: int,
    success: bool,
    error_class: str | None = None,
    error_message: str | None = None,
    backoff_seconds: int = 5,
    require_unexpired: bool = True,
) -> bool:
    """Complete or classify failure using strict (job_id, lease_owner, lease_generation) fencing."""
    async with conn.transaction():
        return await finish_durable_job_in_tx(
            conn,
            job_id=job_id,
            lease_owner=lease_owner,
            lease_generation=lease_generation,
            success=success,
            error_class=error_class,
            error_message=error_message,
            backoff_seconds=backoff_seconds,
            require_unexpired=require_unexpired,
        )
