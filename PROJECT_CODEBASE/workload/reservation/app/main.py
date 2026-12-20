"""Reservation Service (Authoritative Atomic Idempotent Writer) — Port 8003."""

from __future__ import annotations

import hashlib
import math
import os
import time
from typing import Any
from uuid import UUID

import psycopg
from fastapi import FastAPI, Header, HTTPException, Request, Response
from opentelemetry.trace import SpanKind, Status, StatusCode
from pydantic import BaseModel, Field
from sqlalchemy import create_engine, event, text
from sqlalchemy.exc import IntegrityError, OperationalError, SQLAlchemyError, TimeoutError as SATimeoutError

from common.telemetry import (
    DB_POOL_ACQUIRE_DURATION_SECONDS,
    DB_POOL_CHECKED_OUT,
    DB_POOL_SIZE_CONFIGURED,
    init_telemetry,
    log_event,
)

SERVICE_NAME = "reservation-service"

DB_HOST = os.getenv("APP_DB_HOST", "app-postgres")
DB_PORT = int(os.getenv("APP_DB_PORT", "5432"))
DB_NAME = os.getenv("APP_DB_NAME", "app_db")
DB_USER = os.getenv("APP_DB_USER", "app_writer")
DB_PASSWORD = os.getenv("APP_DB_PASSWORD", "dev_app_writer_change_me")
def _parse_pool_int(name: str, default: str, *, minimum: int) -> int:
    raw = os.getenv(name, default)
    try:
        val = int(raw)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"INVALID_{name}:{raw}") from exc
    if val < minimum:
        raise ValueError(f"INVALID_{name}:{val}")
    return val


def _parse_pool_float(name: str, default: str, *, minimum_exclusive: float) -> float:
    raw = os.getenv(name, default)
    try:
        val = float(raw)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"INVALID_{name}:{raw}") from exc
    if not math.isfinite(val) or val <= minimum_exclusive:
        raise ValueError(f"INVALID_{name}:{val}")
    return val


_ALLOWED_POOL_PROFILE_PAIRS = frozenset(
    {
        ("reservation-pool-config", "prof-default-15-5"),
        ("reservation-pool-good", "reservation-pool-good-v1"),
        ("reservation-pool-config", "reservation-pool-good-v1"),
        ("reservation-pool-fault", "prof-fault-2-0"),
        ("reservation-pool-config", "prof-fault-2-0"),
    }
)

DB_POOL_SIZE = _parse_pool_int("DB_POOL_SIZE", "15", minimum=1)
DB_MAX_OVERFLOW = _parse_pool_int("DB_MAX_OVERFLOW", "5", minimum=0)
DB_POOL_TIMEOUT_S = _parse_pool_float("DB_POOL_TIMEOUT_S", "2.0", minimum_exclusive=0.0)
profile_ref = (os.getenv("POOL_PROFILE_CONFIGMAP") or "").strip() or None
profile_id = (os.getenv("POOL_PROFILE_ID") or "").strip() or None
if profile_id == "reservation-pool-good-v1" and profile_ref not in (
    "reservation-pool-good",
    "reservation-pool-config",
):
    raise ValueError("UNKNOWN_RESERVATION_POOL_PROFILE")
if profile_ref is not None and (profile_ref, profile_id) not in _ALLOWED_POOL_PROFILE_PAIRS:
    raise ValueError("RESERVATION_POOL_PROFILE_MISMATCH")
DB_LOCK_TIMEOUT_MS = int(os.getenv("DB_LOCK_TIMEOUT_MS", "2000"))
DB_STATEMENT_TIMEOUT_MS = int(os.getenv("DB_STATEMENT_TIMEOUT_MS", "5000"))
# Transaction-scoped non-SQL confirmation work (ms) held on checked-out connection before commit.
TX_WORK_MS = int(os.getenv("TX_WORK_MS", "180"))

DATABASE_URL = f"postgresql+psycopg://{DB_USER}:{DB_PASSWORD}@{DB_HOST}:{DB_PORT}/{DB_NAME}"

engine = create_engine(
    DATABASE_URL,
    pool_size=DB_POOL_SIZE,
    max_overflow=DB_MAX_OVERFLOW,
    pool_timeout=DB_POOL_TIMEOUT_S,
    pool_pre_ping=False,
)

DB_POOL_SIZE_CONFIGURED.labels(service=SERVICE_NAME).set(DB_POOL_SIZE + DB_MAX_OVERFLOW)
DB_POOL_CHECKED_OUT.labels(service=SERVICE_NAME).set(0)


def _sync_pool_gauge(*_args: Any) -> None:
    DB_POOL_CHECKED_OUT.labels(service=SERVICE_NAME).set(engine.pool.checkedout())


event.listen(engine, "checkout", _sync_pool_gauge)
event.listen(engine, "checkin", _sync_pool_gauge)
event.listen(engine, "invalidate", _sync_pool_gauge)

app = FastAPI(title="Seat Reservation Service", version="0.1.0")
tracer = init_telemetry(app, SERVICE_NAME)


class ReservationRequest(BaseModel):
    event_id: str = Field(..., min_length=1, max_length=64)
    seat_id: str = Field(..., min_length=1, max_length=32)
    customer_ref: str = Field(..., min_length=1, max_length=64)
    operation_key: str | None = Field(default=None, min_length=1, max_length=128)


def _payload_hash(event_id: str, seat_id: str, customer_ref: str) -> str:
    canonical = f"{event_id}|{seat_id}|{customer_ref}"
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _is_lock_wait_error(exc: Exception) -> bool:
    orig = getattr(exc, "orig", exc)
    sqlstate = getattr(orig, "sqlstate", None)
    msg = str(orig).lower()
    return sqlstate in ("55P03", "57014", "40P01") or "lock timeout" in msg or "deadlock" in msg


def _pool_config_snapshot() -> dict[str, Any]:
    return {
        "service": SERVICE_NAME,
        "profile_id": profile_id,
        "profile_configmap": profile_ref,
        "pool_size": engine.pool.size(),
        "max_overflow": engine.pool._max_overflow,
        "pool_timeout_s": float(engine.pool.timeout()),
        "checked_out": engine.pool.checkedout(),
        "overflow": engine.pool.overflow(),
    }


@app.get("/health/live")
def health_live() -> dict[str, str]:
    return {"status": "live", "service": SERVICE_NAME}


@app.get("/internal/pool-config")
def internal_pool_config() -> dict[str, Any]:
    return _pool_config_snapshot()


@app.get("/health/ready")
def health_ready() -> dict[str, Any]:
    # Direct probe avoids starvation when the main SQLAlchemy pool is intentionally saturated (F1)
    try:
        with psycopg.connect(
            host=DB_HOST,
            port=DB_PORT,
            dbname=DB_NAME,
            user=DB_USER,
            password=DB_PASSWORD,
            connect_timeout=2,
        ) as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT 1")
                cur.fetchone()
        return {"status": "ready", "service": SERVICE_NAME, "pool": _pool_config_snapshot()}
    except Exception as exc:
        raise HTTPException(status_code=503, detail=f"database not ready: {type(exc).__name__}") from exc


@app.post("/reservations")
def create_reservation(
    body: ReservationRequest,
    request: Request,
    response: Response,
    idempotency_key: str | None = Header(default=None, alias="Idempotency-Key"),
) -> dict[str, Any]:
    req_id = getattr(request.state, "request_id", "unknown")
    op_key = body.operation_key or idempotency_key
    if not op_key:
        raise HTTPException(status_code=422, detail="operation_key or Idempotency-Key header is required")
    p_hash = _payload_hash(body.event_id, body.seat_id, body.customer_ref)

    # 1. Explicit manual db.pool.acquire INTERNAL span wrapping SQLAlchemy checkout BEFORE db.sql.execute
    with tracer.start_as_current_span("db.pool.acquire", kind=SpanKind.INTERNAL) as acq_span:
        acq_span.set_attribute("service.name", SERVICE_NAME)
        acq_span.set_attribute("db.pool.size_configured", DB_POOL_SIZE + DB_MAX_OVERFLOW)
        t0 = time.perf_counter()
        try:
            conn = engine.connect()
        except SATimeoutError as exc:
            acq_s = time.perf_counter() - t0
            DB_POOL_ACQUIRE_DURATION_SECONDS.labels(service=SERVICE_NAME).observe(acq_s)
            acq_span.set_attribute("db.pool.acquire_ms", round(acq_s * 1000, 2))
            acq_span.record_exception(exc)
            acq_span.set_status(Status(StatusCode.ERROR, "POOL_ACQUIRE_TIMEOUT"))
            log_event(
                level="ERROR",
                operation="POST /reservations",
                outcome="FAILURE",
                error_category="POOL_ACQUIRE_TIMEOUT",
                request_id=req_id,
                message=(
                    f"QueuePool limit of size {DB_POOL_SIZE} overflow {DB_MAX_OVERFLOW} reached, "
                    f"connection timed out after {acq_s:.2f}s"
                ),
            )
            raise HTTPException(status_code=503, detail="Database connection pool exhausted") from exc
        acq_s = time.perf_counter() - t0
        DB_POOL_ACQUIRE_DURATION_SECONDS.labels(service=SERVICE_NAME).observe(acq_s)
        acq_span.set_attribute("db.pool.acquire_ms", round(acq_s * 1000, 2))
        _sync_pool_gauge()

    try:
        tx = conn.begin()
        try:
            # 2. Explicit db.sql.execute CLIENT span physically separated from pool checkout
            with tracer.start_as_current_span("db.sql.execute", kind=SpanKind.CLIENT) as sql_span:
                sql_span.set_attribute("db.system", "postgresql")
                sql_span.set_attribute("db.name", DB_NAME)
                sql_span.set_attribute("db.operation", "SELECT_FOR_UPDATE_INSERT")
                sql_span.set_attribute("net.peer.name", DB_HOST)
                sql_t0 = time.perf_counter()
                try:
                    conn.execute(text(f"SET LOCAL lock_timeout = '{DB_LOCK_TIMEOUT_MS}ms'"))
                    conn.execute(text(f"SET LOCAL statement_timeout = '{DB_STATEMENT_TIMEOUT_MS}ms'"))

                    # Idempotency check before acquiring seat lock
                    existing = conn.execute(
                        text(
                            "SELECT reservation_id, event_id, seat_id, payload_hash, created_at_utc "
                            "FROM reservations WHERE operation_key = :op_key"
                        ),
                        {"op_key": op_key},
                    ).fetchone()
                    if existing is not None:
                        tx.rollback()
                        if existing[3] == p_hash:
                            response.status_code = 200
                            log_event(
                                level="INFO",
                                operation="POST /reservations",
                                outcome="SUCCESS",
                                error_category="NONE",
                                request_id=req_id,
                                message="Idempotent reservation replay returned original reservation_id",
                            )
                            return {
                                "reservation_id": str(existing[0]),
                                "event_id": existing[1],
                                "seat_id": existing[2],
                                "operation_key": op_key,
                                "idempotent_replay": True,
                                "created_at_utc": existing[4].isoformat(),
                            }
                        log_event(
                            level="WARNING",
                            operation="POST /reservations",
                            outcome="CONFLICT",
                            error_category="IDEMPOTENCY_CONFLICT",
                            request_id=req_id,
                            message="operation_key reused with conflicting reservation payload",
                        )
                        raise HTTPException(
                            status_code=409, detail="Idempotency key reused with conflicting payload"
                        )

                    # Atomic row lock on target seat
                    seat_row = conn.execute(
                        text(
                            "SELECT status FROM seats "
                            "WHERE event_id = :event_id AND seat_id = :seat_id FOR UPDATE"
                        ),
                        {"event_id": body.event_id, "seat_id": body.seat_id},
                    ).fetchone()
                    if seat_row is None:
                        tx.rollback()
                        raise HTTPException(status_code=404, detail="Seat not found")
                    if seat_row[0] == "RESERVED":
                        # Check if a concurrent identical operation_key won the race
                        raced = conn.execute(
                            text(
                                "SELECT reservation_id, event_id, seat_id, payload_hash, created_at_utc "
                                "FROM reservations WHERE operation_key = :op_key"
                            ),
                            {"op_key": op_key},
                        ).fetchone()
                        tx.rollback()
                        if raced is not None and raced[3] == p_hash:
                            response.status_code = 200
                            return {
                                "reservation_id": str(raced[0]),
                                "event_id": raced[1],
                                "seat_id": raced[2],
                                "operation_key": op_key,
                                "idempotent_replay": True,
                                "created_at_utc": raced[4].isoformat(),
                            }
                        log_event(
                            level="WARNING",
                            operation="POST /reservations",
                            outcome="CONFLICT",
                            error_category="SEAT_ALREADY_RESERVED",
                            request_id=req_id,
                            message="Target seat is already reserved",
                        )
                        raise HTTPException(status_code=409, detail="Seat already reserved")

                    inserted = conn.execute(
                        text(
                            "INSERT INTO reservations (event_id, seat_id, operation_key, payload_hash, customer_ref) "
                            "VALUES (:event_id, :seat_id, :op_key, :p_hash, :customer_ref) "
                            "RETURNING reservation_id, created_at_utc"
                        ),
                        {
                            "event_id": body.event_id,
                            "seat_id": body.seat_id,
                            "op_key": op_key,
                            "p_hash": p_hash,
                            "customer_ref": body.customer_ref,
                        },
                    ).fetchone()
                    conn.execute(
                        text(
                            "UPDATE seats SET status = 'RESERVED', updated_at_utc = NOW() "
                            "WHERE event_id = :event_id AND seat_id = :seat_id"
                        ),
                        {"event_id": body.event_id, "seat_id": body.seat_id},
                    )
                    sql_span.set_attribute("db.sql.execute_ms", round((time.perf_counter() - sql_t0) * 1000, 2))
                except HTTPException:
                    raise
                except IntegrityError as exc:
                    tx.rollback()
                    # Re-check if concurrent identical operation_key committed first
                    raced = conn.execute(
                        text(
                            "SELECT reservation_id, event_id, seat_id, payload_hash, created_at_utc "
                            "FROM reservations WHERE operation_key = :op_key"
                        ),
                        {"op_key": op_key},
                    ).fetchone()
                    conn.rollback()
                    if raced is not None:
                        if raced[3] == p_hash:
                            response.status_code = 200
                            return {
                                "reservation_id": str(raced[0]),
                                "event_id": raced[1],
                                "seat_id": raced[2],
                                "operation_key": op_key,
                                "idempotent_replay": True,
                                "created_at_utc": raced[4].isoformat(),
                            }
                        raise HTTPException(
                            status_code=409, detail="Idempotency key reused with conflicting payload"
                        ) from exc
                    log_event(
                        level="WARNING",
                        operation="POST /reservations",
                        outcome="CONFLICT",
                        error_category="SEAT_ALREADY_RESERVED",
                        request_id=req_id,
                        message="Concurrent reservation conflict enforced by UNIQUE constraint",
                    )
                    raise HTTPException(status_code=409, detail="Seat already reserved") from exc
                except OperationalError as exc:
                    tx.rollback()
                    sql_ms = round((time.perf_counter() - sql_t0) * 1000, 2)
                    sql_span.set_attribute("db.sql.execute_ms", sql_ms)
                    sql_span.record_exception(exc)
                    category = "DB_LOCK_WAIT_TIMEOUT" if _is_lock_wait_error(exc) else "DB_OPERATIONAL_ERROR"
                    sql_span.set_status(Status(StatusCode.ERROR, category))
                    log_event(
                        level="ERROR",
                        operation="POST /reservations",
                        outcome="FAILURE",
                        error_category=category,
                        request_id=req_id,
                        message=f"Database execution aborted ({category}) after {sql_ms}ms",
                    )
                    raise HTTPException(status_code=503, detail=category) from exc
                except SQLAlchemyError as exc:
                    tx.rollback()
                    sql_span.record_exception(exc)
                    sql_span.set_status(Status(StatusCode.ERROR, "DB_QUERY_ERROR"))
                    log_event(
                        level="ERROR",
                        operation="POST /reservations",
                        outcome="FAILURE",
                        error_category="DB_QUERY_ERROR",
                        request_id=req_id,
                        message=f"Database write error: {type(exc).__name__}",
                    )
                    raise HTTPException(status_code=503, detail="Database write error") from exc

            # 3. Transaction-scoped confirmation hold OUTSIDE db.sql.execute so pool hold time
            #    is physically separated from SQL execution time (enables genuine Little's Law F1).
            if TX_WORK_MS > 0:
                with tracer.start_as_current_span("reservation.confirm", kind=SpanKind.INTERNAL) as work_span:
                    work_span.set_attribute("work.duration_ms", TX_WORK_MS)
                    time.sleep(TX_WORK_MS / 1000.0)

            tx.commit()
        except Exception:
            if tx.is_active:
                tx.rollback()
            raise
    finally:
        conn.close()
        _sync_pool_gauge()

    response.status_code = 201
    log_event(
        level="INFO",
        operation="POST /reservations",
        outcome="SUCCESS",
        error_category="NONE",
        request_id=req_id,
        message=f"Committed seat reservation for event={body.event_id}",
    )
    return {
        "reservation_id": str(inserted[0]),
        "event_id": body.event_id,
        "seat_id": body.seat_id,
        "operation_key": op_key,
        "idempotent_replay": False,
        "created_at_utc": inserted[1].isoformat(),
    }


@app.get("/reservations/{reservation_id}")
def get_reservation(reservation_id: UUID, request: Request) -> dict[str, Any]:
    req_id = getattr(request.state, "request_id", "unknown")
    with tracer.start_as_current_span("db.pool.acquire", kind=SpanKind.INTERNAL) as acq_span:
        t0 = time.perf_counter()
        try:
            conn = engine.connect()
        except SATimeoutError as exc:
            acq_s = time.perf_counter() - t0
            DB_POOL_ACQUIRE_DURATION_SECONDS.labels(service=SERVICE_NAME).observe(acq_s)
            acq_span.record_exception(exc)
            acq_span.set_status(Status(StatusCode.ERROR, "POOL_ACQUIRE_TIMEOUT"))
            raise HTTPException(status_code=503, detail="Database connection pool exhausted") from exc
        acq_s = time.perf_counter() - t0
        DB_POOL_ACQUIRE_DURATION_SECONDS.labels(service=SERVICE_NAME).observe(acq_s)
        acq_span.set_attribute("db.pool.acquire_ms", round(acq_s * 1000, 2))
        _sync_pool_gauge()

    try:
        with tracer.start_as_current_span("db.sql.execute", kind=SpanKind.CLIENT) as sql_span:
            sql_span.set_attribute("db.system", "postgresql")
            sql_span.set_attribute("db.name", DB_NAME)
            sql_span.set_attribute("db.operation", "SELECT")
            sql_span.set_attribute("net.peer.name", DB_HOST)
            row = conn.execute(
                text(
                    "SELECT reservation_id, event_id, seat_id, operation_key, created_at_utc "
                    "FROM reservations WHERE reservation_id = :rid"
                ),
                {"rid": str(reservation_id)},
            ).fetchone()
    finally:
        conn.close()
        _sync_pool_gauge()

    if row is None:
        raise HTTPException(status_code=404, detail="Reservation not found")

    log_event(
        level="INFO",
        operation="GET /reservations/{reservation_id}",
        outcome="SUCCESS",
        error_category="NONE",
        request_id=req_id,
        message="Read back durable reservation",
    )
    return {
        "reservation_id": str(row[0]),
        "event_id": row[1],
        "seat_id": row[2],
        "operation_key": row[3],
        "created_at_utc": row[4].isoformat(),
    }
