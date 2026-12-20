"""Availability Service (Read-Only Seat Query) — Port 8002."""

from __future__ import annotations

import os
import time
from typing import Any

import psycopg
from fastapi import FastAPI, HTTPException, Query, Request
from opentelemetry import trace
from opentelemetry.trace import SpanKind, Status, StatusCode
from sqlalchemy import create_engine, event, text
from sqlalchemy.exc import SQLAlchemyError, TimeoutError as SATimeoutError

from common.telemetry import (
    DB_POOL_ACQUIRE_DURATION_SECONDS,
    DB_POOL_CHECKED_OUT,
    DB_POOL_SIZE_CONFIGURED,
    init_telemetry,
    log_event,
)

SERVICE_NAME = "availability-service"

DB_HOST = os.getenv("APP_DB_HOST", "app-postgres")
DB_PORT = int(os.getenv("APP_DB_PORT", "5432"))
DB_NAME = os.getenv("APP_DB_NAME", "app_db")
DB_USER = os.getenv("APP_DB_RO_USER", "app_reader")
DB_PASSWORD = os.getenv("APP_DB_RO_PASSWORD", "dev_app_reader_change_me")
DB_POOL_SIZE = int(os.getenv("DB_POOL_SIZE", "10"))
DB_MAX_OVERFLOW = int(os.getenv("DB_MAX_OVERFLOW", "5"))
DB_POOL_TIMEOUT_S = float(os.getenv("DB_POOL_TIMEOUT_S", "2.0"))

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

app = FastAPI(title="Seat Reservation Availability Service", version="0.1.0")
tracer = init_telemetry(app, SERVICE_NAME)


@app.get("/health/live")
def health_live() -> dict[str, str]:
    return {"status": "live", "service": SERVICE_NAME}


@app.get("/health/ready")
def health_ready() -> dict[str, str]:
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
        return {"status": "ready", "service": SERVICE_NAME}
    except Exception as exc:
        raise HTTPException(status_code=503, detail=f"database not ready: {type(exc).__name__}") from exc


@app.get("/availability")
def get_availability(
    request: Request,
    event_id: str = Query(default="evt-001", min_length=1, max_length=64),
    seat_id: str | None = Query(default=None, max_length=32),
    limit: int = Query(default=50, ge=1, le=500),
) -> dict[str, Any]:
    req_id = getattr(request.state, "request_id", "unknown")

    # Explicit manual db.pool.acquire span wrapping SQLAlchemy checkout BEFORE db.sql.execute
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
                operation="GET /availability",
                outcome="FAILURE",
                error_category="POOL_ACQUIRE_TIMEOUT",
                request_id=req_id,
                message=f"Availability DB pool checkout timed out after {acq_s:.2f}s",
            )
            raise HTTPException(status_code=503, detail="DB pool acquire timeout") from exc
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
            try:
                if seat_id is not None:
                    row = conn.execute(
                        text("SELECT seat_id, status FROM seats WHERE event_id = :event_id AND seat_id = :seat_id"),
                        {"event_id": event_id, "seat_id": seat_id},
                    ).fetchone()
                    if row is None:
                        log_event(
                            level="INFO",
                            operation="GET /availability",
                            outcome="NOT_FOUND",
                            error_category="NONE",
                            request_id=req_id,
                            message=f"Seat lookup not found for event={event_id}",
                        )
                        raise HTTPException(status_code=404, detail="Seat not found")
                    payload: dict[str, Any] = {
                        "event_id": event_id,
                        "seat_id": row[0],
                        "status": row[1],
                        "available": row[1] == "AVAILABLE",
                    }
                else:
                    rows = conn.execute(
                        text(
                            "SELECT seat_id FROM seats "
                            "WHERE event_id = :event_id AND status = 'AVAILABLE' "
                            "ORDER BY seat_id ASC LIMIT :limit"
                        ),
                        {"event_id": event_id, "limit": limit},
                    ).fetchall()
                    total_avail = conn.execute(
                        text("SELECT COUNT(*) FROM seats WHERE event_id = :event_id AND status = 'AVAILABLE'"),
                        {"event_id": event_id},
                    ).scalar_one()
                    payload = {
                        "event_id": event_id,
                        "available_count": int(total_avail),
                        "available_seats": [r[0] for r in rows],
                    }
            except HTTPException:
                raise
            except SQLAlchemyError as exc:
                sql_span.record_exception(exc)
                sql_span.set_status(Status(StatusCode.ERROR, "DB_QUERY_ERROR"))
                log_event(
                    level="ERROR",
                    operation="GET /availability",
                    outcome="FAILURE",
                    error_category="DB_QUERY_ERROR",
                    request_id=req_id,
                    message=f"Availability query failed: {type(exc).__name__}",
                )
                raise HTTPException(status_code=503, detail="Database query failed") from exc
    finally:
        conn.close()
        _sync_pool_gauge()

    log_event(
        level="INFO",
        operation="GET /availability",
        outcome="SUCCESS",
        error_category="NONE",
        request_id=req_id,
        message=f"Served availability query for event={event_id}",
    )
    return payload
