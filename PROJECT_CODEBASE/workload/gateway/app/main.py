"""Booking Gateway Service (Stateless Entry Point) — Port 8001."""

from __future__ import annotations

import os
from contextlib import asynccontextmanager
from typing import Any, AsyncIterator

import httpx
from fastapi import FastAPI, Header, HTTPException, Query, Request, Response
from opentelemetry.instrumentation.httpx import HTTPXClientInstrumentor
from pydantic import BaseModel, Field

from common.telemetry import init_telemetry, log_event

SERVICE_NAME = "booking-gateway"
AVAILABILITY_URL = os.getenv("AVAILABILITY_SERVICE_URL", "http://availability-service:8002").rstrip("/")
RESERVATION_URL = os.getenv("RESERVATION_SERVICE_URL", "http://reservation-service:8003").rstrip("/")
DOWNSTREAM_TIMEOUT_S = float(os.getenv("DOWNSTREAM_TIMEOUT_S", "4.0"))

_http_client: httpx.AsyncClient | None = None


@asynccontextmanager
async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
    global _http_client
    _http_client = httpx.AsyncClient(
        timeout=httpx.Timeout(DOWNSTREAM_TIMEOUT_S),
        limits=httpx.Limits(max_connections=100, max_keepalive_connections=40),
    )
    HTTPXClientInstrumentor.instrument_client(_http_client)
    try:
        yield
    finally:
        await _http_client.aclose()
        _http_client = None


app = FastAPI(title="Seat Reservation Booking Gateway", version="0.1.0", lifespan=lifespan)
init_telemetry(app, SERVICE_NAME)


class GatewayReservationRequest(BaseModel):
    event_id: str = Field(..., min_length=1, max_length=64)
    seat_id: str = Field(..., min_length=1, max_length=32)
    customer_ref: str = Field(..., min_length=1, max_length=64)
    operation_key: str | None = Field(default=None, min_length=1, max_length=128)


def _client() -> httpx.AsyncClient:
    if _http_client is None:
        raise RuntimeError("HTTP client not initialized")
    return _http_client


@app.get("/health/live")
async def health_live() -> dict[str, str]:
    return {"status": "live", "service": SERVICE_NAME}


@app.get("/health/ready")
async def health_ready() -> dict[str, Any]:
    client = _client()
    try:
        r_avail = await client.get(f"{AVAILABILITY_URL}/health/ready", timeout=2.0)
        r_res = await client.get(f"{RESERVATION_URL}/health/ready", timeout=2.0)
        if r_avail.status_code != 200 or r_res.status_code != 200:
            raise HTTPException(status_code=503, detail="Downstream dependency not ready")
        return {"status": "ready", "service": SERVICE_NAME}
    except HTTPException:
        raise
    except Exception as exc:
        raise HTTPException(status_code=503, detail=f"Downstream readiness error: {type(exc).__name__}") from exc


@app.get("/availability")
async def gateway_availability(
    request: Request,
    event_id: str = Query(default="evt-001"),
    seat_id: str | None = Query(default=None),
    limit: int = Query(default=50, ge=1, le=500),
) -> Response:
    req_id = getattr(request.state, "request_id", "unknown")
    params: dict[str, Any] = {"event_id": event_id, "limit": limit}
    if seat_id is not None:
        params["seat_id"] = seat_id
    try:
        resp = await _client().get(
            f"{AVAILABILITY_URL}/availability",
            params=params,
            headers={"X-Request-ID": req_id},
        )
    except httpx.TimeoutException as exc:
        log_event(
            level="ERROR",
            operation="GET /availability",
            outcome="FAILURE",
            error_category="DOWNSTREAM_TIMEOUT",
            request_id=req_id,
            message="availability-service request timed out",
        )
        raise HTTPException(status_code=504, detail="Availability service timeout") from exc
    except httpx.HTTPError as exc:
        log_event(
            level="ERROR",
            operation="GET /availability",
            outcome="FAILURE",
            error_category="DOWNSTREAM_ERROR",
            request_id=req_id,
            message=f"availability-service transport error: {type(exc).__name__}",
        )
        raise HTTPException(status_code=502, detail="Availability service error") from exc

    log_event(
        level="INFO" if resp.status_code < 500 else "ERROR",
        operation="GET /availability",
        outcome="SUCCESS" if resp.status_code < 400 else "FAILURE",
        error_category="NONE" if resp.status_code < 500 else "DOWNSTREAM_ERROR",
        request_id=req_id,
        message=f"Proxied availability response status={resp.status_code}",
    )
    return Response(content=resp.content, status_code=resp.status_code, media_type="application/json")


@app.post("/reservations")
async def gateway_create_reservation(
    body: GatewayReservationRequest,
    request: Request,
    idempotency_key: str | None = Header(default=None, alias="Idempotency-Key"),
) -> Response:
    req_id = getattr(request.state, "request_id", "unknown")
    headers = {"X-Request-ID": req_id}
    if idempotency_key:
        headers["Idempotency-Key"] = idempotency_key

    # Step 1: Advisory seat lookup via availability-service (exercises full 3-service trace graph)
    try:
        await _client().get(
            f"{AVAILABILITY_URL}/availability",
            params={"event_id": body.event_id, "seat_id": body.seat_id},
            headers={"X-Request-ID": req_id},
        )
    except httpx.TimeoutException as exc:
        log_event(
            level="ERROR",
            operation="POST /reservations",
            outcome="FAILURE",
            error_category="DOWNSTREAM_TIMEOUT",
            request_id=req_id,
            message="availability-service lookup timed out during reservation",
        )
        raise HTTPException(status_code=504, detail="Availability check timeout") from exc
    except httpx.HTTPError as exc:
        log_event(
            level="ERROR",
            operation="POST /reservations",
            outcome="FAILURE",
            error_category="DOWNSTREAM_ERROR",
            request_id=req_id,
            message=f"availability-service lookup failed: {type(exc).__name__}",
        )
        raise HTTPException(status_code=502, detail="Availability check error") from exc

    # Step 2: Authoritative atomic idempotent reservation via reservation-service
    try:
        resp = await _client().post(
            f"{RESERVATION_URL}/reservations",
            json=body.model_dump(),
            headers=headers,
        )
    except httpx.TimeoutException as exc:
        log_event(
            level="ERROR",
            operation="POST /reservations",
            outcome="FAILURE",
            error_category="DOWNSTREAM_TIMEOUT",
            request_id=req_id,
            message="reservation-service timed out",
        )
        raise HTTPException(status_code=504, detail="Reservation service timeout") from exc
    except httpx.HTTPError as exc:
        log_event(
            level="ERROR",
            operation="POST /reservations",
            outcome="FAILURE",
            error_category="DOWNSTREAM_ERROR",
            request_id=req_id,
            message=f"reservation-service transport error: {type(exc).__name__}",
        )
        raise HTTPException(status_code=502, detail="Reservation service error") from exc

    level = "INFO" if resp.status_code < 400 else ("WARNING" if resp.status_code < 500 else "ERROR")
    outcome = "SUCCESS" if resp.status_code < 400 else ("CONFLICT" if resp.status_code == 409 else "FAILURE")
    err_cat = "NONE" if resp.status_code < 500 else "DOWNSTREAM_ERROR"
    log_event(
        level=level,
        operation="POST /reservations",
        outcome=outcome,
        error_category=err_cat,
        request_id=req_id,
        message=f"Reservation request completed with status={resp.status_code}",
    )
    return Response(content=resp.content, status_code=resp.status_code, media_type="application/json")


@app.get("/reservations/{reservation_id}")
async def gateway_get_reservation(reservation_id: str, request: Request) -> Response:
    req_id = getattr(request.state, "request_id", "unknown")
    try:
        resp = await _client().get(
            f"{RESERVATION_URL}/reservations/{reservation_id}",
            headers={"X-Request-ID": req_id},
        )
    except httpx.TimeoutException as exc:
        raise HTTPException(status_code=504, detail="Reservation read timeout") from exc
    except httpx.HTTPError as exc:
        raise HTTPException(status_code=502, detail="Reservation read error") from exc
    return Response(content=resp.content, status_code=resp.status_code, media_type="application/json")
