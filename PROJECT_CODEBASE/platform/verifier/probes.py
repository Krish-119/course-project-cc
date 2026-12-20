"""Independent synthetic reservation probes, seat-integrity SQL check, Prometheus clearance,
and signed receipt submission for recovery-verifier.
"""

from __future__ import annotations

import asyncio
import time
import uuid
from typing import Any, Protocol

import asyncpg
import httpx
from pydantic import BaseModel, ConfigDict, Field

from .hmac_signing import SIGNATURE_HEADER, sign_receipt

# Strictly allowlisted PromQL templates (zero arbitrary user-supplied queries).
PROMQL_POOL_ACQUIRE_P95_MS = (
    'histogram_quantile(0.95, sum(rate(db_pool_acquire_duration_seconds_bucket{{service="{service}"}}[1m])) by (le)) * 1000'
)
PROMQL_HANDLER_P95_MS = (
    'histogram_quantile(0.95, sum(rate(http_request_duration_seconds_bucket{{service="{service}"}}[1m])) by (le)) * 1000'
)
PROMQL_5XX_ERROR_RATE = (
    'sum(rate(http_requests_total{{service="{service}",status=~"5.."}}[1m])) / clamp_min(sum(rate(http_requests_total{{service="{service}"}}[1m])), 1e-6)'
)
ALLOWED_METRIC_SERVICES = frozenset(
    {"booking-gateway", "reservation-service", "availability-service"}
)


class ObservedAction(BaseModel):
    model_config = ConfigDict(extra="allow")

    action_id: str
    incident_id: str
    action_type: str
    target_namespace: str
    target_workload: str
    expected_k8s_uid: str | None = None
    expected_resource_version: str | None = None
    post_patch_resource_version: str | None = None
    action_digest: str | None = None


class ProbeResult(BaseModel):
    model_config = ConfigDict(extra="forbid")

    success: bool
    latency_ms: float
    status_code: int | None = None
    reservation_id: str | None = None
    readback_ok: bool = False
    unreachable: bool = False
    error: str | None = None


class SeatIntegrityResult(BaseModel):
    model_config = ConfigDict(extra="forbid")

    available: bool
    total_reservations: int = 0
    unique_seats_reserved: int = 0
    duplicate_seat_count: int = 0
    orphan_reserved_seats: int = 0
    error: str | None = None


class MechanismClearanceResult(BaseModel):
    model_config = ConfigDict(extra="forbid")

    available: bool
    cleared: bool
    guard_metrics: dict[str, Any] = Field(default_factory=dict)
    error: str | None = None


class ObservedActionStore(Protocol):
    async def claim_next_observed_action(
        self, lease_owner: str, lease_seconds: int = 180
    ) -> ObservedAction | None: ...


class SyntheticProbeRunner(Protocol):
    async def run_probe(self, action_id: str, probe_index: int) -> ProbeResult: ...


class SeatIntegrityReader(Protocol):
    async def check_seat_integrity(self) -> SeatIntegrityResult: ...


class MechanismClearanceReader(Protocol):
    async def check_clearance(
        self, action_type: str, target_workload: str
    ) -> MechanismClearanceResult: ...


class ReceiptSubmitter(Protocol):
    async def submit_receipt(
        self, payload: dict[str, Any]
    ) -> tuple[int, dict[str, Any], str]: ...


class AsyncpgObservedActionStore:
    """Polls ops_db.remediation_actions in OBSERVED state without an existing verification."""

    def __init__(self, ops_pool: asyncpg.Pool) -> None:
        self.ops_pool = ops_pool

    async def claim_next_observed_action(
        self, lease_owner: str, lease_seconds: int = 180
    ) -> ObservedAction | None:
        async with self.ops_pool.acquire() as conn:
            async with conn.transaction():
                row = await conn.fetchrow(
                    """
                    WITH next_obs AS (
                        SELECT a.action_id
                        FROM remediation_actions a
                        WHERE a.state = 'OBSERVED'
                          AND (a.lease_until_utc IS NULL OR a.lease_until_utc < NOW())
                          AND NOT EXISTS (
                              SELECT 1 FROM action_verifications v
                              WHERE v.action_id = a.action_id
                          )
                        ORDER BY a.updated_at_utc ASC
                        FOR UPDATE SKIP LOCKED
                        LIMIT 1
                    )
                    UPDATE remediation_actions a
                    SET lease_owner = $1,
                        lease_until_utc = NOW() + make_interval(secs => $2),
                        updated_at_utc = NOW()
                    FROM next_obs
                    WHERE a.action_id = next_obs.action_id
                    RETURNING a.action_id, a.incident_id, a.action_type,
                              a.target_namespace, a.target_workload,
                              a.expected_k8s_uid, a.expected_resource_version,
                              NULLIF(a.k8s_receipt_json->>'new_resource_version', '') AS post_patch_resource_version,
                              a.action_digest
                    """,
                    lease_owner,
                    float(lease_seconds),
                )
                if row is None:
                    return None
                return ObservedAction(
                    action_id=str(row["action_id"]),
                    incident_id=str(row["incident_id"]),
                    action_type=row["action_type"],
                    target_namespace=row["target_namespace"],
                    target_workload=row["target_workload"],
                    expected_k8s_uid=row["expected_k8s_uid"],
                    expected_resource_version=row["expected_resource_version"],
                    post_patch_resource_version=row["post_patch_resource_version"],
                    action_digest=row["action_digest"].strip() if row["action_digest"] else None,
                )


class BookingGatewayProbeRunner:
    """Sends fresh synthetic seat reservations + durable read-back against booking-gateway."""

    def __init__(
        self,
        gateway_url: str = "http://localhost:8001",
        *,
        event_ids: tuple[str, ...] = ("evt-004", "evt-003", "evt-002", "evt-001"),
        timeout_seconds: float = 5.0,
    ) -> None:
        self.gateway_url = gateway_url.rstrip("/")
        self.event_ids = event_ids
        self.timeout_seconds = timeout_seconds

    async def _pick_available_seat(
        self,
        client: httpx.AsyncClient,
        excluded: set[tuple[str, str]] | None = None,
    ) -> tuple[str, str] | None:
        skip = excluded or set()
        for evt in self.event_ids:
            resp = await client.get(
                f"{self.gateway_url}/availability",
                params={"event_id": evt, "limit": 50},
            )
            if resp.status_code != 200:
                continue
            body = resp.json()
            from_available_key = isinstance(body, dict) and isinstance(body.get("available_seats"), list)
            seats = (
                body.get("available_seats")
                if from_available_key
                else (body.get("seats") if isinstance(body, dict) else body)
            )
            if not isinstance(seats, list):
                continue
            for seat in seats:
                if isinstance(seat, str):
                    sid = seat.strip()
                    if sid and (evt, sid) not in skip:
                        return evt, sid
                elif isinstance(seat, dict):
                    status_ok = (
                        seat.get("status") in (None, "AVAILABLE")
                        if from_available_key
                        else seat.get("status") == "AVAILABLE"
                    )
                    sid = seat.get("seat_id")
                    if status_ok and sid and (evt, str(sid)) not in skip:
                        return evt, str(sid)
        return None

    async def run_probe(self, action_id: str, probe_index: int) -> ProbeResult:
        setup_t0 = time.perf_counter()
        t0 = setup_t0
        try:
            async with httpx.AsyncClient(timeout=self.timeout_seconds) as client:
                # BR-05: Exclude expected 409 seat-race conflicts by retrying on a fresh available seat.
                excluded: set[tuple[str, str]] = set()
                post_resp: httpx.Response | None = None
                event_id = ""
                seat_id = ""
                booking_latency_ms = 0.0
                for _attempt in range(3):
                    picked = await self._pick_available_seat(client, excluded=excluded)
                    if picked is None:
                        elapsed_ms = (time.perf_counter() - setup_t0) * 1000.0
                        return ProbeResult(
                            success=False,
                            latency_ms=round(elapsed_ms, 2),
                            error="NO_AVAILABLE_SYNTHETIC_SEATS",
                        )
                    event_id, seat_id = picked
                    op_key = f"verify-{action_id[:8]}-{probe_index}-{_attempt}-{uuid.uuid4().hex[:10]}"
                    t0 = time.perf_counter()
                    post_resp = await client.post(
                        f"{self.gateway_url}/reservations",
                        json={
                            "event_id": event_id,
                            "seat_id": seat_id,
                            "customer_ref": "aiops-verifier-probe",
                            "operation_key": op_key,
                        },
                        headers={"Idempotency-Key": op_key},
                    )
                    booking_latency_ms = round((time.perf_counter() - t0) * 1000.0, 2)
                    if post_resp.status_code == 409:
                        excluded.add((event_id, seat_id))
                        continue
                    break
                assert post_resp is not None
                if post_resp.status_code not in (200, 201):
                    return ProbeResult(
                        success=False,
                        latency_ms=booking_latency_ms,
                        status_code=post_resp.status_code,
                        error=f"RESERVATION_HTTP_{post_resp.status_code}",
                    )
                created = post_resp.json()
                res_id = str(created.get("reservation_id", ""))
                if not res_id:
                    return ProbeResult(
                        success=False,
                        latency_ms=booking_latency_ms,
                        status_code=post_resp.status_code,
                        error="MISSING_RESERVATION_ID",
                    )

                # Durable read-back check (FR-14, docs/13 §13.5).
                get_resp = await client.get(f"{self.gateway_url}/reservations/{res_id}")
                if get_resp.status_code != 200:
                    return ProbeResult(
                        success=False,
                        latency_ms=booking_latency_ms,
                        status_code=get_resp.status_code,
                        reservation_id=res_id,
                        readback_ok=False,
                        error=f"READBACK_HTTP_{get_resp.status_code}",
                    )
                readback = get_resp.json()
                readback_ok = (
                    str(readback.get("reservation_id")) == res_id
                    and str(readback.get("event_id")) == event_id
                    and str(readback.get("seat_id")) == seat_id
                )
                return ProbeResult(
                    success=readback_ok,
                    latency_ms=booking_latency_ms,
                    status_code=get_resp.status_code,
                    reservation_id=res_id,
                    readback_ok=readback_ok,
                    error=None if readback_ok else "READBACK_MISMATCH",
                )
        except (httpx.ConnectError, httpx.ConnectTimeout, httpx.ReadTimeout) as exc:
            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            return ProbeResult(
                success=False,
                latency_ms=round(elapsed_ms, 2),
                unreachable=True,
                error=f"GATEWAY_UNREACHABLE:{type(exc).__name__}",
            )
        except Exception as exc:
            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            return ProbeResult(
                success=False,
                latency_ms=round(elapsed_ms, 2),
                error=f"PROBE_ERROR:{type(exc).__name__}",
            )


class AppDbSeatIntegrityReader:
    """Queries app_db.vw_seat_integrity via read-only role (zero raw PII)."""

    def __init__(self, app_ro_pool: asyncpg.Pool) -> None:
        self.app_ro_pool = app_ro_pool

    async def check_seat_integrity(self) -> SeatIntegrityResult:
        try:
            async with self.app_ro_pool.acquire() as conn:
                row = await conn.fetchrow(
                    """
                    SELECT total_reservations, unique_seats_reserved,
                           duplicate_seat_count, orphan_reserved_seats
                    FROM vw_seat_integrity
                    """
                )
                if row is None:
                    return SeatIntegrityResult(available=False, error="VW_SEAT_INTEGRITY_EMPTY")
                return SeatIntegrityResult(
                    available=True,
                    total_reservations=int(row["total_reservations"]),
                    unique_seats_reserved=int(row["unique_seats_reserved"]),
                    duplicate_seat_count=int(row["duplicate_seat_count"]),
                    orphan_reserved_seats=int(row["orphan_reserved_seats"]),
                )
        except Exception as exc:
            return SeatIntegrityResult(
                available=False, error=f"SEAT_INTEGRITY_DB_ERROR:{type(exc).__name__}"
            )


class PrometheusMechanismClearanceReader:
    """Evaluates mechanism-specific metric clearance via Prometheus + app_db.vw_db_waits."""

    def __init__(
        self,
        prometheus_url: str = "http://localhost:9090",
        app_ro_pool: asyncpg.Pool | None = None,
        *,
        timeout_seconds: float = 5.0,
        retry_delay_s: float = 16.0,
    ) -> None:
        self.prometheus_url = prometheus_url.rstrip("/")
        self.app_ro_pool = app_ro_pool
        self.timeout_seconds = timeout_seconds
        self.retry_delay_s = retry_delay_s

    async def _query_scalar(self, client: httpx.AsyncClient, promql: str) -> float | None:
        resp = await client.get(
            f"{self.prometheus_url}/api/v1/query",
            params={"query": promql},
        )
        resp.raise_for_status()
        data = resp.json()
        if data.get("status") != "success":
            return None
        results = data.get("data", {}).get("result", [])
        if not results:
            return None
        val_str = results[0].get("value", [None, None])[1]
        if val_str is None:
            return None
        val = float(val_str)
        if val != val:  # NaN check
            return None
        return val

    async def _read_db_waits(self) -> tuple[bool, int, float]:
        if self.app_ro_pool is None:
            return False, -1, 0.0
        try:
            async with self.app_ro_pool.acquire() as conn:
                row = await conn.fetchrow(
                    "SELECT max_connections, busy_connections, blocked_sessions FROM vw_db_waits"
                )
                if row is None:
                    return False, -1, 0.0
                max_c = int(row["max_connections"])
                busy_c = int(row["busy_connections"])
                blocked = int(row["blocked_sessions"])
                headroom = max(0.0, (max_c - busy_c) / max_c) if max_c > 0 else 0.0
                return True, blocked, round(headroom, 4)
        except Exception:
            return False, -1, 0.0

    async def check_clearance(
        self, action_type: str, target_workload: str
    ) -> MechanismClearanceResult:
        service = (
            target_workload if target_workload in ALLOWED_METRIC_SERVICES else "reservation-service"
        )
        try:
            async with httpx.AsyncClient(timeout=self.timeout_seconds) as client:
                if action_type in ("RESTORE_POOL_PROFILE", "COMPENSATING_REVERT"):
                    pool_p95 = await self._query_scalar(
                        client, PROMQL_POOL_ACQUIRE_P95_MS.format(service=service)
                    )
                    if pool_p95 is None:
                        if self.retry_delay_s > 0:
                            await asyncio.sleep(self.retry_delay_s)
                        pool_p95 = await self._query_scalar(
                            client, PROMQL_POOL_ACQUIRE_P95_MS.format(service=service)
                        )
                    db_ok, blocked, headroom = await self._read_db_waits()
                    if pool_p95 is None or not db_ok:
                        return MechanismClearanceResult(
                            available=False,
                            cleared=False,
                            guard_metrics={
                                "pool_acquire_p95_ms": pool_p95,
                                "db_waits_available": db_ok,
                            },
                            error="M1_CLEARANCE_METRICS_UNAVAILABLE",
                        )
                    cleared = (pool_p95 <= 50.0) and (blocked == 0)
                    return MechanismClearanceResult(
                        available=True,
                        cleared=cleared,
                        guard_metrics={
                            "pool_acquire_p95_ms": round(pool_p95, 2),
                            "db_blocked_sessions": blocked,
                            "db_conn_headroom_ratio": headroom,
                        },
                    )

                # M2 (ROLLBACK_IMAGE_DIGEST) & M3 (CONTROLLED_ROLLING_RESTART)
                handler_p95 = await self._query_scalar(
                    client, PROMQL_HANDLER_P95_MS.format(service=service)
                )
                err_rate = await self._query_scalar(
                    client, PROMQL_5XX_ERROR_RATE.format(service=service)
                )
                if handler_p95 is None or err_rate is None:
                    return MechanismClearanceResult(
                        available=False,
                        cleared=False,
                        guard_metrics={
                            "local_handler_p95_ms": handler_p95,
                            "error_5xx_rate": err_rate,
                        },
                        error="HANDLER_CLEARANCE_METRICS_UNAVAILABLE",
                    )
                cleared = (handler_p95 <= 200.0) and (err_rate < 0.01)
                return MechanismClearanceResult(
                    available=True,
                    cleared=cleared,
                    guard_metrics={
                        "local_handler_p95_ms": round(handler_p95, 2),
                        "error_5xx_rate": round(err_rate, 4),
                    },
                )
        except Exception as exc:
            return MechanismClearanceResult(
                available=False,
                cleared=False,
                error=f"PROMETHEUS_UNREACHABLE:{type(exc).__name__}",
            )


class HttpReceiptSubmitter:
    """Posts HMAC-SHA256 signed receipt to POST /api/v1/internal/verifications."""

    def __init__(
        self,
        *,
        operations_api_url: str = "http://localhost:8000",
        service_token: str,
        hmac_secret: str,
        timeout_seconds: float = 10.0,
    ) -> None:
        self.operations_api_url = operations_api_url.rstrip("/")
        self.service_token = service_token
        self.hmac_secret = hmac_secret
        self.timeout_seconds = timeout_seconds

    async def submit_receipt(
        self, payload: dict[str, Any]
    ) -> tuple[int, dict[str, Any], str]:
        body_bytes, _digest, sig_header = sign_receipt(payload, self.hmac_secret)
        headers = {
            "Authorization": f"Bearer {self.service_token}",
            SIGNATURE_HEADER: sig_header,
            "Idempotency-Key": str(payload["receipt_id"]),
            "Content-Type": "application/json",
        }
        async with httpx.AsyncClient(timeout=self.timeout_seconds) as client:
            resp = await client.post(
                f"{self.operations_api_url}/api/v1/internal/verifications",
                content=body_bytes,
                headers=headers,
            )
            try:
                body = resp.json()
            except Exception:
                body = {"raw": resp.text}
            return resp.status_code, body, sig_header
