"""Monitored apps, discovered services, topology, and bounded allowlisted telemetry proxy routes."""

from __future__ import annotations

import asyncio
import base64
from datetime import datetime, timedelta, timezone
import json
import os
import re
import time
from typing import Any, Literal
from uuid import UUID

import asyncpg
from fastapi import APIRouter, Depends, Query, Request
import httpx
from pydantic import BaseModel, Field

from shared.config import get_settings
from shared.db import DatabasePool, normalize_asyncpg_dsn
from shared.models import sha256_hex

from ..auth import Actor, require_role
from ..deps import APIError, get_db, get_request_id, serialize_record, write_audit_event

router = APIRouter(prefix="/api/v1", tags=["apps-and-telemetry"])

_LAST_HEARTBEAT_CHECK_MONO: float = 0.0
_HEARTBEAT_MIN_INTERVAL_S = 10.0
_HEARTBEAT_REFRESH_TASK: asyncio.Task[Any] | None = None


def _schedule_live_heartbeat_refresh(db: DatabasePool) -> None:
    """PERF-01: Run upstream heartbeat probes asynchronously in single-flight mode (zero read-path blocking)."""
    global _LAST_HEARTBEAT_CHECK_MONO, _HEARTBEAT_REFRESH_TASK
    now_mono = time.monotonic()
    if (now_mono - _LAST_HEARTBEAT_CHECK_MONO) < _HEARTBEAT_MIN_INTERVAL_S:
        return
    if _HEARTBEAT_REFRESH_TASK is not None and not _HEARTBEAT_REFRESH_TASK.done():
        return
    _LAST_HEARTBEAT_CHECK_MONO = now_mono

    async def _runner() -> None:
        try:
            await _refresh_live_service_heartbeats(db, force=True)
        except Exception:
            pass

    _HEARTBEAT_REFRESH_TASK = asyncio.create_task(_runner())


async def _probe_http_ready(client: httpx.AsyncClient, url: str) -> bool:
    for path in ("/health/ready", "/health/live", "/health"):
        try:
            resp = await client.get(f"{url.rstrip('/')}{path}")
            if resp.status_code == 200:
                return True
        except Exception:
            continue
    return False


async def _probe_app_postgres(dsn: str) -> bool:
    try:
        conn = await asyncio.wait_for(asyncpg.connect(normalize_asyncpg_dsn(dsn)), timeout=1.5)
        try:
            val = await asyncio.wait_for(conn.fetchval("SELECT 1"), timeout=1.0)
            return val == 1
        finally:
            await conn.close()
    except Exception:
        return False


async def _refresh_live_service_heartbeats(db: DatabasePool, force: bool = False) -> set[str]:
    """Honestly probe live workload readiness and update last_seen_utc ONLY for healthy targets (BR-04)."""
    global _LAST_HEARTBEAT_CHECK_MONO
    now_mono = time.monotonic()
    if not force and (now_mono - _LAST_HEARTBEAT_CHECK_MONO) < _HEARTBEAT_MIN_INTERVAL_S:
        return set()
    _LAST_HEARTBEAT_CHECK_MONO = now_mono

    settings = get_settings()
    http_targets = {
        "booking-gateway": settings.booking_gateway_url,
        "availability-service": settings.availability_service_url,
        "reservation-service": settings.reservation_service_url,
    }
    order_url = os.getenv("ORDER_PROCESSOR_URL") or (
        "http://order-processor.app-workload.svc.cluster.local:8010"
        if ".svc.cluster.local" in str(settings.booking_gateway_url)
        else None
    )
    if order_url:
        http_targets["order-processor"] = order_url

    healthy_services: set[str] = set()
    all_plain_http = all(str(u).startswith("http://") for u in http_targets.values())
    async with httpx.AsyncClient(timeout=1.0, verify=not all_plain_http) as client:
        names = list(http_targets.keys())
        tasks = [_probe_http_ready(client, http_targets[name]) for name in names]
        tasks.append(_probe_app_postgres(settings.app_db_url))
        results = await asyncio.gather(*tasks, return_exceptions=True)

    for name, ok in zip(names, results[:-1]):
        if ok is True:
            healthy_services.add(name)
    if results[-1] is True:
        healthy_services.add("app-postgres")

    if not healthy_services:
        return healthy_services

    healthy_list = sorted(healthy_services)
    await db.execute(
        """
        UPDATE services
        SET last_seen_utc = NOW()
        WHERE logical_name = ANY($1::text[])
        """,
        healthy_list,
    )
    await db.execute(
        """
        UPDATE topology_edges
        SET last_seen_utc = NOW()
        WHERE source_service = ANY($1::text[])
          AND target_service = ANY($1::text[])
        """,
        healthy_list,
    )
    return healthy_services

_SAFE_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,62}$")

# Strictly allowlisted PromQL templates — NEVER accept arbitrary user PromQL
# A counter for a response class is created only after its first request.
# Derive the complement from measured non-5xx traffic when no 5xx series exists.
# A zero denominator stays undefined and must produce a gap in the chart.
def _http_rate(classes: str) -> str:
    selector = '{{service="{service}",status_class=~"' + classes + '"}}'
    return ("sum by (service) (rate(http_requests_total" + selector + "[1m]) or "
            "rate(order_http_requests_total" + selector + "[1m]))")


_TOTAL = _http_rate("[1-5]xx")
_ERRORS = _http_rate("5xx")
_NON_ERRORS = _http_rate("[1-4]xx")

_PROM_TEMPLATES: dict[str, str] = {
    "request_rate": 'sum by (service) (rate(http_requests_total{{service="{service}"}}[30s]) or rate(order_http_requests_total{{service="{service}"}}[30s]))',
    "latency_p95": 'histogram_quantile(0.95, sum by (le, service) (rate(http_request_duration_seconds_bucket{{service="{service}"}}[1m]) or rate(order_http_duration_seconds_bucket{{service="{service}"}}[1m]))) * 1000',
    "error_rate": f"({_ERRORS} / {_TOTAL}) or (1 - {_NON_ERRORS} / {_TOTAL})",
    "pool_saturation": 'db_pool_checked_out_connections{{service="{service}"}} / clamp_min(db_pool_size_configured{{service="{service}"}}, 1)',
    "pool_acquire_p95": 'histogram_quantile(0.95, sum by (le, service) (rate(db_pool_acquire_duration_seconds_bucket{{service="{service}"}}[1m]))) * 1000',
    "db_blocked_sessions": "pg_stat_activity_blocked_sessions",
    "cpu_usage": 'sum by (pod, container) (rate(container_cpu_usage_seconds_total{{namespace="{namespace}",pod=~"{service}-([0-9]+|[a-z0-9]+-[a-z0-9]+)",container!="",container!="POD"}}[1m]))',
    "memory_usage": 'sum by (pod, container) (container_memory_working_set_bytes{{namespace="{namespace}",pod=~"{service}-([0-9]+|[a-z0-9]+-[a-z0-9]+)",container!="",container!="POD"}}) / 1048576',
}


def _parse_prom_scalar(value: Any) -> float | None:
    if not isinstance(value, (list, tuple)) or len(value) < 2:
        return None
    try:
        parsed = float(value[1])
    except (TypeError, ValueError):
        return None
    if parsed != parsed or parsed in (float("inf"), float("-inf")):
        return None
    return parsed


def _match_service_for_pod(pod: str, namespace: str, candidates: list[dict[str, Any]]) -> dict[str, Any] | None:
    best: dict[str, Any] | None = None
    best_len = -1
    for svc in candidates:
        if svc["namespace"] != namespace:
            continue
        name = svc["logical_name"]
        if re.match(rf"^{re.escape(name)}-(?:[0-9]+|[a-z0-9]+-[a-z0-9]+)$", pod) and len(name) > best_len:
            best = svc
            best_len = len(name)
    return best


async def _prom_instant_query(client: httpx.AsyncClient, prom_url: str, promql: str) -> list[dict[str, Any]]:
    resp = await client.get(f"{prom_url.rstrip('/')}/api/v1/query", params={"query": promql})
    resp.raise_for_status()
    payload = resp.json()
    if payload.get("status") != "success":
        raise ValueError("PROMETHEUS_QUERY_FAILED")
    return payload.get("data", {}).get("result", [])


class RegisterAppRequest(BaseModel):
    app_id: str = Field(min_length=2, max_length=64, pattern=r"^[a-z0-9][a-z0-9-]{1,63}$")
    display_name: str = Field(min_length=2, max_length=128)
    cluster_name: str = Field(min_length=2, max_length=64)
    namespace: str = Field(min_length=2, max_length=64, pattern=r"^[a-z0-9][a-z0-9-]{1,63}$")
    adapter_version: str = Field(default="1.0.0", max_length=32)
    sli_config_json: dict[str, Any] = Field(default_factory=dict)
    allowed_targets: list[str] = Field(default_factory=list)
    allowed_actions: list[str] = Field(
        default_factory=lambda: [
            "RESTORE_POOL_PROFILE",
            "ROLLBACK_IMAGE_DIGEST",
            "CONTROLLED_ROLLING_RESTART",
        ]
    )


def _encode_apps_cursor(created_at_utc: datetime, app_id: str) -> str:
    raw = json.dumps(
        {"k": "apps", "t": created_at_utc.isoformat(), "a": app_id},
        separators=(",", ":"),
    ).encode("utf-8")
    return base64.urlsafe_b64encode(raw).decode("ascii")


def _decode_apps_cursor(cursor: str | None) -> tuple[datetime, str] | None:
    if cursor is None or cursor == "":
        return None
    try:
        padded = cursor + ("=" * (-len(cursor) % 4))
        raw = base64.urlsafe_b64decode(padded.encode("ascii"))
        # Reject non-canonical base64 padding/characters
        if base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=") != cursor.rstrip("="):
            raise ValueError("non-canonical base64")
        obj = json.loads(raw.decode("utf-8"))
        if not isinstance(obj, dict) or set(obj.keys()) != {"k", "t", "a"} or obj.get("k") != "apps":
            raise ValueError("invalid cursor envelope")
        ts = datetime.fromisoformat(obj["t"])
        app_id = obj["a"]
        if not isinstance(app_id, str) or not app_id:
            raise ValueError("invalid app_id")
        return ts, app_id
    except Exception as exc:
        raise APIError(422, "INVALID_CURSOR", "Malformed pagination cursor for /api/v1/apps.") from exc


def _encode_services_cursor(app_id: str, logical_name: str, service_id: str | UUID) -> str:
    raw = json.dumps(
        {"k": "services", "a": app_id, "n": logical_name, "s": str(service_id)},
        separators=(",", ":"),
    ).encode("utf-8")
    return base64.urlsafe_b64encode(raw).decode("ascii")


def _decode_services_cursor(cursor: str | None) -> tuple[str, str, UUID] | None:
    if cursor is None or cursor == "":
        return None
    try:
        padded = cursor + ("=" * (-len(cursor) % 4))
        raw = base64.urlsafe_b64decode(padded.encode("ascii"))
        if base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=") != cursor.rstrip("="):
            raise ValueError("non-canonical base64")
        obj = json.loads(raw.decode("utf-8"))
        if not isinstance(obj, dict) or set(obj.keys()) != {"k", "a", "n", "s"} or obj.get("k") != "services":
            raise ValueError("invalid cursor envelope")
        app_id = obj["a"]
        name = obj["n"]
        if not isinstance(app_id, str) or not app_id or not isinstance(name, str) or not name:
            raise ValueError("invalid service cursor fields")
        svc_uuid = UUID(str(obj["s"]))
        return app_id, name, svc_uuid
    except Exception as exc:
        raise APIError(422, "INVALID_CURSOR", "Malformed pagination cursor for /api/v1/services.") from exc


@router.get("/apps")
async def list_apps(
    cursor: str | None = Query(default=None),
    limit: int = Query(default=25, ge=1, le=100),
    actor: Actor = Depends(require_role("VIEWER")),
    db: DatabasePool = Depends(get_db),
) -> dict:
    """A12: Cursor-paginated monitored applications (ORDER BY created_at_utc DESC, app_id ASC)."""
    decoded = _decode_apps_cursor(cursor)
    params: list[Any] = []
    where_sql = ""
    if decoded is not None:
        c_ts, c_app_id = decoded
        params.extend([c_ts, c_app_id])
        where_sql = "WHERE (a.created_at_utc < $1) OR (a.created_at_utc = $1 AND a.app_id > $2)"

    params.append(limit + 1)
    rows = await db.fetch(
        f"""
        SELECT a.*, p.mode AS policy_mode, p.version AS policy_version, p.expires_at_utc AS policy_expires_at_utc
        FROM monitored_apps a
        LEFT JOIN remediation_policies p ON p.app_id = a.app_id AND p.is_active = TRUE
        {where_sql}
        ORDER BY a.created_at_utc DESC, a.app_id ASC
        LIMIT ${len(params)}
        """,
        *params,
    )
    has_more = len(rows) > limit
    page = rows[:limit]
    next_cursor = (
        _encode_apps_cursor(page[-1]["created_at_utc"], page[-1]["app_id"])
        if has_more and page
        else None
    )
    return {"items": [serialize_record(r) for r in page], "next_cursor": next_cursor}


@router.post("/apps", status_code=201)
async def register_app(
    body: RegisterAppRequest,
    request: Request,
    actor: Actor = Depends(require_role("ADMIN")),
    db: DatabasePool = Depends(get_db),
) -> dict:
    """BR-01: Register monitored workload app; defaults to OBSERVE_ONLY mode."""
    req_id = get_request_id(request)
    async with db.connection() as conn:
        async with conn.transaction():
            exists = await conn.fetchval(
                "SELECT 1 FROM monitored_apps WHERE app_id = $1", body.app_id
            )
            if exists:
                raise APIError(409, "APP_ALREADY_EXISTS", f"Application '{body.app_id}' is already registered.")

            app_row = await conn.fetchrow(
                """
                INSERT INTO monitored_apps (
                    app_id, display_name, cluster_name, namespace,
                    adapter_version, sli_config_json, is_active
                )
                VALUES ($1, $2, $3, $4, $5, $6::jsonb, TRUE)
                RETURNING *
                """,
                body.app_id,
                body.display_name,
                body.cluster_name,
                body.namespace,
                body.adapter_version,
                json.dumps(body.sli_config_json),
            )
            expires = datetime.now(timezone.utc) + timedelta(days=30)
            p_digest = sha256_hex(
                {
                    "app_id": body.app_id,
                    "version": 1,
                    "mode": "OBSERVE_ONLY",
                    "allowed_targets": body.allowed_targets,
                    "allowed_actions": body.allowed_actions,
                    "expires_at_utc": expires.isoformat(),
                }
            )
            await conn.execute(
                """
                INSERT INTO remediation_policies (
                    app_id, version, mode, allowed_targets, allowed_actions,
                    max_actions_per_incident, cooldown_seconds, expires_at_utc,
                    policy_digest, updated_by, is_active
                )
                VALUES ($1, 1, 'OBSERVE_ONLY', $2, $3, 1, 600, $4, $5, $6::uuid, TRUE)
                """,
                body.app_id,
                body.allowed_targets,
                body.allowed_actions,
                expires,
                p_digest,
                actor.user_id,
            )
            await write_audit_event(
                conn,
                actor_id=actor.user_id,
                actor_role=actor.role,
                action="APP_REGISTER",
                target_type="monitored_app",
                target_id=body.app_id,
                outcome="SUCCESS",
                request_id=req_id,
                metadata={"namespace": body.namespace, "default_mode": "OBSERVE_ONLY"},
            )
    result = serialize_record(app_row)
    result["mode"] = "OBSERVE_ONLY"
    return result


@router.get("/services")
async def list_services(
    app_id: str | None = Query(default=None),
    cursor: str | None = Query(default=None),
    limit: int = Query(default=25, ge=1, le=100),
    actor: Actor = Depends(require_role("VIEWER")),
    db: DatabasePool = Depends(get_db),
) -> dict:
    """BR-02 / BR-04 / A12 / PERF-01: Cursor-paginated discovered services without blocking read latency."""
    decoded = _decode_services_cursor(cursor)
    _schedule_live_heartbeat_refresh(db)

    clauses: list[str] = []
    params: list[Any] = []
    if app_id:
        params.append(app_id)
        clauses.append(f"app_id = ${len(params)}")
    if decoded is not None:
        c_app, c_name, c_uuid = decoded
        params.extend([c_app, c_name, c_uuid])
        p_app = len(params) - 2
        p_name = len(params) - 1
        p_id = len(params)
        clauses.append(f"(app_id, logical_name, service_id) > (${p_app}, ${p_name}, ${p_id}::uuid)")

    where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    params.append(limit + 1)
    rows = await db.fetch(
        f"""
        SELECT * FROM services
        {where_sql}
        ORDER BY app_id ASC, logical_name ASC, service_id ASC
        LIMIT ${len(params)}
        """,
        *params,
    )

    has_more = len(rows) > limit
    page = rows[:limit]
    next_cursor = (
        _encode_services_cursor(page[-1]["app_id"], page[-1]["logical_name"], page[-1]["service_id"])
        if has_more and page
        else None
    )

    now = datetime.now(timezone.utc)
    items = []
    for r in page:
        item = serialize_record(r)
        last_seen: datetime | None = r["last_seen_utc"]
        obs_state = str(r.get("observation_state") or ("OBSERVED" if last_seen is not None else "UNOBSERVED"))
        if last_seen is None or obs_state == "UNOBSERVED":
            item["health_status"] = "UNKNOWN"
            item["is_stale"] = True
            item["staleness_seconds"] = None
            items.append(item)
            continue
        lag_s = max(0.0, (now - last_seen).total_seconds())
        is_stale = lag_s > 60.0
        if is_stale:
            health = "STALE"
        elif r["replicas_ready"] < r["replicas_desired"] or r["replicas_ready"] == 0:
            health = "DEGRADED"
        else:
            health = "HEALTHY"
        item["health_status"] = health
        item["is_stale"] = is_stale
        item["staleness_seconds"] = round(lag_s, 1)
        items.append(item)
    return {"items": items, "next_cursor": next_cursor}


@router.get("/topology")
async def get_topology(
    app_id: str = Query(default="seat-reservation"),
    actor: Actor = Depends(require_role("VIEWER")),
    db: DatabasePool = Depends(get_db),
) -> dict:
    """BR-02 / PERF-01: Observed dependency graph + staleness flags (non-blocking)."""
    _schedule_live_heartbeat_refresh(db)
    now = datetime.now(timezone.utc)
    svc_rows = await db.fetch(
        "SELECT * FROM services WHERE app_id = $1 ORDER BY logical_name ASC",
        app_id,
    )
    edge_rows = await db.fetch(
        "SELECT * FROM topology_edges WHERE app_id = $1 ORDER BY edge_id ASC",
        app_id,
    )

    nodes = []
    for r in svc_rows:
        last_seen: datetime | None = r["last_seen_utc"]
        obs_state = str(r.get("observation_state") or ("OBSERVED" if last_seen is not None else "UNOBSERVED"))
        node = serialize_record(r)
        if last_seen is None or obs_state == "UNOBSERVED":
            node["is_stale"] = True
            node["health_status"] = "UNKNOWN"
        else:
            lag_s = max(0.0, (now - last_seen).total_seconds())
            node["is_stale"] = lag_s > 60.0
            node["health_status"] = (
                "STALE"
                if lag_s > 60.0
                else ("DEGRADED" if r["replicas_ready"] < r["replicas_desired"] else "HEALTHY")
            )
        nodes.append(node)

    edges = []
    for e in edge_rows:
        lag_s = max(0.0, (now - e["last_seen_utc"]).total_seconds())
        edge = serialize_record(e)
        edge["is_stale"] = lag_s > 120.0
        edges.append(edge)

    return {"app_id": app_id, "nodes": nodes, "edges": edges, "observed_at_utc": now.isoformat()}


async def _validate_registered_service(db: DatabasePool, service: str) -> str:
    if not _SAFE_NAME_RE.match(service):
        raise APIError(422, "INVALID_SERVICE_NAME", "Invalid service identifier.")
    exists = await db.fetchval("SELECT 1 FROM services WHERE logical_name = $1", service)
    if not exists:
        raise APIError(404, "SERVICE_NOT_FOUND", f"Service '{service}' is not registered.")
    return service


def _signal_range(minutes: int, start: datetime | None, end: datetime | None) -> tuple[datetime, datetime]:
    now = datetime.now(timezone.utc)
    if start is None and end is None:
        return now - timedelta(minutes=minutes), now
    if (not start or not end or not start.tzinfo or not end.tzinfo or start >= end
            or end > now + timedelta(seconds=5) or end - start > timedelta(days=1)):
        raise APIError(422, "INVALID_SIGNAL_RANGE", "Use an ordered UTC interval of up to 24 hours.")
    return start, end


@router.get("/telemetry/metrics")
async def proxy_metrics(
    service: str = Query(default="booking-gateway"),
    metric: Literal[
        "request_rate",
        "latency_p95",
        "error_rate",
        "pool_saturation",
        "pool_acquire_p95",
        "db_blocked_sessions",
        "cpu_usage",
        "memory_usage",
    ] = Query(default="latency_p95"),
    window_minutes: int = Query(default=15, ge=1, le=1440),
    start_utc: datetime | None = None,
    end_utc: datetime | None = None,
    actor: Actor = Depends(require_role("VIEWER")),
    db: DatabasePool = Depends(get_db),
) -> dict:
    """Strictly allowlisted read-only Prometheus proxy (never arbitrary PromQL)."""
    safe_service = await _validate_registered_service(db, service)
    raw_ns = await db.fetchval("SELECT namespace FROM services WHERE logical_name = $1 LIMIT 1", safe_service)
    safe_ns = str(raw_ns or "app-workload")
    if not _SAFE_NAME_RE.match(safe_ns):
        raise APIError(422, "INVALID_NAMESPACE", "Invalid service namespace.")
    settings = get_settings()
    promql = _PROM_TEMPLATES[metric].format(service=safe_service, namespace=safe_ns)
    start, now = _signal_range(window_minutes, start_utc, end_utc)

    try:
        async with httpx.AsyncClient(timeout=4.0) as client:
            resp = await client.get(
                f"{settings.prometheus_url.rstrip('/')}/api/v1/query_range",
                params={
                    "query": promql,
                    "start": f"{start.timestamp():.3f}",
                    "end": f"{now.timestamp():.3f}",
                    "step": "15s" if (now - start).total_seconds() <= 3600 else "60s",
                },
            )
            resp.raise_for_status()
            payload = resp.json()
            if payload.get("status") != "success":
                raise ValueError("PROMETHEUS_QUERY_FAILED")
            series = payload["data"]["result"]
            return {
                "status": "AVAILABLE",
                "source": "prometheus",
                "service": safe_service,
                "metric": metric,
                "window_minutes": window_minutes,
                "series": series,
                "observed_at_utc": now.isoformat(),
            }
    except Exception as exc:
        return {
            "status": "UNAVAILABLE",
            "source": "prometheus",
            "service": safe_service,
            "metric": metric,
            "window_minutes": window_minutes,
            "series": [],
            "error": str(exc),
            "observed_at_utc": now.isoformat(),
        }


def _parse_window_minutes(window: str | None, window_minutes: int) -> int:
    if not window:
        return window_minutes
    w = window.strip().lower()
    m = re.match(r"^(\d+)\s*([mh])$", w)
    if not m:
        return window_minutes
    val = int(m.group(1))
    if m.group(2) == "h":
        val *= 60
    return max(1, min(val, 1440))


@router.get("/telemetry/resources")
async def proxy_resources(
    app_id: str | None = Query(default=None),
    window_minutes: int = Query(default=15, ge=1, le=1440),
    window: str | None = Query(default=None),
    start_utc: datetime | None = None,
    end_utc: datetime | None = None,
    actor: Actor = Depends(require_role("VIEWER")),
    db: DatabasePool = Depends(get_db),
) -> dict:
    """FR-16: Read-only CPU/RAM per-app totals with named service and pod readings from Prometheus."""
    _ = actor
    if app_id is not None and not _SAFE_NAME_RE.match(app_id):
        raise APIError(422, "INVALID_APP_ID", "Invalid application identifier.")

    eff_minutes = _parse_window_minutes(window, window_minutes)
    _start, now = _signal_range(eff_minutes, start_utc, end_utc)
    window_label = window.strip() if (window and window.strip()) else f"{eff_minutes}m"
    rate_win = "1m" if eff_minutes <= 15 else ("5m" if eff_minutes <= 60 else "15m")

    if app_id:
        rows = await db.fetch(
            "SELECT app_id, logical_name, namespace, component_type FROM services WHERE app_id = $1 ORDER BY app_id ASC, logical_name ASC",
            app_id,
        )
    else:
        rows = await db.fetch(
            "SELECT app_id, logical_name, namespace, component_type FROM services ORDER BY app_id ASC, logical_name ASC"
        )

    services_meta = [
        {
            "app_id": str(r["app_id"]),
            "logical_name": str(r["logical_name"]),
            "namespace": str(r["namespace"]),
            "component_type": str(r["component_type"]),
        }
        for r in rows
        if _SAFE_NAME_RE.match(str(r["namespace"])) and _SAFE_NAME_RE.match(str(r["logical_name"]))
    ]
    namespaces = sorted({s["namespace"] for s in services_meta})
    if not services_meta or not namespaces:
        return {
            "status": "AVAILABLE",
            "available": False,
            "unavailable_reason": "NO_REGISTERED_SERVICES",
            "source": "prometheus",
            "window": window_label,
            "window_minutes": eff_minutes,
            "apps": [],
            "services": [],
            "observed_at_utc": now.isoformat(),
        }

    ns_regex = "|".join(namespaces)
    selector = f'namespace=~"{ns_regex}",container!="",container!="POD"'
    settings = get_settings()
    prom_url = settings.prometheus_url

    try:
        async with httpx.AsyncClient(timeout=4.0) as client:
            cpu_res, mem_res, quota_res, period_res, mem_lim_res = await asyncio.gather(
                _prom_instant_query(client, prom_url, f"sum by (namespace, pod, container) (rate(container_cpu_usage_seconds_total{{{selector}}}[{rate_win}]))"),
                _prom_instant_query(client, prom_url, f"sum by (namespace, pod, container) (container_memory_working_set_bytes{{{selector}}}) / 1048576"),
                _prom_instant_query(client, prom_url, f"sum by (namespace, pod, container) (container_spec_cpu_quota{{{selector}}})"),
                _prom_instant_query(client, prom_url, f"sum by (namespace, pod, container) (container_spec_cpu_period{{{selector}}})"),
                _prom_instant_query(client, prom_url, f"sum by (namespace, pod, container) (container_spec_memory_limit_bytes{{{selector}}}) / 1048576"),
                return_exceptions=True,
            )
    except Exception as exc:
        return {
            "status": "UNAVAILABLE",
            "available": False,
            "unavailable_reason": "PROMETHEUS_UNAVAILABLE",
            "source": "prometheus",
            "window": window_label,
            "window_minutes": eff_minutes,
            "apps": [],
            "services": [],
            "error": str(exc),
            "observed_at_utc": now.isoformat(),
        }

    if isinstance(cpu_res, BaseException) and isinstance(mem_res, BaseException):
        return {
            "status": "UNAVAILABLE",
            "available": False,
            "unavailable_reason": "PROMETHEUS_UNAVAILABLE",
            "source": "prometheus",
            "window": window_label,
            "window_minutes": eff_minutes,
            "apps": [],
            "services": [],
            "error": f"{cpu_res}; {mem_res}",
            "observed_at_utc": now.isoformat(),
        }

    pods_by_svc: dict[tuple[str, str], dict[tuple[str, str], dict[str, Any]]] = {}

    def _ensure_pod(ns: str, pod: str, container: str) -> dict[str, Any] | None:
        svc = _match_service_for_pod(pod, ns, services_meta)
        if svc is None:
            return None
        svc_key = (svc["app_id"], svc["logical_name"])
        pod_map = pods_by_svc.setdefault(svc_key, {})
        pod_key = (pod, container)
        if pod_key not in pod_map:
            pod_map[pod_key] = {
                "pod": pod,
                "container": container,
                "cpu_cores": None,
                "memory_mib": None,
                "cpu_quota": None,
                "cpu_period": None,
                "memory_limit_mib": None,
            }
        return pod_map[pod_key]

    def _apply_series(series: Any, field: str, positive_only: bool = False) -> None:
        if isinstance(series, BaseException):
            return
        for item in series:
            labels = item.get("metric", {})
            ns = str(labels.get("namespace") or "")
            pod = str(labels.get("pod") or "")
            container = str(labels.get("container") or "")
            if not ns or not pod:
                continue
            val = _parse_prom_scalar(item.get("value"))
            if val is None or (positive_only and val <= 0):
                continue
            entry = _ensure_pod(ns, pod, container)
            if entry is not None:
                entry[field] = val

    _apply_series(cpu_res, "cpu_cores")
    _apply_series(mem_res, "memory_mib")
    _apply_series(quota_res, "cpu_quota", positive_only=True)
    _apply_series(period_res, "cpu_period", positive_only=True)
    _apply_series(mem_lim_res, "memory_limit_mib", positive_only=True)

    service_readings: list[dict[str, Any]] = []
    app_buckets: dict[str, dict[str, Any]] = {}

    for svc in services_meta:
        svc_key = (svc["app_id"], svc["logical_name"])
        raw_pods = sorted(pods_by_svc.get(svc_key, {}).values(), key=lambda p: (p["pod"], p["container"]))
        pods: list[dict[str, Any]] = []
        for p in raw_pods:
            q, per = p["cpu_quota"], p["cpu_period"]
            cpu_lim = round(q / per, 4) if q is not None and per is not None and per > 0 else None
            mem_lim = round(p["memory_limit_mib"], 2) if p["memory_limit_mib"] is not None else None
            pods.append(
                {
                    "pod": p["pod"],
                    "container": p["container"],
                    "cpu_cores": round(p["cpu_cores"], 6) if p["cpu_cores"] is not None else None,
                    "memory_mib": round(p["memory_mib"], 2) if p["memory_mib"] is not None else None,
                    "cpu_limit_cores": cpu_lim,
                    "memory_limit_mib": mem_lim,
                }
            )

        cpu_vals = [p["cpu_cores"] for p in pods if p["cpu_cores"] is not None]
        mem_vals = [p["memory_mib"] for p in pods if p["memory_mib"] is not None]
        cpu_total = round(sum(cpu_vals), 6) if cpu_vals else None
        mem_total = round(sum(mem_vals), 2) if mem_vals else None
        cpu_lims = [p["cpu_limit_cores"] for p in pods if p["cpu_limit_cores"] is not None]
        mem_lims = [p["memory_limit_mib"] for p in pods if p["memory_limit_mib"] is not None]
        cpu_lim_total = round(sum(cpu_lims), 4) if pods and len(cpu_lims) == len(pods) else None
        mem_lim_total = round(sum(mem_lims), 2) if pods and len(mem_lims) == len(pods) else None
        cpu_pct = round((cpu_total / cpu_lim_total) * 100.0, 2) if cpu_total is not None and cpu_lim_total and cpu_lim_total > 0 else None
        mem_pct = round((mem_total / mem_lim_total) * 100.0, 2) if mem_total is not None and mem_lim_total and mem_lim_total > 0 else None

        service_readings.append(
            {
                "app_id": svc["app_id"],
                "logical_name": svc["logical_name"],
                "namespace": svc["namespace"],
                "component_type": svc["component_type"],
                "cpu_cores": cpu_total,
                "memory_mib": mem_total,
                "cpu_limit_cores": cpu_lim_total,
                "memory_limit_mib": mem_lim_total,
                "cpu_pct": cpu_pct,
                "memory_pct": mem_pct,
                "pods": pods,
            }
        )

        bucket = app_buckets.setdefault(
            svc["app_id"],
            {
                "app_id": svc["app_id"],
                "services_total": 0,
                "services_cpu_reported": 0,
                "services_memory_reported": 0,
                "pod_count": 0,
                "cpu_cores_sum": 0.0,
                "memory_mib_sum": 0.0,
                "cpu_limit_sum": 0.0,
                "cpu_limit_count": 0,
                "memory_limit_sum": 0.0,
                "memory_limit_count": 0,
            },
        )
        bucket["services_total"] += 1
        bucket["pod_count"] += len(pods)
        if cpu_total is not None:
            bucket["services_cpu_reported"] += 1
            bucket["cpu_cores_sum"] += cpu_total
        if mem_total is not None:
            bucket["services_memory_reported"] += 1
            bucket["memory_mib_sum"] += mem_total
        if cpu_lim_total is not None:
            bucket["cpu_limit_count"] += 1
            bucket["cpu_limit_sum"] += cpu_lim_total
        if mem_lim_total is not None:
            bucket["memory_limit_count"] += 1
            bucket["memory_limit_sum"] += mem_lim_total

    apps_out: list[dict[str, Any]] = []
    for aid in sorted(app_buckets):
        b = app_buckets[aid]
        cpu_total = round(b["cpu_cores_sum"], 6) if b["services_cpu_reported"] > 0 else None
        mem_total = round(b["memory_mib_sum"], 2) if b["services_memory_reported"] > 0 else None
        # Only publish app-wide limit/percentage when every service in the app reported a limit.
        cpu_lim = round(b["cpu_limit_sum"], 4) if b["services_total"] > 0 and b["cpu_limit_count"] == b["services_total"] else None
        mem_lim = round(b["memory_limit_sum"], 2) if b["services_total"] > 0 and b["memory_limit_count"] == b["services_total"] else None
        apps_out.append(
            {
                "app_id": aid,
                "services_total": b["services_total"],
                "services_cpu_reported": b["services_cpu_reported"],
                "services_memory_reported": b["services_memory_reported"],
                "pod_count": b["pod_count"],
                "cpu_cores": cpu_total,
                "memory_mib": mem_total,
                "cpu_limit_cores": cpu_lim,
                "memory_limit_mib": mem_lim,
                "cpu_pct": (
                    round((cpu_total / cpu_lim) * 100.0, 2)
                    if cpu_total is not None and cpu_lim and cpu_lim > 0 and b["services_cpu_reported"] == b["services_total"]
                    else None
                ),
                "memory_pct": (
                    round((mem_total / mem_lim) * 100.0, 2)
                    if mem_total is not None and mem_lim and mem_lim > 0 and b["services_memory_reported"] == b["services_total"]
                    else None
                ),
            }
        )

    exporter_available = any(
        s.get("cpu_cores") is not None or s.get("memory_mib") is not None
        for s in service_readings
    )
    return {
        "status": "AVAILABLE",
        "available": exporter_available,
        "unavailable_reason": None if exporter_available else "Not reported by cluster exporter",
        "source": "prometheus",
        "window": window_label,
        "window_minutes": eff_minutes,
        "apps": apps_out,
        "services": service_readings,
        "observed_at_utc": now.isoformat(),
    }


@router.get("/telemetry/ai-host")
async def proxy_ai_host_telemetry(
    actor: Actor = Depends(require_role("VIEWER")),
) -> dict:
    """R2: Read-only AI host GPU/VRAM telemetry routed strictly through intelligence-worker:8090/internal/ai-host."""
    _ = actor
    now_iso = datetime.now(timezone.utc).isoformat()
    ask_url = os.getenv(
        "INTELLIGENCE_WORKER_ASK_URL",
        "http://intelligence-worker.aiops-platform.svc.cluster.local:8090/internal/ask",
    ).strip()
    worker_ai_host_url = os.getenv("INTELLIGENCE_WORKER_AI_HOST_URL", "").strip()
    if not worker_ai_host_url:
        if ask_url.endswith("/internal/ask"):
            worker_ai_host_url = ask_url[: -len("/internal/ask")] + "/internal/ai-host"
        else:
            worker_ai_host_url = "http://intelligence-worker.aiops-platform.svc.cluster.local:8090/internal/ai-host"

    internal_token = os.getenv("AIOPS_INTERNAL_ASK_TOKEN", "").strip()
    headers = {"X-Internal-Token": internal_token} if internal_token else {}
    fallback = {
        "available": False,
        "status": "UNAVAILABLE",
        "gpu_name": None,
        "vram_used_mb": None,
        "vram_total_mb": None,
        "gpu_util_pct": None,
        "loaded_models": [],
        "loaded_model": None,
        "model_name": os.getenv("OLLAMA_MODEL", "qwen3.5:4b"),
        "observed_at_utc": now_iso,
    }
    try:
        async with httpx.AsyncClient(timeout=4.0) as client:
            resp = await client.get(worker_ai_host_url, headers=headers)
        if resp.status_code != 200:
            return {**fallback, "error": f"AI host proxy HTTP {resp.status_code}"}
        data = resp.json()
        if not isinstance(data, dict):
            return fallback
        available = bool(data.get("available"))
        return {
            "available": available,
            "status": "AVAILABLE" if available else "UNAVAILABLE",
            "gpu_name": data.get("gpu_name"),
            "vram_used_mb": data.get("vram_used_mb"),
            "vram_total_mb": data.get("vram_total_mb"),
            "gpu_util_pct": data.get("gpu_util_pct"),
            "loaded_models": data.get("loaded_models") if isinstance(data.get("loaded_models"), list) else [],
            "loaded_model": data.get("loaded_model"),
            "model_name": data.get("model_name") or fallback["model_name"],
            "observed_at_utc": data.get("observed_at_utc") or now_iso,
        }
    except Exception as exc:
        return {**fallback, "error": str(exc)}


@router.get("/telemetry/logs")
async def proxy_logs(
    service: str = Query(default="reservation-service"),
    level: Literal["ALL", "INFO", "WARNING", "ERROR"] = Query(default="ALL"),
    window_minutes: int = Query(default=15, ge=1, le=1440),
    start_utc: datetime | None = None,
    end_utc: datetime | None = None,
    limit: int = Query(default=100, ge=1, le=200),
    actor: Actor = Depends(require_role("VIEWER")),
    db: DatabasePool = Depends(get_db),
) -> dict:
    """Strictly allowlisted read-only Loki proxy (never arbitrary LogQL)."""
    safe_service = await _validate_registered_service(db, service)
    settings = get_settings()
    start, now = _signal_range(window_minutes, start_utc, end_utc)
    level_clause = f' |= "{level}"' if level != "ALL" else ""
    queries = [f'{{service_name="{safe_service}"}}{level_clause}', f'{{service="{safe_service}"}}{level_clause}']

    try:
        streams: list[dict[str, Any]] = []
        async with httpx.AsyncClient(timeout=4.0) as client:
            for logql in queries:
                resp = await client.get(
                    f"{settings.loki_url.rstrip('/')}/loki/api/v1/query_range",
                    params={
                        "query": logql,
                        "start": str(int(start.timestamp() * 1e9)),
                        "end": str(int(now.timestamp() * 1e9)),
                        "limit": str(limit),
                        "direction": "BACKWARD",
                    },
                )
                resp.raise_for_status()
                streams = resp.json().get("data", {}).get("result", [])
                if streams:
                    break
            entries = []
            for s in streams:
                labels = s.get("stream", {})
                for ts_ns, line in s.get("values", []):
                    entries.append({"ts_ns": ts_ns, "labels": labels, "line": line})
            return {
                "status": "AVAILABLE",
                "source": "loki",
                "service": safe_service,
                "entries": entries[:limit],
                "observed_at_utc": now.isoformat(),
            }
    except Exception as exc:
        return {
            "status": "UNAVAILABLE",
            "source": "loki",
            "service": safe_service,
            "entries": [],
            "error": str(exc),
            "observed_at_utc": now.isoformat(),
        }


@router.get("/telemetry/traces")
async def proxy_traces(
    service: str = Query(default="booking-gateway"),
    min_duration_ms: int = Query(default=0, ge=0, le=60000),
    limit: int = Query(default=25, ge=1, le=50),
    window_minutes: int = Query(default=15, ge=1, le=1440),
    start_utc: datetime | None = None,
    end_utc: datetime | None = None,
    actor: Actor = Depends(require_role("VIEWER")),
    db: DatabasePool = Depends(get_db),
) -> dict:
    """Strictly allowlisted read-only Tempo trace search proxy."""
    safe_service = await _validate_registered_service(db, service)
    settings = get_settings()
    start, now = _signal_range(window_minutes, start_utc, end_utc)
    params: dict[str, Any] = {"start": int(start.timestamp()), "end": int(now.timestamp()), "tags": f"service.name={safe_service}", "limit": limit}
    if min_duration_ms > 0:
        params["minDuration"] = f"{min_duration_ms}ms"

    try:
        async with httpx.AsyncClient(timeout=4.0) as client:
            resp = await client.get(f"{settings.tempo_url.rstrip('/')}/api/search", params=params)
            resp.raise_for_status()
            traces = resp.json().get("traces", [])
            return {
                "status": "AVAILABLE",
                "source": "tempo",
                "service": safe_service,
                "traces": traces,
                "observed_at_utc": now.isoformat(),
            }
    except Exception as exc:
        return {
            "status": "UNAVAILABLE",
            "source": "tempo",
            "service": safe_service,
            "traces": [],
            "error": str(exc),
            "observed_at_utc": now.isoformat(),
        }
