"""BR-013/014. Independent measurement of supported application recovery windows."""
from datetime import datetime, timezone
import asyncio
import json
import math
import os

import asyncpg
import httpx

from .probes import AppDbSeatIntegrityReader


async def measure_recovery(conn, incident, job, application, reads_ok):
    """Return evidence only when the complete observation contract can be evaluated."""
    prom = os.getenv("PROMETHEUS_URL")
    if not prom or not reads_ok:
        return None
    row = await conn.fetchrow("""
        SELECT r.proposed_diff_json, r.created_at_utc, s.window_end_utc, s.evidence_items_json
        FROM durable_jobs j
        JOIN recommendations r ON r.recommendation_id::text = j.payload_json->>'recommendation_id'
        JOIN evidence_snapshots s ON s.snapshot_id=r.evidence_snapshot_id AND s.incident_id=r.incident_id
        WHERE j.job_id=$1::uuid AND r.incident_id=$2::uuid
          AND j.payload_json->>'analysis_id'=r.analysis_id::text
          AND r.status NOT IN ('SUPERSEDED','EXPIRED')
    """, job, incident)
    if not row:
        return None
    diff = json.loads(row["proposed_diff_json"])
    target = diff.get("target_entity")
    mechanism = diff.get("catalogue_id")
    orders_queue = application == "order-processor" and mechanism == "TRF-03" and target == "order-processor"
    orders_dns = application == "order-processor" and mechanism == "NET-03" and target == "order-processor"
    orders = orders_queue or orders_dns
    seats_pool = application == "seat-reservation" and mechanism == "DB-01" and target in ("reservation-service","availability-service")
    seats_lock = application == "seat-reservation" and mechanism == "DB-02" and target in ("reservation-service","availability-service","app-postgres")
    if not (orders or seats_pool or seats_lock):
        return None
    now = int(datetime.now(timezone.utc).timestamp())
    if now - row["created_at_utc"].timestamp() < 180:
        return None
    desired = await conn.fetchval(
        "SELECT replicas_desired FROM services WHERE app_id=$1 AND logical_name=$2 AND namespace='app-workload'",
        application, target,
    )
    if not desired:
        return None
    service = "order-processor" if orders else "booking-gateway"
    prom_target = "reservation-service" if (seats_lock and target == "app-postgres") else target
    source = json.loads(row["evidence_items_json"])
    traffic = [float(item["value"]) for item in source if item["entity_uid"] == service and item["measure"] == "rps"]
    if len(traffic) != 1 or not math.isfinite(traffic[0]) or traffic[0] <= 0:
        return None
    scope = f'namespace="app-workload",service="{service}"'
    prefix = "order_http" if orders else "http"
    histogram = "order_http_duration_seconds_bucket" if orders else "http_request_duration_seconds_bucket"
    queries = {
        "attempts": f"sum(increase({prefix}_requests_total{{{scope}}}[60s]))",
        "success": f'sum(increase({prefix}_requests_total{{{scope},status_class=~"2.."}}[60s]))',
        "p95": f"histogram_quantile(0.95,sum by(le)(rate({histogram}{{{scope}}}[60s]))) * 1000",
        "up": f'min(min_over_time(up{{namespace="app-workload",service="{prom_target}"}}[60s]))',
        "instances": f'count(count by(pod_uid)(up{{namespace="app-workload",service="{prom_target}",pod_uid!=""}} == 1))',
        "fresh": f'time()-min(timestamp(up{{namespace="app-workload",service="{prom_target}"}}))',
    }
    if orders_queue:
        queries.update(depth=f"max(max_over_time(order_queue_depth{{{scope}}}[60s]))",
                       paused=f"max(max_over_time(order_consumer_paused{{{scope}}}[60s]))",
                       processed=f"sum(increase(order_processed_total{{{scope}}}[60s]))")
    elif orders_dns:
        queries.update(dns_err=f"sum(increase(order_dns_errors_total{{{scope}}}[60s]))",
                       direct_ip=f"min(min_over_time(order_dns_direct_ip_probe_ok{{{scope}}}[60s]))")
    elif seats_pool:
        pool = f'namespace="app-workload",service="{target}"'
        queries["wait"] = f"histogram_quantile(0.95,sum by(le)(rate(db_pool_acquire_duration_seconds_bucket{{{pool}}}[60s])))"
    async with httpx.AsyncClient(timeout=3,trust_env=False) as client:
        async def series(query):
            response = await client.get(prom.rstrip("/")+"/api/v1/query_range",
                                        params=dict(query=query,start=now-120,end=now,step=60))
            response.raise_for_status()
            result, = response.json()["data"]["result"]
            samples = result["values"]
            if [point[0] for point in samples] != [now-120,now-60,now]:
                raise ValueError("Incomplete observation")
            return [float(point[1]) for point in samples]
        values = await asyncio.gather(*(series(query) for query in queries.values()))
    windows = [dict(zip(queries, sample)) for sample in zip(*values)]
    for w in windows:
        if not all(math.isfinite(x) and x >= 0 for x in w.values()):
            return None
        if w["instances"] != desired or w["fresh"] > 30 or w["up"] != 1 or w["attempts"] < 20 or w["success"] > w["attempts"] + 1e-6:
            return None
    if orders_queue:
        cleared = all(w["depth"] < 5 and w["paused"] == 0 for w in windows)
        total_proc = sum(w["processed"] for w in windows)
        total_succ = sum(w["success"] for w in windows)
        integrity = all(w["processed"] > 0 for w in windows) and (total_proc + 1.0 >= total_succ)
    elif orders_dns:
        cleared = all(w["dns_err"] == 0 and w["direct_ip"] >= 1.0 for w in windows)
        integrity = sum(w["success"] for w in windows) >= 20.0
    elif seats_lock:
        dsn = os.getenv("APP_DB_RO_URL")
        if not dsn:
            return None
        async with asyncpg.create_pool(dsn, min_size=1, max_size=1, timeout=3, command_timeout=3) as pool:
            check = await AppDbSeatIntegrityReader(pool).check_seat_integrity()
            lock_waiters = int(
                await pool.fetchval(
                    "SELECT COUNT(*) FROM pg_stat_activity WHERE datname = current_database() AND wait_event_type = 'Lock'"
                )
                or 0
            )
        if not check.available:
            return None
        cleared = (lock_waiters == 0) and all(
            w["p95"] < 500.0 and (w["success"] / max(w["attempts"], 1.0)) >= 0.99 for w in windows
        )
        integrity = check.duplicate_seat_count == check.orphan_reserved_seats == 0
    else:
        cleared = all(w["wait"] < 0.5 for w in windows)
        dsn = os.getenv("APP_DB_RO_URL")
        if not dsn:
            return None
        async with asyncpg.create_pool(dsn,min_size=1,max_size=1,timeout=3,command_timeout=3) as pool:
            check = await AppDbSeatIntegrityReader(pool).check_seat_integrity()
        if not check.available:
            return None
        integrity = check.duplicate_seat_count == check.orphan_reserved_seats == 0
    return dict(windows=windows,baseline=traffic[0],target=target,mechanism=mechanism,
                end_utc=now,cleared=cleared,integrity=integrity)
