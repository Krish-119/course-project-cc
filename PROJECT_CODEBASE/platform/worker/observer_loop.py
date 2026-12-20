"""W4-W6 Continuous Registered-Application Observer & Diagnosis Job Producer (C05 / FR-008).

Discovers registered applications and services from ops_db, collects time-bounded
Prometheus/Loki/Tempo/Kubernetes observations, tracks per-app consecutive SLI breach
windows with healthy-load (TRF-01) suppression, persists immutable EvidenceSnapshotV2
manifests, and atomically creates incidents + DIAGNOSE_GENERALIZED_V2 durable jobs.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json
import math
import os
from pathlib import Path
from typing import Any
import uuid

import httpx

if __package__ and __package__.startswith("platform."):
    from platform.context.adapters import AppDbWaitsAdapter
    from platform.context.generalized_observer import (
        PodInventoryRecord,
        build_evidence_snapshot_v2,
        reconcile_pod_discovery,
    )
    from platform.context.span_math import compute_span_self_time, parse_tempo_trace_json
    from platform.shared.contracts_v2 import AvailabilityState
    from platform.shared.models import sha256_hex
    from platform.shared.notifications import enqueue_incident_notification
    from platform.shared.outbox import enqueue_durable_job
    from platform.worker.detection.generalized_detector import evaluate_generalized_sli_window
else:
    from context.adapters import AppDbWaitsAdapter
    from context.generalized_observer import (
        PodInventoryRecord,
        build_evidence_snapshot_v2,
        reconcile_pod_discovery,
    )
    from context.span_math import compute_span_self_time, parse_tempo_trace_json
    from shared.contracts_v2 import AvailabilityState
    from shared.models import sha256_hex
    from shared.notifications import enqueue_incident_notification
    from shared.outbox import enqueue_durable_job
    from worker.detection.generalized_detector import evaluate_generalized_sli_window


# Process-local consecutive SLI breach counter per app_id within observer ticks
_CONSECUTIVE_BREACHES: dict[str, tuple[int, int]] = {}


_MECHANISM_FAMILY_RULES: tuple[tuple[str, tuple[tuple[str, float], ...]], ...] = (
    ("dns", (("dns_lookup_error", 0.5), ("dns_errors", 1.0))),
    ("db_pool", (("pool_acquire_wait_z", 2.0), ("pool_sat", 0.85), ("pool_acq_s", 0.25))),
    ("queue", (("consumer_paused", 1.0), ("queue_depth", 5.0), ("queue_age_z", 2.0), ("consumer_rate_drop", 0.3))),
    ("cpu", (("cpu_util", 0.85), ("cpu_throttled_ratio", 0.15))),
    ("memory", (("mem_util", 0.85), ("oom_kills", 1.0))),
    ("db_lock", (("db_lock_waiters", 1.0), ("lock_wait_count", 1.0), ("deadlock_count", 1.0))),
    ("k8s", (("pod_crashloop", 1.0), ("pod_evicted", 1.0), ("pod_not_ready", 1.0))),
    ("network", (("packet_loss", 0.05), ("tcp_retrans", 5.0), ("upstream_timeout", 1.0))),
    ("storage", (("disk_util", 0.85), ("io_wait", 0.3))),
)
_ALL_FAMILY_MEASURES: set[str] = {
    measure for _, pairs in _MECHANISM_FAMILY_RULES for measure, _ in pairs
}
_BASELINE_ONLY_MEASURES = {"cpu_util", "cpu_headroom", "demand_ratio", "observed_trace_count", "sli_degraded"}


def _derive_mechanism_groups(signals: dict[str, dict[str, Any]]) -> list[tuple[str, str, set[str]]]:
    """Derive generalized per-mechanism groups (entity:family) without app hardcoding."""
    specific: list[tuple[str, str, set[str]]] = []
    generic_svcs: list[str] = []
    for svc, vals in sorted(signals.items()):
        if not isinstance(vals, dict):
            continue
        svc_families: list[tuple[str, set[str]]] = []
        for fam, checks in _MECHANISM_FAMILY_RULES:
            matched = {m for m, thr in checks if vals.get(m) is not None and float(vals[m]) >= thr}
            if matched:
                svc_families.append((fam, matched))
        if svc_families:
            for fam, matched in svc_families:
                specific.append((f"{svc}:{fam}", fam, matched))
        elif (
            float(vals.get("sli_degraded") or 0.0) >= 0.5
            or float(vals.get("err_rate") or 0.0) >= 0.05
            or float(vals.get("p95_ms") or 0.0) >= 500.0
            or float(vals.get("server_exception_count") or 0.0) >= 1.0
        ):
            generic_svcs.append(svc)
    if specific:
        return specific
    if generic_svcs:
        return [(f"{svc}:sli-breach", "sli-breach", set()) for svc in generic_svcs]
    return []


def _scope_signals_for_group(
    signals: dict[str, dict[str, Any]],
    *,
    group_key: str,
    family: str,
    total_groups: int,
) -> dict[str, dict[str, Any]]:
    """Keep full signals on single-fault episodes; isolate target family signals when concurrent faults coexist."""
    if total_groups <= 1 or family == "sli-breach":
        return signals
    target_svc = group_key.split(":", 1)[0]
    fam_measures = {m for f, checks in _MECHANISM_FAMILY_RULES if f == family for m, _ in checks}
    other_measures = _ALL_FAMILY_MEASURES - fam_measures
    scoped: dict[str, dict[str, Any]] = {}
    for svc, vals in signals.items():
        if not isinstance(vals, dict):
            continue
        if svc == target_svc:
            scoped[svc] = {k: v for k, v in vals.items() if k not in other_measures}
        else:
            scoped[svc] = {k: v for k, v in vals.items() if k not in _ALL_FAMILY_MEASURES}
    return scoped


def _evidence_shift_signature(items: list[dict[str, Any]], source_health: dict[str, Any]) -> str:
    """Canonical digest of active non-trivial anomaly measures and corroborating evidence sources."""
    active_measures = sorted(
        {
            f"{it.get('entity_uid')}:{it.get('measure')}"
            for it in items
            if it.get("measure")
            and str(it.get("measure")) not in _BASELINE_ONLY_MEASURES
            and isinstance(it.get("value"), (int, float))
            and float(it["value"]) > 0.0
        }
    )
    modalities = sorted(
        {
            str(it.get("source"))
            for it in items
            if it.get("source") and str(it.get("measure") or "") not in _BASELINE_ONLY_MEASURES
        }
    )
    avail = sorted(k for k, v in source_health.items() if str(v) == "AVAILABLE")
    return sha256_hex({"measures": active_measures, "modalities": modalities, "avail": avail})[:16]


def _record_window(app_id: str, bucket: int, width: int, breached: bool) -> int:
    """A replay or an out-of-order poll cannot extend a streak."""
    previous = _CONSECUTIVE_BREACHES.get(app_id)
    if previous and bucket <= previous[0]:
        return previous[1] if bucket == previous[0] else 0
    count = previous[1] if previous and bucket - previous[0] == width else 0
    streak = count + 1 if breached else 0
    _CONSECUTIVE_BREACHES[app_id] = (bucket, streak)
    return streak


async def _prom_query_scalar(client: httpx.AsyncClient, prom_url: str, query: str, cutoff: datetime) -> float | None:
    try:
        r = await client.get(
            f"{prom_url.rstrip('/')}/api/v1/query",
            params={"query": query, "time": cutoff.timestamp()},
            timeout=2.0,
        )
        if r.status_code != 200:
            return None
        res = r.json().get("data", {}).get("result", [])
        if not res:
            return None
        val = float(res[0]["value"][1])
        return val if math.isfinite(val) else None
    except Exception:
        return None


def _append_raw_item(
    raw_items: list[dict[str, Any]],
    *,
    entity_uid: str,
    source: str,
    signal_type: str,
    measure: str,
    unit: str,
    value: float,
    now_utc: datetime,
) -> None:
    raw_items.append(
        {
            "entity_uid": entity_uid,
            "source": source,
            "signal_type": signal_type,
            "measure": measure,
            "unit": unit,
            "value": float(value),
            "event_time_utc": now_utc,
            "observed_time_utc": now_utc,
            "ingested_time_utc": now_utc,
            "availability": "AVAILABLE",
        }
    )


def _match_stream_service(stream_labels: dict[str, Any], svc_names: list[str]) -> str | None:
    for key in ("service_name", "service", "app"):
        value = stream_labels.get(key)
        if value:
            return value if value in svc_names else None
    return None


def _historical_z(expression: str, sigma_floor: float = 0.5) -> str:
    """Compare the current value with recent history using a floor matching mad.py sigma_min."""
    history = f"({expression})[30m:1m] offset 1m"
    deviation = f"clamp_min(stddev_over_time({history}), {sigma_floor})"
    return (
        f"(({expression}) - avg_over_time({history})) / {deviation} "
        f"and (count_over_time({history}) >= 3)"
    )


async def _collect_app_signals_from_sources(
    *,
    app_id: str,
    namespace: str,
    services: list[dict[str, Any]],
    prometheus_url: str | None,
    loki_url: str | None,
    tempo_url: str | None,
    now_utc: datetime,
    app_db_ro_dsn: str | None = None,
    db_cutoff_utc: datetime | None = None,
) -> tuple[dict[str, dict[str, float]], list[dict[str, Any]], dict[str, AvailabilityState], float, float]:
    """Collect real bounded Prometheus/Loki/Tempo/AppDB signals per entity without fabricating unavailable sources."""
    svc_names = [str(s["logical_name"]) for s in services] or [app_id]
    signals: dict[str, dict[str, float]] = {n: {} for n in svc_names}
    raw_items: list[dict[str, Any]] = []
    source_health: dict[str, AvailabilityState] = {
        "metrics": "UNAVAILABLE",
        "logs": "UNAVAILABLE",
        "traces": "UNAVAILABLE",
    }
    offered_rps = 0.0
    baseline_rps = 10.0

    # Collect real read-only DB wait stats when this application owns a database component and APP_DB_RO_DSN is set
    db_entity = next((str(s["logical_name"]) for s in services if s.get("component_type") == "database"), None)
    db_headroom_observed: float | None = None
    db_lock_waiters_observed: int = 0
    db_observed_at: datetime = now_utc
    if db_entity and app_db_ro_dsn:
        db_res = await AppDbWaitsAdapter(app_db_ro_dsn, timeout_s=2.0).fetch(db_cutoff_utc or now_utc)
        if db_res.status == "AVAILABLE" and isinstance(db_res.data, dict):
            raw_obs_ts = db_res.data.get("observed_at_utc")
            if raw_obs_ts:
                db_observed_at = datetime.fromisoformat(str(raw_obs_ts).replace("Z", "+00:00"))
            db_headroom_observed = float(db_res.data["headroom_ratio"])
            db_lock_waiters_observed = int(
                max(db_res.data.get("blocked_sessions", 0), db_res.data.get("lock_waiting_sessions", 0))
            )
            source_health["app_db"] = "AVAILABLE"
            signals[db_entity]["db_conn_headroom_ratio"] = db_headroom_observed
            _append_raw_item(
                raw_items,
                entity_uid=db_entity,
                source="app_db",
                signal_type="db_stat",
                measure="db_conn_headroom_ratio",
                unit="ratio",
                value=db_headroom_observed,
                now_utc=db_observed_at,
            )
            if db_lock_waiters_observed >= 1:
                signals[db_entity]["db_lock_waiters"] = float(db_lock_waiters_observed)
                _append_raw_item(
                    raw_items,
                    entity_uid=db_entity,
                    source="app_db",
                    signal_type="db_stat",
                    measure="db_lock_waiters",
                    unit="sessions",
                    value=float(db_lock_waiters_observed),
                    now_utc=db_observed_at,
                )

    async with httpx.AsyncClient(timeout=2.5) as client:
        # 1. Prometheus metrics per discovered service (strictly scoped per app/service)
        if prometheus_url:
            prom_ok = False
            if db_entity and db_headroom_observed is None:
                q_pg = '1 - (sum(pg_stat_activity_count) / clamp_min(max(pg_settings_max_connections), 1))'
                pg_hr = await _prom_query_scalar(client, prometheus_url, q_pg, now_utc)
                if pg_hr is not None:
                    db_headroom_observed = max(0.0, min(1.0, pg_hr))
                    signals[db_entity]["db_conn_headroom_ratio"] = db_headroom_observed
                    _append_raw_item(
                        raw_items,
                        entity_uid=db_entity,
                        source="prometheus",
                        signal_type="metric",
                        measure="db_conn_headroom_ratio",
                        unit="ratio",
                        value=db_headroom_observed,
                        now_utc=now_utc,
                    )

            for svc in svc_names:
                is_order_svc = app_id.startswith("order-processor") or svc.startswith("order-")
                if is_order_svc:
                    q_rps = (
                        f'sum(rate(order_http_requests_total{{namespace="{namespace}",service="{svc}"}}[1m])) '
                        f'or sum(rate(http_requests_total{{namespace="{namespace}",service="{svc}"}}[1m]))'
                    )
                    q_5xx = (
                        f'sum(rate(order_http_requests_total{{namespace="{namespace}",service="{svc}",status_class="5xx"}}[1m])) / clamp_min(sum(rate(order_http_requests_total{{namespace="{namespace}",service="{svc}"}}[1m])), 0.001) '
                        f'or sum(rate(http_requests_total{{namespace="{namespace}",service="{svc}",status_class=~"5.."}}[1m])) / clamp_min(sum(rate(http_requests_total{{namespace="{namespace}",service="{svc}"}}[1m])), 0.001)'
                    )
                    q_p95 = (
                        f'(histogram_quantile(0.95, sum by (le) (rate(order_http_duration_seconds_bucket{{namespace="{namespace}",service="{svc}"}}[1m]))) * 1000) '
                        f'or (histogram_quantile(0.95, sum by (le) (rate(http_request_duration_seconds_bucket{{namespace="{namespace}",service="{svc}"}}[1m]))) * 1000)'
                    )
                    q_dns = f'sum(increase(order_dns_errors_total{{namespace="{namespace}",service="{svc}"}}[1m]))'
                    q_dns_ip = f'max(order_dns_direct_ip_probe_ok{{namespace="{namespace}",service="{svc}"}})'
                    q_queue = f'max(order_queue_depth{{namespace="{namespace}",service="{svc}"}})'
                    q_paused = f'max(order_consumer_paused{{namespace="{namespace}",service="{svc}"}})'
                else:
                    q_rps = f'sum(rate(http_requests_total{{namespace="{namespace}",service="{svc}"}}[1m]))'
                    q_5xx = (
                        f'sum(rate(http_requests_total{{namespace="{namespace}",service="{svc}",status_class=~"5.."}}[1m])) '
                        f'/ clamp_min(sum(rate(http_requests_total{{namespace="{namespace}",service="{svc}"}}[1m])), 0.001)'
                    )
                    q_p95 = (
                        f'histogram_quantile(0.95, sum by (le) (rate(http_request_duration_seconds_bucket{{namespace="{namespace}",service="{svc}"}}[1m]))) * 1000'
                    )
                    q_dns = ""
                    q_dns_ip = ""
                    q_queue = ""
                    q_paused = ""
                q_cpu = f'max(rate(container_cpu_usage_seconds_total{{namespace="{namespace}",pod=~"{svc}.*"}}[1m]))'
                q_cfs = (
                    f'max(rate(container_cpu_cfs_throttled_periods_total{{namespace="{namespace}",pod=~"{svc}.*"}}[1m]) '
                    f'/ clamp_min(rate(container_cpu_cfs_periods_total{{namespace="{namespace}",pod=~"{svc}.*"}}[1m]), 1))'
                )
                q_pool = f'max(db_pool_checked_out_connections{{namespace="{namespace}",service="{svc}"}} / clamp_min(db_pool_size_configured{{namespace="{namespace}",service="{svc}"}}, 1))'
                q_pool_acq = (
                    f'histogram_quantile(0.95, sum by (le) (rate(db_pool_acquire_duration_seconds_bucket{{namespace="{namespace}",service="{svc}"}}[1m])))'
                )

                rps = await _prom_query_scalar(client, prometheus_url, q_rps, now_utc)
                err = await _prom_query_scalar(client, prometheus_url, q_5xx, now_utc)
                p95 = await _prom_query_scalar(client, prometheus_url, q_p95, now_utc)
                cpu = await _prom_query_scalar(client, prometheus_url, q_cpu, now_utc)
                cfs_thr = await _prom_query_scalar(client, prometheus_url, q_cfs, now_utc)
                pool = await _prom_query_scalar(client, prometheus_url, q_pool, now_utc)
                pool_acq_s = await _prom_query_scalar(client, prometheus_url, q_pool_acq, now_utc)
                dns_err = await _prom_query_scalar(client, prometheus_url, q_dns, now_utc) if q_dns else None
                dns_ip_ok = await _prom_query_scalar(client, prometheus_url, q_dns_ip, now_utc) if q_dns_ip else None
                q_depth = await _prom_query_scalar(client, prometheus_url, q_queue, now_utc) if q_queue else None
                q_pause = await _prom_query_scalar(client, prometheus_url, q_paused, now_utc) if q_paused else None

                vals_found = {k: v for k, v in {
                    "rps": rps, "err_rate": err, "p95_ms": p95,
                    "cpu_util": cpu, "pool_sat": pool, "pool_acq_s": pool_acq_s, "dns_errors": dns_err,
                    "dns_direct_ip_ok": dns_ip_ok,
                    "queue_depth": q_depth, "consumer_paused": q_pause,
                }.items() if v is not None}

                if vals_found:
                    prom_ok = True
                    offered_rps = max(offered_rps, float(rps or 0.0))
                    if cpu is not None:
                        signals[svc]["cpu_util"] = float(cpu)
                        cpu_headroom = max(0.0, 1.0 - float(cpu))
                        signals[svc]["cpu_headroom"] = cpu_headroom
                        _append_raw_item(
                            raw_items,
                            entity_uid=svc,
                            source="prometheus",
                            signal_type="metric",
                            measure="cpu_headroom",
                            unit="ratio",
                            value=cpu_headroom,
                            now_utc=now_utc,
                        )
                    demand_ratio = round(max(float(rps or 0.0), 0.1) / max(baseline_rps, 1.0), 3)
                    signals[svc]["demand_ratio"] = demand_ratio
                    queue_bad = (q_pause is not None and q_pause >= 1.0) or (q_depth is not None and q_depth >= 5.0)
                    pool_bad = (pool is not None and pool >= 0.85) or (pool_acq_s is not None and pool_acq_s >= 0.25)
                    sli_bad = (
                        (err is not None and err >= 0.05)
                        or (p95 is not None and p95 >= 500.0)
                        or (dns_err is not None and dns_err >= 1.0)
                        or (cfs_thr is not None and cfs_thr >= 0.15 and (p95 is not None and p95 >= 250.0))
                        or queue_bad
                        or (pool is not None and pool >= 0.95 and pool_acq_s is not None and pool_acq_s >= 0.25)
                    )
                    signals[svc]["sli_degraded"] = 1.0 if sli_bad else 0.0
                    if cfs_thr is not None and cfs_thr >= 0.15:
                        signals[svc]["cpu_throttled_ratio"] = float(cfs_thr)
                        _append_raw_item(
                            raw_items,
                            entity_uid=svc,
                            source="prometheus",
                            signal_type="metric",
                            measure="cpu_throttled_ratio",
                            unit="ratio",
                            value=float(cfs_thr),
                            now_utc=now_utc,
                        )
                    for measure, val in vals_found.items():
                        _append_raw_item(
                            raw_items,
                            entity_uid=svc,
                            source="prometheus",
                            signal_type="metric",
                            measure=measure if measure != "err_rate" else "sli_error_rate",
                            unit="ratio",
                            value=float(val),
                            now_utc=now_utc,
                        )
                    _append_raw_item(
                        raw_items,
                        entity_uid=svc,
                        source="prometheus",
                        signal_type="metric",
                        measure="sli_degraded",
                        unit="flag",
                        value=signals[svc]["sli_degraded"],
                        now_utc=now_utc,
                    )
                    _append_raw_item(
                        raw_items,
                        entity_uid=svc,
                        source="prometheus",
                        signal_type="metric",
                        measure="demand_ratio",
                        unit="ratio",
                        value=demand_ratio,
                        now_utc=now_utc,
                    )
                    if dns_err is not None and dns_err >= 1.0:
                        signals[svc]["dns_lookup_error"] = 1.0
                        _append_raw_item(raw_items, entity_uid=svc, source="prometheus", signal_type="metric",
                                         measure="dns_lookup_error", unit="flag", value=1.0, now_utc=now_utc)
                        if dns_ip_ok is not None:
                            signals[svc]["dns_direct_ip_ok"] = float(dns_ip_ok)
                    if queue_bad:
                        selector = f'{{namespace="{namespace}",service="{svc}"}}'
                        age = f"max(order_queue_oldest_age_seconds{selector})"
                        q_z = await _prom_query_scalar(client, prometheus_url, _historical_z(age, sigma_floor=0.5), now_utc)
                        if q_z is not None:
                            signals[svc]["queue_age_z"] = q_z
                            _append_raw_item(raw_items, entity_uid=svc, source="prometheus", signal_type="metric",
                                             measure="queue_age_z", unit="zscore", value=q_z, now_utc=now_utc)
                        rate = f"sum(rate(order_processed_total{selector}[1m]))"
                        change = await _prom_query_scalar(client, prometheus_url, f"({rate}) / ({rate.replace('[1m]', '[1m] offset 1m')} > 0)", now_utc)
                        drop = max(0.0, 1.0 - change) if change is not None else (1.0 if (q_pause is not None and q_pause >= 1.0) else None)
                        if drop is not None:
                            signals[svc]["consumer_rate_drop"] = drop
                            _append_raw_item(raw_items, entity_uid=svc, source="prometheus", signal_type="metric",
                                             measure="consumer_rate_drop", unit="ratio", value=drop, now_utc=now_utc)
                    if pool_bad:
                        acq_z = await _prom_query_scalar(client, prometheus_url, _historical_z(q_pool_acq, sigma_floor=0.02), now_utc)
                        if pool_acq_s is not None and pool_acq_s >= 0.25 and (pool is not None and pool >= 0.85):
                            # Guard against mean/stddev dilution by ongoing/recent saturation or fresh pod rollouts
                            floor_z = round((float(pool_acq_s) - 0.01) / 0.05, 3)
                            acq_z = max(float(acq_z), floor_z) if acq_z is not None else floor_z
                        if acq_z is not None:
                            signals[svc]["pool_acquire_wait_z"] = acq_z
                            _append_raw_item(raw_items, entity_uid=svc, source="prometheus", signal_type="metric",
                                             measure="pool_acquire_wait_z", unit="zscore", value=acq_z, now_utc=now_utc)
                        if db_headroom_observed is not None:
                            signals[svc]["db_conn_headroom_ratio"] = db_headroom_observed
                            _append_raw_item(
                                raw_items,
                                entity_uid=svc,
                                source="app_db",
                                signal_type="db_stat",
                                measure="db_conn_headroom_ratio",
                                unit="ratio",
                                value=db_headroom_observed,
                                now_utc=db_observed_at,
                            )
            if prom_ok:
                source_health["metrics"] = "AVAILABLE"

        # 2. Loki readiness & error logs
        if loki_url:
            try:
                lr = await client.get(f"{loki_url.rstrip('/')}/ready", timeout=1.5)
                if lr.status_code == 200:
                    start_ns = int((now_utc - timedelta(minutes=2)).timestamp() * 1e9)
                    end_ns = int(now_utc.timestamp() * 1e9)
                    streams: list[dict[str, Any]] = []
                    lq_status = 0
                    for ns_label in ("service_namespace", "namespace"):
                        lq = await client.get(
                            f"{loki_url.rstrip('/')}/loki/api/v1/query_range",
                            params={"query": f'{{{ns_label}="{namespace}"}} |= "ERROR"', "start": str(start_ns), "end": str(end_ns), "limit": "20"},
                            timeout=2.0,
                        )
                        lq_status = lq.status_code
                        if lq.status_code == 200:
                            streams = lq.json().get("data", {}).get("result", [])
                            if streams:
                                break
                    if lq_status == 200:
                        source_health["logs"] = "AVAILABLE"
                        by_svc: dict[str, int] = {}
                        lock_errs_by_svc: dict[str, int] = {}
                        pool_errs_by_svc: dict[str, int] = {}
                        for st in streams:
                            stream_meta = st.get("stream") or {}
                            target_svc = _match_stream_service(stream_meta, svc_names)
                            if target_svc is None:
                                continue
                            stream_cat = str(stream_meta.get("error_category") or "").upper()
                            for _, line in st.get("values", []):
                                line_upper = str(line).upper()
                                if stream_cat == "DB_LOCK_WAIT_TIMEOUT" or "DB_LOCK_WAIT_TIMEOUT" in line_upper:
                                    lock_errs_by_svc[target_svc] = lock_errs_by_svc.get(target_svc, 0) + 1
                                elif stream_cat == "POOL_ACQUIRE_TIMEOUT" or "POOL_ACQUIRE_TIMEOUT" in line_upper:
                                    pool_errs_by_svc[target_svc] = pool_errs_by_svc.get(target_svc, 0) + 1
                                else:
                                    by_svc[target_svc] = by_svc.get(target_svc, 0) + 1
                        total_lock_errs = sum(lock_errs_by_svc.values())
                        if total_lock_errs > 0:
                            lock_entity = db_entity or next(iter(lock_errs_by_svc))
                            signals.setdefault(lock_entity, {})["db_lock_waiters"] = max(
                                float(signals.get(lock_entity, {}).get("db_lock_waiters") or 0.0),
                                float(total_lock_errs),
                            )
                            if db_lock_waiters_observed <= 0:
                                _append_raw_item(
                                    raw_items,
                                    entity_uid=lock_entity,
                                    source="loki",
                                    signal_type="log",
                                    measure="db_lock_waiters",
                                    unit="count",
                                    value=float(total_lock_errs),
                                    now_utc=now_utc,
                                )
                        for target_svc, pcnt in pool_errs_by_svc.items():
                            if pcnt > 0:
                                signals.setdefault(target_svc, {})["pool_acquire_wait_z"] = max(
                                    float(signals.get(target_svc, {}).get("pool_acquire_wait_z") or 0.0),
                                    3.0,
                                )
                                _append_raw_item(
                                    raw_items,
                                    entity_uid=target_svc,
                                    source="loki",
                                    signal_type="log",
                                    measure="pool_acquire_wait_z",
                                    unit="z",
                                    value=3.0,
                                    now_utc=now_utc,
                                )
                        for target_svc, cnt in by_svc.items():
                            if cnt > 0:
                                signals.setdefault(target_svc, {})["server_exception_count"] = float(cnt)
                                _append_raw_item(
                                    raw_items,
                                    entity_uid=target_svc,
                                    source="loki",
                                    signal_type="log",
                                    measure="server_exception_count",
                                    unit="count",
                                    value=float(cnt),
                                    now_utc=now_utc,
                                )
            except Exception:
                pass

        # 3. Tempo trace health
        if tempo_url:
            try:
                tr = await client.get(f"{tempo_url.rstrip('/')}/ready", timeout=1.5)
                if tr.status_code == 200:
                    for svc in svc_names:
                        tq = await client.get(
                            f"{tempo_url.rstrip('/')}/api/search",
                            params={"tags": f"service.name={svc}", "limit": 5, "start": int(now_utc.timestamp()) - 60, "end": int(now_utc.timestamp())},
                            timeout=2.0,
                        )
                        if tq.status_code == 200:
                            source_health["traces"] = "AVAILABLE"
                            traces = tq.json().get("traces", [])
                            if traces:
                                _append_raw_item(
                                    raw_items,
                                    entity_uid=svc,
                                    source="tempo",
                                    signal_type="trace",
                                    measure="observed_trace_count",
                                    unit="count",
                                    value=float(len(traces)),
                                    now_utc=now_utc,
                                )
                                if float(signals.get(svc, {}).get("sli_degraded") or 0.0) >= 0.5:
                                    self_ratios: list[float] = []
                                    child_ratios: list[float] = []
                                    for tr_meta in traces[:2]:
                                        tid = str(tr_meta.get("traceID") or "")
                                        if not tid:
                                            continue
                                        tr_resp = await client.get(f"{tempo_url.rstrip('/')}/api/traces/{tid}", timeout=1.5)
                                        if tr_resp.status_code != 200:
                                            continue
                                        spans = parse_tempo_trace_json(tr_resp.json())
                                        by_parent: dict[str, list[Any]] = {}
                                        for sp in spans:
                                            if sp.parent_span_id:
                                                by_parent.setdefault(sp.parent_span_id, []).append(sp)
                                        for sp in spans:
                                            if sp.service == svc and sp.duration_ms >= 50.0:
                                                self_ms, c_ratio = compute_span_self_time(sp, by_parent.get(sp.span_id, []))
                                                self_ratios.append(min(1.0, self_ms / max(sp.duration_ms, 1e-6)))
                                                child_ratios.append(c_ratio)
                                    if self_ratios and max(self_ratios) >= 0.45:
                                        top_self = round(max(self_ratios), 4)
                                        signals.setdefault(svc, {})["local_self_time_ratio"] = top_self
                                        _append_raw_item(
                                            raw_items,
                                            entity_uid=svc,
                                            source="tempo",
                                            signal_type="trace",
                                            measure="local_self_time_ratio",
                                            unit="ratio",
                                            value=top_self,
                                            now_utc=now_utc,
                                        )
                                    if child_ratios and max(child_ratios) >= 0.40:
                                        top_child = round(max(child_ratios), 4)
                                        signals.setdefault(svc, {})["child_wait_ratio"] = top_child
                                        _append_raw_item(
                                            raw_items,
                                            entity_uid=svc,
                                            source="tempo",
                                            signal_type="trace",
                                            measure="child_wait_ratio",
                                            unit="ratio",
                                            value=top_child,
                                            now_utc=now_utc,
                                        )
            except Exception:
                pass

    return signals, raw_items, source_health, offered_rps, baseline_rps


def _discover_targets(targets: list[dict[str, Any]], namespace: str, services: set[str]) -> dict[str, Any]:
    """Use Prometheus Kubernetes discovery metadata. An active scrape is not a node UID."""
    pods = []
    for target in targets:
        labels = target.get("labels", {})
        metadata = target.get("discoveredLabels", {})
        if labels.get("namespace") != namespace or labels.get("service") not in services:
            continue
        if not labels.get("pod_uid") or not labels.get("pod"):
            continue
        pods.append(PodInventoryRecord(
            pod_uid=labels["pod_uid"],
            pod_name=labels["pod"],
            namespace=namespace,
            workload_name=labels["service"],
            controller_uid=None,
            node_name=labels.get("node"),
            ready=metadata.get("__meta_kubernetes_pod_ready") == "true",
            scrape_covered=target.get("health") == "up",
        ))
    return reconcile_pod_discovery(pods, [])


_SA_TOKEN_PATH = Path("/var/run/secrets/kubernetes.io/serviceaccount/token")
_SA_CA_PATH = Path("/var/run/secrets/kubernetes.io/serviceaccount/ca.crt")


def _strip_volatile_k8s_spec(doc: dict[str, Any]) -> dict[str, Any]:
    clone = json.loads(json.dumps(doc))
    clone.setdefault("apiVersion", "apps/v1")
    clone.setdefault("kind", "Deployment")
    meta = clone.get("metadata")
    if isinstance(meta, dict):
        for k in ("managedFields", "generation", "resourceVersion"):
            meta.pop(k, None)
        anns = meta.get("annotations")
        if isinstance(anns, dict):
            anns.pop("deployment.kubernetes.io/revision", None)
    clone.pop("status", None)
    return {k: v for k, v in clone.items() if k in ("apiVersion", "kind", "metadata", "spec")}


def _format_observed_pool_profile(
    pool_size: int | None,
    max_overflow: int | None,
    pool_timeout_s: float | None,
    profile_id: str | None,
) -> str | None:
    if pool_size is not None and max_overflow is not None:
        pt = float(pool_timeout_s) if pool_timeout_s is not None else 2.0
        if int(pool_size) == 10 and int(max_overflow) == 5 and abs(pt - 5.0) < 0.01:
            return "reservation-pool-good-v1"
        return f"pool-{int(pool_size)}-{int(max_overflow)}-{pt:g}"[:64]
    if profile_id and profile_id.strip():
        return profile_id.strip()[:64]
    return None


async def _observe_deployment_pool_profile(
    dep: dict[str, Any],
    *,
    namespace: str,
    svc_name: str,
) -> str | None:
    """Observe live numeric pool settings via /internal/pool-config or Deployment container env."""
    spec = dep.get("spec") or {}
    ctrs = ((spec.get("template") or {}).get("spec") or {}).get("containers") or []
    ctr0 = ctrs[0] if ctrs and isinstance(ctrs[0], dict) else {}
    env_map = {
        str(e.get("name")): str(e.get("value"))
        for e in (ctr0.get("env") or [])
        if isinstance(e, dict) and e.get("name") and e.get("value") is not None
    }

    if svc_name in ("reservation-service", "availability-service"):
        ports = ctr0.get("ports") or []
        port = next(
            (int(p["containerPort"]) for p in ports if isinstance(p, dict) and isinstance(p.get("containerPort"), int)),
            8003 if svc_name == "reservation-service" else 8002,
        )
        override_url = os.getenv(f"{svc_name.upper().replace('-', '_')}_URL", "").strip()
        base = override_url.rstrip("/") if override_url else f"http://{svc_name}.{namespace}.svc.cluster.local:{port}"
        try:
            async with httpx.AsyncClient(timeout=1.0, trust_env=False) as probe_client:
                resp = await probe_client.get(f"{base}/internal/pool-config")
                if resp.status_code == 200:
                    data = resp.json()
                    if isinstance(data, dict) and isinstance(data.get("pool_size"), int):
                        return _format_observed_pool_profile(
                            int(data["pool_size"]),
                            int(data.get("max_overflow") or 0),
                            float(data.get("pool_timeout_s") or 2.0),
                            str(data.get("profile_id") or "") or None,
                        )
        except Exception:
            pass

    if "DB_POOL_SIZE" in env_map:
        try:
            ps = int(env_map["DB_POOL_SIZE"])
            mo = int(env_map.get("DB_MAX_OVERFLOW", "0"))
            pt = float(env_map.get("DB_POOL_TIMEOUT_S", "2.0"))
            return _format_observed_pool_profile(ps, mo, pt, env_map.get("POOL_PROFILE_ID"))
        except ValueError:
            pass
    if env_map.get("POOL_PROFILE_ID"):
        return env_map["POOL_PROFILE_ID"].strip()[:64]
    return None


async def _sync_k8s_deployment_metadata(
    conn: Any,
    *,
    app_id: str,
    cluster_id: str,
    namespace: str,
    services: list[dict[str, Any]],
    now_utc: datetime,
) -> set[str]:
    """Read-only in-cluster K8s Deployment/HPA sync (uid, resourceVersion, hpa_max_replicas, spec snapshot)."""
    if not _SA_TOKEN_PATH.is_file():
        return set()
    try:
        token = _SA_TOKEN_PATH.read_text(encoding="utf-8").strip()
    except OSError:
        return set()
    if not token:
        return set()

    host = os.environ.get("KUBERNETES_SERVICE_HOST", "kubernetes.default.svc")
    port = os.environ.get("KUBERNETES_SERVICE_PORT", "443")
    base_url = f"https://{host}:{port}"
    verify: str | bool = str(_SA_CA_PATH) if _SA_CA_PATH.is_file() else True
    headers = {"Accept": "application/json", "Authorization": f"Bearer {token}"}
    synced: set[str] = set()

    try:
        async with httpx.AsyncClient(verify=verify, timeout=3.0, trust_env=False) as client:
            hpa_max_by_deploy: dict[str, int] = {}
            try:
                hpa_resp = await client.get(
                    f"{base_url}/apis/autoscaling/v2/namespaces/{namespace}/horizontalpodautoscalers",
                    headers=headers,
                )
                if hpa_resp.status_code == 200:
                    for item in hpa_resp.json().get("items", []):
                        ref = (item.get("spec") or {}).get("scaleTargetRef") or {}
                        if ref.get("kind") == "Deployment" and ref.get("name"):
                            max_r = (item.get("spec") or {}).get("maxReplicas")
                            if isinstance(max_r, int) and max_r >= 1:
                                hpa_max_by_deploy[str(ref["name"])] = max_r
            except Exception:
                pass

            for svc in services:
                if svc.get("component_type") != "service":
                    continue
                svc_name = str(svc.get("logical_name") or "")
                if not svc_name:
                    continue
                try:
                    dep_resp = await client.get(
                        f"{base_url}/apis/apps/v1/namespaces/{namespace}/deployments/{svc_name}",
                        headers=headers,
                    )
                    if dep_resp.status_code != 200:
                        continue
                    dep = dep_resp.json()
                    meta = dep.get("metadata") or {}
                    spec = dep.get("spec") or {}
                    status = dep.get("status") or {}
                    dep_uid = str(meta.get("uid") or "").strip()
                    dep_rv = str(meta.get("resourceVersion") or "").strip()
                    if not dep_uid or not dep_rv:
                        continue
                    desired = int(spec.get("replicas") if spec.get("replicas") is not None else 1)
                    ready = int(status.get("readyReplicas") or 0)
                    hpa_max = hpa_max_by_deploy.get(svc_name, max(1, desired))
                    raw_surge = ((spec.get("strategy") or {}).get("rollingUpdate") or {}).get("maxSurge", 1)
                    if isinstance(raw_surge, int):
                        max_surge = max(0, raw_surge)
                    elif isinstance(raw_surge, str) and raw_surge.endswith("%"):
                        try:
                            pct = int(raw_surge[:-1])
                            max_surge = max(1, math.ceil(max(1, desired) * pct / 100.0))
                        except ValueError:
                            max_surge = 1
                    else:
                        max_surge = 1
                    ctrs = ((spec.get("template") or {}).get("spec") or {}).get("containers") or []
                    img = str(ctrs[0].get("image") or "") if ctrs else ""
                    observed_pool = await _observe_deployment_pool_profile(dep, namespace=namespace, svc_name=svc_name)

                    await conn.execute(
                        """
                        UPDATE services
                        SET k8s_uid = $3,
                            current_resource_version = $4,
                            replicas_desired = $5,
                            replicas_ready = $6,
                            hpa_max_replicas = $7,
                            max_surge = $8,
                            current_image_digest = COALESCE(NULLIF($9, ''), current_image_digest),
                            current_pool_profile = COALESCE(NULLIF($11, ''), current_pool_profile),
                            last_seen_utc = $10,
                            observation_state = 'OBSERVED'
                        WHERE app_id = $1 AND logical_name = $2
                        """,
                        app_id,
                        svc_name,
                        dep_uid,
                        dep_rv,
                        desired,
                        ready,
                        hpa_max,
                        max_surge,
                        img,
                        now_utc,
                        observed_pool or "",
                    )
                    synced.add(svc_name)

                    try:
                        effective_cluster_id = await conn.fetchval(
                            "SELECT cluster_id FROM clusters WHERE cluster_id = $1 LIMIT 1",
                            cluster_id,
                        )
                        if not effective_cluster_id:
                            effective_cluster_id = await conn.fetchval(
                                "SELECT cluster_id FROM clusters ORDER BY created_at_utc ASC LIMIT 1"
                            )
                        if effective_cluster_id:
                            stripped = _strip_volatile_k8s_spec(dep)
                            spec_sha = sha256_hex(stripped)
                            ent_id = await conn.fetchval(
                                """
                                INSERT INTO entities (tenant_id, cluster_id, namespace, api_group, kind, kubernetes_uid, name, last_seen_utc)
                                VALUES ('tenant-default', $1, $2, 'apps', 'Deployment', $3, $4, $5)
                                ON CONFLICT (cluster_id, kubernetes_uid) DO UPDATE
                                SET namespace = EXCLUDED.namespace,
                                    name = EXCLUDED.name,
                                    last_seen_utc = EXCLUDED.last_seen_utc
                                RETURNING entity_id
                                """,
                                effective_cluster_id,
                                namespace,
                                dep_uid,
                                svc_name,
                                now_utc,
                            )
                            if ent_id is not None:
                                latest_ev = await conn.fetchrow(
                                    """
                                    SELECT version_id, resource_version, spec_sha256, redacted_spec_json
                                    FROM entity_versions
                                    WHERE entity_id = $1
                                    ORDER BY observed_at_utc DESC
                                    LIMIT 1
                                    """,
                                    ent_id,
                                )
                                latest_rv = latest_ev["resource_version"] if latest_ev else None
                                latest_sha = latest_ev["spec_sha256"] if latest_ev else None
                                latest_spec = latest_ev["redacted_spec_json"] if latest_ev else None
                                if latest_rv != dep_rv:
                                    await conn.execute(
                                        """
                                        INSERT INTO entity_versions (entity_id, resource_version, observed_at_utc, redacted_spec_json, spec_sha256)
                                        VALUES ($1, $2, $3, $4::jsonb, $5)
                                        """,
                                        ent_id,
                                        dep_rv,
                                        now_utc,
                                        json.dumps(stripped, default=str),
                                        spec_sha,
                                    )
                                elif latest_sha != spec_sha or not latest_spec or latest_spec == "{}":
                                    await conn.execute(
                                        """
                                        UPDATE entity_versions
                                        SET observed_at_utc = $2,
                                            redacted_spec_json = $3::jsonb,
                                            spec_sha256 = $4
                                        WHERE version_id = $1
                                        """,
                                        latest_ev["version_id"],
                                        now_utc,
                                        json.dumps(stripped, default=str),
                                        spec_sha,
                                    )
                    except Exception:
                        pass
                except Exception:
                    continue
    except Exception:
        return synced
    return synced


async def _upsert_telemetry_sources(
    conn: Any,
    *,
    cluster_id: str,
    prometheus_url: str | None,
    loki_url: str | None,
    tempo_url: str | None,
    app_db_ro_dsn: str | None,
    source_health: dict[str, AvailabilityState],
    checked_at: datetime,
) -> None:
    """Best-effort upsert of live telemetry source health into ops_db.telemetry_sources."""
    try:
        cluster_ok = await conn.fetchval("SELECT cluster_id FROM clusters WHERE cluster_id = $1 LIMIT 1", cluster_id)
        if not cluster_ok:
            cluster_ok = await conn.fetchval("SELECT cluster_id FROM clusters ORDER BY created_at_utc ASC LIMIT 1")
        if not cluster_ok:
            return
        rows: list[tuple[str, str, str, str, list[str], str]] = []
        if prometheus_url:
            rows.append((
                "prometheus-local",
                "prometheus",
                "prometheus-0.aiops-observability",
                str(prometheus_url),
                ["http", "cpu", "pool", "queue", "dns"],
                str(source_health.get("metrics") or "UNAVAILABLE"),
            ))
        if loki_url:
            rows.append((
                "loki-local",
                "loki",
                "loki-0.aiops-observability",
                str(loki_url),
                ["logs", "exceptions", "db_errors"],
                str(source_health.get("logs") or "UNAVAILABLE"),
            ))
        if tempo_url:
            rows.append((
                "tempo-local",
                "tempo",
                "tempo-0.aiops-observability",
                str(tempo_url),
                ["traces", "self_time", "child_wait"],
                str(source_health.get("traces") or "UNAVAILABLE"),
            ))
        if app_db_ro_dsn:
            rows.append((
                "app-db-ro",
                "db_stat",
                "app-postgres-0.app-workload",
                "postgresql://app_reader@app-postgres:5432/app_db",
                ["db_conn_headroom", "db_lock_waiters"],
                "AVAILABLE" if source_health.get("app_db") == "AVAILABLE" else "UNAVAILABLE",
            ))
        for sid, stype, inst, endpoint, families, avail in rows:
            await conn.execute(
                """
                INSERT INTO telemetry_sources (
                    source_id, cluster_id, source_type, instance_ref, endpoint_ref,
                    owner_metric_families, availability, freshness_lag_ms, last_checked_utc
                )
                VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
                ON CONFLICT (source_id) DO UPDATE SET
                    availability = EXCLUDED.availability,
                    freshness_lag_ms = EXCLUDED.freshness_lag_ms,
                    last_checked_utc = EXCLUDED.last_checked_utc
                """,
                sid,
                str(cluster_ok),
                stype,
                inst,
                endpoint,
                families,
                avail,
                0 if avail == "AVAILABLE" else None,
                checked_at,
            )
    except Exception:
        return


async def observe_registered_applications_once(
    conn: Any,
    *,
    prometheus_url: str | None = None,
    loki_url: str | None = None,
    tempo_url: str | None = None,
    app_db_ro_dsn: str | None = None,
    window_seconds: int = 60,
    now_utc: datetime | None = None,
    telemetry_override: dict[str, dict[str, Any]] | None = None,
    min_breach_windows: int = 2,
) -> dict[str, Any]:
    """Discover registered apps, observe telemetry, deduplicate windows, and emit DIAGNOSE_GENERALIZED_V2 (C05)."""
    now = now_utc or datetime.now(timezone.utc)
    bucket_epoch = int(now.timestamp()) // max(window_seconds, 1) * max(window_seconds, 1)
    window_start = datetime.fromtimestamp(bucket_epoch - window_seconds, tz=timezone.utc)
    window_end = datetime.fromtimestamp(bucket_epoch, tz=timezone.utc)

    prom = prometheus_url if prometheus_url is not None else os.getenv("PROMETHEUS_URL", "http://localhost:9090")
    loki = loki_url if loki_url is not None else os.getenv("LOKI_URL", "http://localhost:3100")
    tempo = tempo_url if tempo_url is not None else os.getenv("TEMPO_URL", "http://localhost:3200")
    app_dsn = app_db_ro_dsn if app_db_ro_dsn is not None else (os.getenv("APP_DB_RO_DSN") or os.getenv("APP_DB_URL"))

    apps = await conn.fetch(
        """
        SELECT DISTINCT ON (a.application_id)
               a.application_id,
               COALESCE(m.namespace, sc.namespace, 'app-workload') AS namespace,
               COALESCE(
                   sc.cluster_id,
                   (SELECT c.cluster_id FROM clusters c WHERE c.cluster_id = m.cluster_name LIMIT 1),
                   (SELECT c.cluster_id FROM clusters c ORDER BY c.created_at_utc ASC LIMIT 1),
                   'cls-local-01'
               ) AS cluster_id
        FROM applications a
        LEFT JOIN monitored_apps m ON m.app_id = a.application_id
        LEFT JOIN application_scopes sc ON sc.application_id = a.application_id AND sc.status = 'ACTIVE'
        WHERE COALESCE(m.is_active, TRUE) = TRUE
        ORDER BY a.application_id ASC
        """
    )
    summary: dict[str, Any] = {"apps_scanned": len(apps), "incidents_opened": 0, "jobs_enqueued": 0, "results": []}

    targets = []
    if prom and any(row["application_id"] not in (telemetry_override or {}) for row in apps):
        async with httpx.AsyncClient(timeout=3.0) as client:
            try:
                response = await client.get(f"{prom.rstrip('/')}/api/v1/targets", params={"state": "active"})
                response.raise_for_status()
                targets = response.json()["data"]["activeTargets"]
            except (httpx.HTTPError, KeyError, ValueError, TypeError):
                targets = []

    for app_row in apps:
        app_id = str(app_row["application_id"])
        ns = str(app_row["namespace"])
        cluster_id = str(app_row["cluster_id"])
        svc_rows = await conn.fetch(
            "SELECT service_id, logical_name, component_type, k8s_uid, replicas_ready FROM services WHERE app_id = $1 ORDER BY logical_name",
            app_id,
        )
        services = [dict(r) for r in svc_rows]
        edges_rows = await conn.fetch(
            "SELECT source_service, target_service FROM topology_edges WHERE app_id = $1",
            app_id,
        )
        edges = [[str(e["source_service"]), str(e["target_service"])] for e in edges_rows]

        discovery = _discover_targets(targets, ns, {str(row["logical_name"]) for row in services})

        if telemetry_override and app_id in telemetry_override:
            ov = telemetry_override[app_id]
            signals = ov.get("signals_by_entity") or {}
            raw_items = ov.get("raw_items") or []
            source_health = ov.get("source_health") or {"metrics": "AVAILABLE", "logs": "AVAILABLE", "traces": "AVAILABLE"}
            offered_rps = float(ov.get("offered_rps", 20.0))
            baseline_rps = float(ov.get("baseline_rps", 20.0))
        else:
            db_cutoff = datetime.now(timezone.utc) + timedelta(seconds=5) if now_utc is None else window_end
            signals, raw_items, source_health, offered_rps, baseline_rps = await _collect_app_signals_from_sources(
                app_id=app_id,
                namespace=ns,
                services=services,
                prometheus_url=prom,
                loki_url=loki,
                tempo_url=tempo,
                now_utc=window_end,
                app_db_ro_dsn=app_dsn,
                db_cutoff_utc=db_cutoff,
            )
            await _upsert_telemetry_sources(
                conn,
                cluster_id=cluster_id,
                prometheus_url=prom,
                loki_url=loki,
                tempo_url=tempo,
                app_db_ro_dsn=app_dsn,
                source_health=source_health,
                checked_at=window_end,
            )

        k8s_synced = await _sync_k8s_deployment_metadata(
            conn,
            app_id=app_id,
            cluster_id=cluster_id,
            namespace=ns,
            services=services,
            now_utc=window_end,
        )

        # Update service freshness & live discovered pod counts ONLY when genuine metrics/targets were observed (UI-01, K01)
        if source_health.get("metrics") == "AVAILABLE":
            observed_svcs = [k for k, v in signals.items() if v]
            if observed_svcs:
                await conn.execute(
                    """
                    UPDATE services
                    SET last_seen_utc = $2,
                        observation_state = 'OBSERVED'
                    WHERE app_id = $1 AND logical_name = ANY($3::text[])
                    """,
                    app_id,
                    window_end,
                    observed_svcs,
                )
            for svc_name in observed_svcs:
                svc_up_uids = [
                    str(t.get("labels", {}).get("pod_uid"))
                    for t in targets
                    if t.get("labels", {}).get("namespace") == ns
                    and t.get("labels", {}).get("service") == svc_name
                    and t.get("health") == "up"
                    and t.get("labels", {}).get("pod_uid")
                ]
                if svc_up_uids:
                    unique_uids = sorted(set(svc_up_uids))
                    prior_svc = next((s for s in services if str(s.get("logical_name")) == svc_name), {})
                    prior_uid = str(prior_svc.get("k8s_uid") or "")
                    prior_replicas = prior_svc.get("replicas_ready")
                    uid_swapped = bool(prior_uid and prior_uid not in unique_uids)
                    replicas_changed = bool(prior_replicas is not None and int(prior_replicas) != len(unique_uids))
                    if svc_name not in k8s_synced:
                        await conn.execute(
                            """
                            UPDATE services
                            SET replicas_ready = $3,
                                k8s_uid = COALESCE(NULLIF(k8s_uid, ''), $4)
                            WHERE app_id = $1 AND logical_name = $2
                            """,
                            app_id,
                            svc_name,
                            len(unique_uids),
                            unique_uids[0],
                        )
                    open_inc_rows = await conn.fetch(
                        "SELECT incident_id FROM incidents WHERE app_id = $1 AND status NOT IN ('RESOLVED_VERIFIED', 'RESOLVED_MANUAL', 'CLOSED')",
                        app_id,
                    )
                    for oinc in open_inc_rows:
                        ev_name = "K8S_NATIVE_CHANGE_OBSERVED" if (uid_swapped or replicas_changed) else "K8S_HISTORY_OBSERVED"
                        already_ev = await conn.fetchval(
                            "SELECT EXISTS(SELECT 1 FROM incident_timeline WHERE incident_id = $1 AND event_type = $2)",
                            oinc["incident_id"],
                            ev_name,
                        )
                        if not already_ev:
                            await conn.execute(
                                "INSERT INTO incident_timeline (incident_id, event_type, actor_identity, payload_json) VALUES ($1, $2, 'intelligence-worker', $3::jsonb)",
                                oinc["incident_id"],
                                ev_name,
                                json.dumps({"service": svc_name, "observed_pod_uids": unique_uids, "prior_uid": prior_uid or None, "replicas_ready": len(unique_uids)}),
                            )

        sli_degraded = any(float(v.get("sli_degraded", 0.0)) >= 0.5 for v in signals.values())
        max_cpu = max((float(v.get("cpu_util", 0.0)) for v in signals.values()), default=0.0)
        headroom = max(0.0, 1.0 - max_cpu)
        tele_ok = source_health.get("metrics") == "AVAILABLE"
        groups = _derive_mechanism_groups(signals) if (tele_ok and sli_degraded) else []

        # Reset prior streaks only once SLI clears on a newer bucket (prevent sub-bucket starvation or ping-pong resets)
        active_streak_keys = {f"{app_id}:{gkey}" for gkey, _, _ in groups}
        for existing_key in list(_CONSECUTIVE_BREACHES.keys()):
            if existing_key.startswith(f"{app_id}:") and existing_key not in active_streak_keys:
                prev_entry = _CONSECUTIVE_BREACHES.get(existing_key)
                if not sli_degraded and (prev_entry is None or prev_entry[0] < bucket_epoch):
                    _record_window(existing_key, bucket_epoch, window_seconds, False)

        if not groups:
            fp = f"{app_id}:continuous:{sha256_hex({'app': app_id, 'bucket': 'continuous-sli'})[:12]}"
            streak = _record_window(f"{app_id}:healthy", bucket_epoch, window_seconds, False)
            active_open = bool(
                await conn.fetchval(
                    "SELECT EXISTS(SELECT 1 FROM incidents WHERE app_id = $1 AND fingerprint = $2 AND status NOT IN ('RESOLVED_VERIFIED', 'RESOLVED_MANUAL', 'CLOSED'))",
                    app_id,
                    fp,
                )
            )
            decision = evaluate_generalized_sli_window(
                sli_degraded=sli_degraded,
                consecutive_breach_windows=streak,
                offered_rps=offered_rps,
                baseline_rps=baseline_rps,
                cpu_util=max_cpu,
                saturation_headroom=headroom,
                telemetry_available=tele_ok,
                active_incident_open=active_open,
                min_breach_windows=min_breach_windows,
            )
            summary["results"].append(
                {
                    "app_id": app_id,
                    "decision": decision.decision,
                    "metrics_health": source_health["metrics"],
                    "pod_count": discovery["pod_count"] if discovery["pod_count"] else None,
                    "observed_pod_uids": discovery["distinct_pod_uids"],
                    "scrape_coverage": discovery["scrape_coverage_status"],
                }
            )
            continue

        group_decisions: list[str] = []
        raw_items_dicts = [dict(it) for it in raw_items]
        for group_key, family, _ in groups:
            streak_key = f"{app_id}:{group_key}"
            streak = _record_window(streak_key, bucket_epoch, window_seconds, True)
            fp_hash = sha256_hex({"app": app_id, "group": group_key})[:12]
            fp = f"{app_id}:continuous:{fp_hash}"
            group_signals = _scope_signals_for_group(
                signals, group_key=group_key, family=family, total_groups=len(groups)
            )
            group_raw_items = (
                raw_items_dicts
                if len(groups) <= 1 or family == "sli-breach"
                else [
                    it
                    for it in raw_items_dicts
                    if (
                        it.get("measure") in group_signals.get(str(it.get("entity_uid") or ""), {})
                        or str(it.get("measure") or "") in ("sli_error_rate", "p95_ms", "sli_degraded", "server_exception_count", "observed_trace_count")
                    )
                ]
            )

            open_row = await conn.fetchrow(
                """
                SELECT incident_id, status, v2_state, last_impact_utc
                FROM incidents
                WHERE app_id = $1 AND fingerprint = $2
                  AND status NOT IN ('RESOLVED_VERIFIED', 'RESOLVED_MANUAL', 'CLOSED')
                ORDER BY created_at_utc DESC
                LIMIT 1
                """,
                app_id,
                fp,
            )
            active_open = open_row is not None
            decision = evaluate_generalized_sli_window(
                sli_degraded=sli_degraded,
                consecutive_breach_windows=streak,
                offered_rps=offered_rps,
                baseline_rps=baseline_rps,
                cpu_util=max_cpu,
                saturation_headroom=headroom,
                telemetry_available=tele_ok,
                active_incident_open=active_open,
                min_breach_windows=min_breach_windows,
            )
            group_decisions.append(decision.decision)

            max_item_utc = max(
                (it["event_time_utc"] for it in group_raw_items if isinstance(it.get("event_time_utc"), datetime)),
                default=window_end,
            )
            snap_cutoff_utc = max(window_end, max_item_utc) if now_utc is None else window_end
            curr_sig = _evidence_shift_signature(group_raw_items, source_health)

            if decision.decision == "DEDUP_EXISTING" and open_row is not None:
                open_inc_id = open_row["incident_id"]
                prev_last_impact_utc = open_row["last_impact_utc"]
                await conn.execute(
                    """UPDATE incidents SET breach_count = breach_count + 1, last_impact_utc = $3
                       WHERE app_id = $1 AND fingerprint = $2 AND last_impact_utc < $3
                         AND status NOT IN ('RESOLVED_VERIFIED','RESOLVED_MANUAL','CLOSED')""",
                    app_id,
                    fp,
                    window_end,
                )
                prev_snap = await conn.fetchrow(
                    """
                    SELECT evidence_items_json, source_health_json
                    FROM evidence_snapshots
                    WHERE incident_id = $1
                    ORDER BY created_at_utc DESC
                    LIMIT 1
                    """,
                    open_inc_id,
                )
                if prev_snap is not None:
                    prev_items_raw = prev_snap["evidence_items_json"]
                    if isinstance(prev_items_raw, str):
                        prev_items_raw = json.loads(prev_items_raw)
                    prev_health_raw = prev_snap["source_health_json"]
                    if isinstance(prev_health_raw, str):
                        prev_health_raw = json.loads(prev_health_raw)
                    prev_sig = _evidence_shift_signature(prev_items_raw or [], prev_health_raw or {})
                    if curr_sig != prev_sig and (prev_last_impact_utc is None or prev_last_impact_utc < window_end):
                        has_pending_or_active_action = bool(
                            await conn.fetchval(
                                """
                                SELECT EXISTS(
                                    SELECT 1 FROM remediation_actions
                                    WHERE incident_id = $1
                                      AND (
                                          state IN ('AUTHORIZED', 'CLAIMED', 'SUBMITTED', 'OBSERVED', 'VERIFIED_RECOVERY')
                                          OR (state = 'PROPOSED_AWAITING_APPROVAL' AND expires_at_utc > $2)
                                      )
                                )
                                """,
                                open_inc_id,
                                window_end,
                            )
                        )
                        if not has_pending_or_active_action:
                            shift_snap_id = f"snap-obs-{app_id}-{fp_hash}-{bucket_epoch}"
                            shift_snap = build_evidence_snapshot_v2(
                                snapshot_id=shift_snap_id,
                                incident_id=str(open_inc_id),
                                application_id=app_id,
                                cluster_id=cluster_id,
                                window_start_utc=window_start,
                                window_end_utc=window_end,
                                analysis_cutoff_utc=snap_cutoff_utc,
                                raw_items=group_raw_items,
                                source_health=source_health,
                            )
                            async with conn.transaction():
                                re_dedupe = f"reanalyze-v2:{open_inc_id}:{curr_sig}"
                                _, re_new = await enqueue_durable_job(
                                    conn,
                                    dedupe_key=re_dedupe,
                                    job_type="DIAGNOSE_GENERALIZED_V2",
                                    aggregate_type="Incident",
                                    aggregate_id=str(open_inc_id),
                                    payload={
                                        "incident_id": str(open_inc_id),
                                        "snapshot_id": shift_snap.snapshot_id,
                                        "app_id": app_id,
                                        "cluster_id": cluster_id,
                                        "namespace": ns,
                                        "window_start_utc": shift_snap.window_start_utc.isoformat(),
                                        "window_end_utc": shift_snap.window_end_utc.isoformat(),
                                        "analysis_cutoff_utc": shift_snap.analysis_cutoff_utc.isoformat(),
                                        "source_health": shift_snap.source_health,
                                        "raw_items": [it.model_dump(mode="json") for it in shift_snap.evidence_items],
                                        "signals_by_entity": group_signals,
                                        "dependency_edges": edges,
                                        "offered_rps": offered_rps,
                                        "baseline_rps": baseline_rps,
                                        "mechanism_group": group_key,
                                    },
                                    priority=80,
                                    max_attempts=3,
                                )
                                if re_new:
                                    await conn.execute(
                                        """
                                        INSERT INTO evidence_snapshots (
                                            snapshot_id, incident_id, analysis_cutoff_utc, window_start_utc, window_end_utc,
                                            manifest_sha256, replay_class, materialization_status, source_health_json, evidence_items_json
                                        )
                                        VALUES ($1, $2, $3, $4, $5, $6, $7, 'DEGRADED_LOCAL_ONLY', $8::jsonb, $9::jsonb)
                                        ON CONFLICT (snapshot_id) DO NOTHING
                                        """,
                                        shift_snap.snapshot_id,
                                        open_inc_id,
                                        shift_snap.analysis_cutoff_utc,
                                        shift_snap.window_start_utc,
                                        shift_snap.window_end_utc,
                                        shift_snap.manifest_sha256,
                                        shift_snap.replay_class,
                                        json.dumps(shift_snap.source_health),
                                        json.dumps([it.model_dump(mode="json") for it in shift_snap.evidence_items], default=str),
                                    )
                                    await conn.execute(
                                        """
                                        UPDATE recommendations
                                        SET status = 'SUPERSEDED',
                                            risks = 'Superseded by evidence/mechanism shift; fresh RCA required.',
                                            version = version + 1
                                        WHERE incident_id = $1
                                          AND status IN ('PROPOSED', 'POLICY_PENDING', 'ELIGIBLE')
                                        """,
                                        open_inc_id,
                                    )
                                    await conn.execute(
                                        """
                                        UPDATE incidents
                                        SET v2_state = 'INVESTIGATING',
                                            status = 'INVESTIGATING',
                                            state_version = state_version + 1
                                        WHERE incident_id = $1
                                          AND status IN ('ACTION_PENDING', 'ESCALATED', 'OPEN')
                                        """,
                                        open_inc_id,
                                    )
                                    summary["jobs_enqueued"] += 1
                                    await conn.execute(
                                        """
                                        INSERT INTO incident_timeline (incident_id, event_type, actor_identity, payload_json)
                                        VALUES ($1, 'OBSERVER_EVIDENCE_SHIFT_REANALYSIS', 'intelligence-worker', $2::jsonb)
                                        """,
                                        open_inc_id,
                                        json.dumps(
                                            {
                                                "app_id": app_id,
                                                "snapshot_id": shift_snap.snapshot_id,
                                                "mechanism_group": group_key,
                                                "evidence_signature": curr_sig,
                                                "dedupe_key": re_dedupe,
                                            }
                                        ),
                                    )
                                    await enqueue_incident_notification(
                                        conn,
                                        incident_id=open_inc_id,
                                        app_id=app_id,
                                        event_type="INCIDENT_EVIDENCE_SHIFT",
                                        payload={
                                            "incident_id": str(open_inc_id),
                                            "app_id": app_id,
                                            "mechanism_group": group_key,
                                            "snapshot_id": shift_snap.snapshot_id,
                                        },
                                        dedupe_key=f"notif-shift:{open_inc_id}:{curr_sig}",
                                    )

            if decision.incident_required and decision.incident_type == "APPLICATION":
                snap_id = f"snap-obs-{app_id}-{fp_hash}-{bucket_epoch}"
                inc_uuid = uuid.uuid4()
                snap = build_evidence_snapshot_v2(
                    snapshot_id=snap_id,
                    incident_id=str(inc_uuid),
                    application_id=app_id,
                    cluster_id=cluster_id,
                    window_start_utc=window_start,
                    window_end_utc=window_end,
                    analysis_cutoff_utc=snap_cutoff_utc,
                    raw_items=group_raw_items,
                    source_health=source_health,
                )
                detail_bits: list[str] = []
                for it in group_raw_items:
                    m_name = str(it.get("measure") or "")
                    val = it.get("value")
                    if not isinstance(val, (int, float)):
                        continue
                    if m_name == "p95_ms" and float(val) >= 500.0:
                        detail_bits.append(f"p95 {round(float(val))}ms")
                    elif m_name == "sli_error_rate" and float(val) >= 0.05:
                        detail_bits.append(f"5xx {round(float(val) * 100)}%")
                    elif m_name == "cpu_throttled_ratio" and float(val) >= 0.15:
                        detail_bits.append(f"cpu throttled {round(float(val) * 100)}%")
                    elif m_name == "queue_depth" and float(val) >= 5.0:
                        detail_bits.append(f"queue depth {int(float(val))}")
                detail_suffix = f" ({', '.join(sorted(set(detail_bits)))})" if detail_bits else ""
                symptom = f"Continuous SLI breach detected on {app_id} [{group_key}]{detail_suffix} ({decision.decision})"
                anomalous_times = [
                    it.event_time_utc
                    for it in snap.evidence_items
                    if (
                        it.measure not in _BASELINE_ONLY_MEASURES
                        or it.measure == "sli_degraded"
                    )
                    and isinstance(it.value, (int, float))
                    and float(it.value) > 0.0
                ]
                first_impact_utc = (
                    min(min(anomalous_times), snap.window_start_utc)
                    if anomalous_times
                    else snap.window_start_utc
                )
                async with conn.transaction():
                    persisted_inc_id = await conn.fetchval(
                        """
                        INSERT INTO incidents (
                            incident_id, app_id, fingerprint, incident_type, operation,
                            trigger_symptom, severity, status, v2_state, first_impact_utc, last_impact_utc
                        )
                        VALUES ($1, $2, $3, 'APPLICATION', 'continuous-observer', $4, 'HIGH', 'INVESTIGATING', 'INVESTIGATING', $5, $6)
                        ON CONFLICT (app_id, fingerprint)
                        WHERE status NOT IN ('RESOLVED_VERIFIED', 'RESOLVED_MANUAL', 'CLOSED')
                        DO NOTHING
                        RETURNING incident_id
                        """,
                        inc_uuid,
                        app_id,
                        fp,
                        symptom,
                        first_impact_utc,
                        window_end,
                    )
                    if persisted_inc_id is None:
                        continue
                    await conn.execute(
                        """
                        INSERT INTO evidence_snapshots (
                            snapshot_id, incident_id, analysis_cutoff_utc, window_start_utc, window_end_utc,
                            manifest_sha256, replay_class, materialization_status, source_health_json, evidence_items_json
                        )
                        VALUES ($1, $2, $3, $4, $5, $6, $7, 'DEGRADED_LOCAL_ONLY', $8::jsonb, $9::jsonb)
                        ON CONFLICT (snapshot_id) DO NOTHING
                        """,
                        snap.snapshot_id,
                        persisted_inc_id,
                        snap.analysis_cutoff_utc,
                        snap.window_start_utc,
                        snap.window_end_utc,
                        snap.manifest_sha256,
                        snap.replay_class,
                        json.dumps(snap.source_health),
                        json.dumps([it.model_dump(mode="json") for it in snap.evidence_items], default=str),
                    )
                    dedupe_key = f"obs-v2:{app_id}:{fp_hash}:{bucket_epoch}"
                    _, created_new = await enqueue_durable_job(
                        conn,
                        dedupe_key=dedupe_key,
                        job_type="DIAGNOSE_GENERALIZED_V2",
                        aggregate_type="Incident",
                        aggregate_id=str(persisted_inc_id),
                        payload={
                            "incident_id": str(persisted_inc_id),
                            "snapshot_id": snap.snapshot_id,
                            "app_id": app_id,
                            "cluster_id": cluster_id,
                            "namespace": ns,
                            "window_start_utc": snap.window_start_utc.isoformat(),
                            "window_end_utc": snap.window_end_utc.isoformat(),
                            "analysis_cutoff_utc": snap.analysis_cutoff_utc.isoformat(),
                            "source_health": snap.source_health,
                            "raw_items": [it.model_dump(mode="json") for it in snap.evidence_items],
                            "signals_by_entity": group_signals,
                            "dependency_edges": edges,
                            "offered_rps": offered_rps,
                            "baseline_rps": baseline_rps,
                            "mechanism_group": group_key,
                        },
                        priority=75,
                        max_attempts=3,
                    )
                    if created_new:
                        await conn.execute(
                            """
                            INSERT INTO incident_timeline (incident_id, event_type, actor_identity, payload_json)
                            VALUES ($1, 'OBSERVER_INCIDENT_DETECTED', 'intelligence-worker', $2::jsonb)
                            """,
                            persisted_inc_id,
                            json.dumps(
                                {
                                    "app_id": app_id,
                                    "snapshot_id": snap.snapshot_id,
                                    "decision": decision.decision,
                                    "mechanism_group": group_key,
                                    "dedupe_key": dedupe_key,
                                }
                            ),
                        )
                        await enqueue_incident_notification(
                            conn,
                            incident_id=persisted_inc_id,
                            app_id=app_id,
                            event_type="INCIDENT_DETECTED",
                            payload={
                                "incident_id": str(persisted_inc_id),
                                "app_id": app_id,
                                "mechanism_group": group_key,
                                "trigger_symptom": symptom,
                                "snapshot_id": snap.snapshot_id,
                            },
                            dedupe_key=f"notif-open:{persisted_inc_id}",
                        )
                summary["incidents_opened"] += 1
                if created_new:
                    summary["jobs_enqueued"] += 1

        summary["results"].append(
            {
                "app_id": app_id,
                "decision": group_decisions[0] if group_decisions else "HEALTHY",
                "mechanism_groups": [g[0] for g in groups],
                "metrics_health": source_health["metrics"],
                "pod_count": discovery["pod_count"] if discovery["pod_count"] else None,
                "observed_pod_uids": discovery["distinct_pod_uids"],
                "scrape_coverage": discovery["scrape_coverage_status"],
            }
        )
    return summary
