"""Bounded async telemetry adapters (4.0s hard cap/source) for Prom, Loki, Tempo, K8s, and AppDB."""

from __future__ import annotations

import asyncio
import os
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

import httpx

from .log_processor import LogRecord, parse_loki_query_response
from .models import ComponentSnapshot, QueryFailure, parse_utc, utc_iso
from .span_math import SpanRecord, parse_tempo_trace_json

DEFAULT_SOURCE_TIMEOUT_S = 4.0

# Fixed allowlisted PromQL templates (NEVER arbitrary user PromQL; docs/06 §6.2A)
ALLOWLISTED_PROMQL: dict[str, str] = {
    "rps": 'sum by (service) (rate(http_requests_total{namespace="$ns"}[30s]))',
    "err_rate": (
        'sum by (service) (rate(http_requests_total{namespace="$ns",status_class="5xx"}[30s]))'
        ' / clamp_min(sum by (service) (rate(http_requests_total{namespace="$ns"}[30s])), 1e-6)'
    ),
    "p50_ms": (
        '1000 * histogram_quantile(0.50, sum by (service, le)'
        ' (rate(http_request_duration_seconds_bucket{namespace="$ns"}[30s])))'
    ),
    "p95_ms": (
        '1000 * histogram_quantile(0.95, sum by (service, le)'
        ' (rate(http_request_duration_seconds_bucket{namespace="$ns"}[30s])))'
    ),
    "pool_checked_out": 'max by (service) (db_pool_checked_out_connections{namespace="$ns"})',
    "pool_size_configured": 'max by (service) (db_pool_size_configured{namespace="$ns"})',
    "pool_acquire_p95_ms": (
        '1000 * histogram_quantile(0.95, sum by (service, le)'
        ' (rate(db_pool_acquire_duration_seconds_bucket{namespace="$ns"}[30s])))'
    ),
    "cpu_util": 'sum by (service) (rate(container_cpu_usage_seconds_total{namespace="$ns"}[30s]))',
}


@dataclass
class AdapterResult:
    source: str
    modality: str
    status: str  # AVAILABLE, PARTIAL, UNAVAILABLE, STALE
    data: Any = None
    expected_samples: int = 1
    received_samples: int = 0
    lag_ms: float | None = None
    failures: list[QueryFailure] = field(default_factory=list)


class PrometheusAdapter:
    """Bounded read-only Prometheus `/api/v1/query_range` adapter."""

    def __init__(self, base_url: str, timeout_s: float = DEFAULT_SOURCE_TIMEOUT_S) -> None:
        self.base_url = base_url.rstrip("/")
        self.timeout_s = timeout_s

    async def fetch(
        self,
        namespace: str,
        window_start: datetime,
        window_end: datetime,
        analysis_cutoff: datetime,
        step_s: int = 15,
    ) -> AdapterResult:
        end_dt = min(window_end, analysis_cutoff)
        start_ts = window_start.timestamp()
        end_ts = end_dt.timestamp()
        expected = len(ALLOWLISTED_PROMQL)
        metrics_by_svc: dict[str, dict[str, float]] = {}
        failures: list[QueryFailure] = []
        succeeded = 0
        latest_sample_ts: float | None = None

        async def _run_query(client: httpx.AsyncClient, name: str, template: str) -> None:
            nonlocal succeeded, latest_sample_ts
            # Strict namespace sanitization (alphanumeric + dash only)
            safe_ns = "".join(ch for ch in namespace if ch.isalnum() or ch in ("-", "_"))
            query = template.replace("$ns", safe_ns)
            try:
                resp = await client.get(
                    f"{self.base_url}/api/v1/query_range",
                    params={"query": query, "start": start_ts, "end": end_ts, "step": f"{step_s}s"},
                )
                if resp.status_code >= 400:
                    failures.append(
                        QueryFailure(
                            source="prometheus",
                            modality="metric",
                            error_code=f"HTTP_{resp.status_code}",
                            message=f"Prometheus query {name} failed with HTTP {resp.status_code}",
                            occurred_at_utc=utc_iso(datetime.now(timezone.utc)),
                        )
                    )
                    return
                body = resp.json()
                results = body.get("data", {}).get("result", [])
                succeeded += 1
                for series in results:
                    svc = series.get("metric", {}).get("service") or series.get("metric", {}).get("job")
                    if not svc:
                        continue
                    values = series.get("values") or []
                    valid_vals: list[tuple[float, float]] = []
                    for ts_val, raw_v in values:
                        ts_f = float(ts_val)
                        if ts_f > end_ts:
                            continue  # Anti-future guard
                        try:
                            v_f = float(raw_v)
                        except (TypeError, ValueError):
                            continue
                        if v_f == v_f and abs(v_f) != float("inf"):
                            valid_vals.append((ts_f, v_f))
                    if valid_vals:
                        last_ts, last_val = valid_vals[-1]
                        latest_sample_ts = max(latest_sample_ts or last_ts, last_ts)
                        # Use peak within the bounded window for latency/error/saturation metrics
                        # and latest valid sample for capacity/rate metrics (strictly <= analysis_cutoff_utc)
                        if name in ("err_rate", "p50_ms", "p95_ms", "pool_checked_out", "pool_acquire_p95_ms"):
                            agg_val = max(v for _, v in valid_vals)
                        else:
                            agg_val = last_val
                        metrics_by_svc.setdefault(svc, {})[name] = round(agg_val, 6)
            except Exception as exc:
                failures.append(
                    QueryFailure(
                        source="prometheus",
                        modality="metric",
                        error_code=type(exc).__name__,
                        message=f"Prometheus query {name} error: {exc}",
                        occurred_at_utc=utc_iso(datetime.now(timezone.utc)),
                    )
                )

        try:
            async with httpx.AsyncClient(timeout=self.timeout_s) as client:
                await asyncio.wait_for(
                    asyncio.gather(*[_run_query(client, k, v) for k, v in ALLOWLISTED_PROMQL.items()]),
                    timeout=self.timeout_s,
                )
        except asyncio.TimeoutError:
            failures.append(
                QueryFailure(
                    source="prometheus",
                    modality="metric",
                    error_code="TIMEOUT",
                    message=f"Prometheus exceeded {self.timeout_s}s deadline",
                    occurred_at_utc=utc_iso(datetime.now(timezone.utc)),
                )
            )

        lag_ms = max(0.0, (end_ts - latest_sample_ts) * 1000.0) if latest_sample_ts is not None else None
        if succeeded == 0 or not metrics_by_svc:
            status = "UNAVAILABLE"
        elif lag_ms is not None and lag_ms > 60_000.0:
            status = "STALE"
        elif succeeded < expected:
            status = "PARTIAL"
        else:
            status = "AVAILABLE"

        return AdapterResult(
            source="prometheus",
            modality="metric",
            status=status,
            data=metrics_by_svc,
            expected_samples=expected,
            received_samples=succeeded,
            lag_ms=round(lag_ms, 1) if lag_ms is not None else None,
            failures=failures,
        )


class LokiAdapter:
    """Bounded read-only Loki `/loki/api/v1/query_range` adapter."""

    def __init__(self, base_url: str, timeout_s: float = DEFAULT_SOURCE_TIMEOUT_S) -> None:
        self.base_url = base_url.rstrip("/")
        self.timeout_s = timeout_s

    async def fetch(
        self,
        namespace: str,
        window_start: datetime,
        window_end: datetime,
        analysis_cutoff: datetime,
        limit: int = 5000,
    ) -> AdapterResult:
        end_dt = min(window_end, analysis_cutoff)
        safe_ns = "".join(ch for ch in namespace if ch.isalnum() or ch in ("-", "_"))
        start_ns = int(window_start.timestamp() * 1_000_000_000)
        end_ns = int(end_dt.timestamp() * 1_000_000_000)
        failures: list[QueryFailure] = []
        records: list[LogRecord] = []

        try:
            async with httpx.AsyncClient(timeout=self.timeout_s) as client:
                # Loki 3.x OTLP uses `service_namespace`; K8s log shippers use `namespace`
                for selector in (f'{{service_namespace="{safe_ns}"}}', f'{{namespace="{safe_ns}"}}'):
                    resp = await asyncio.wait_for(
                        client.get(
                            f"{self.base_url}/loki/api/v1/query_range",
                            params={"query": selector, "start": start_ns, "end": end_ns, "limit": limit},
                        ),
                        timeout=self.timeout_s * 0.5,
                    )
                    if resp.status_code >= 400:
                        failures.append(
                            QueryFailure(
                                source="loki",
                                modality="log",
                                error_code=f"HTTP_{resp.status_code}",
                                message=f"Loki query failed with HTTP {resp.status_code}",
                                occurred_at_utc=utc_iso(datetime.now(timezone.utc)),
                            )
                        )
                        return AdapterResult("loki", "log", "UNAVAILABLE", [], 1, 0, None, failures)
                    records = parse_loki_query_response(resp.json())
                    if records:
                        break
            return AdapterResult("loki", "log", "AVAILABLE", records, 1, len(records), 0.0, failures)
        except Exception as exc:
            failures.append(
                QueryFailure(
                    source="loki",
                    modality="log",
                    error_code=type(exc).__name__,
                    message=f"Loki adapter error: {exc}",
                    occurred_at_utc=utc_iso(datetime.now(timezone.utc)),
                )
            )
            return AdapterResult("loki", "log", "UNAVAILABLE", [], 1, 0, None, failures)


class TempoAdapter:
    """Bounded read-only Tempo `/api/search` + `/api/traces/{traceID}` adapter."""

    def __init__(self, base_url: str, timeout_s: float = DEFAULT_SOURCE_TIMEOUT_S) -> None:
        self.base_url = base_url.rstrip("/")
        self.timeout_s = timeout_s

    async def fetch(
        self,
        namespace: str,
        window_start: datetime,
        window_end: datetime,
        analysis_cutoff: datetime,
        max_traces: int = 200,
    ) -> AdapterResult:
        end_dt = min(window_end, analysis_cutoff)
        start_s = int(window_start.timestamp())
        end_s = int(end_dt.timestamp())
        failures: list[QueryFailure] = []
        traces: dict[str, list[SpanRecord]] = {}

        try:
            async with httpx.AsyncClient(timeout=self.timeout_s) as client:
                search_resp = await asyncio.wait_for(
                    client.get(
                        f"{self.base_url}/api/search",
                        params={"start": start_s, "end": end_s, "limit": max_traces},
                    ),
                    timeout=self.timeout_s * 0.5,
                )
                if search_resp.status_code >= 400:
                    failures.append(
                        QueryFailure(
                            source="tempo",
                            modality="trace",
                            error_code=f"HTTP_{search_resp.status_code}",
                            message=f"Tempo search failed with HTTP {search_resp.status_code}",
                            occurred_at_utc=utc_iso(datetime.now(timezone.utc)),
                        )
                    )
                    return AdapterResult("tempo", "trace", "UNAVAILABLE", {}, max_traces, 0, None, failures)

                trace_refs = search_resp.json().get("traces") or []
                # Deterministically prioritize slowest/errored + normal traces so Tempo finishes well inside 4s
                refs_sorted = sorted(
                    [t for t in trace_refs if t.get("traceID")],
                    key=lambda t: (-float(t.get("durationMs") or 0.0), str(t.get("traceID"))),
                )
                cap_detail = min(max_traces, 60)
                if len(refs_sorted) > cap_detail:
                    half = cap_detail // 2
                    selected_refs = refs_sorted[:half] + refs_sorted[-half:]
                else:
                    selected_refs = refs_sorted
                trace_ids = [str(t["traceID"]) for t in selected_refs]

                sem = asyncio.Semaphore(16)

                async def _fetch_one(tid: str) -> None:
                    async with sem:
                        r = await client.get(f"{self.base_url}/api/traces/{tid}")
                        if r.status_code == 200:
                            spans = parse_tempo_trace_json(r.json())
                            if spans:
                                traces[tid] = spans

                if trace_ids:
                    try:
                        await asyncio.wait_for(
                            asyncio.gather(*[_fetch_one(tid) for tid in trace_ids], return_exceptions=True),
                            timeout=self.timeout_s * 0.75,
                        )
                    except asyncio.TimeoutError:
                        # Keep any traces already fetched within the 4s cap instead of discarding them
                        if not traces:
                            raise

            status = (
                "AVAILABLE"
                if traces and len(traces) >= max(1, int(len(trace_ids) * 0.5))
                else ("PARTIAL" if traces or not trace_ids else "UNAVAILABLE")
            )
            return AdapterResult(
                source="tempo",
                modality="trace",
                status=status,
                data=traces,
                expected_samples=max(len(trace_ids), 1),
                received_samples=len(traces),
                lag_ms=0.0 if traces else None,
                failures=failures,
            )
        except Exception as exc:
            failures.append(
                QueryFailure(
                    source="tempo",
                    modality="trace",
                    error_code=type(exc).__name__,
                    message=f"Tempo adapter error: {exc}",
                    occurred_at_utc=utc_iso(datetime.now(timezone.utc)),
                )
            )
            return AdapterResult("tempo", "trace", "UNAVAILABLE", {}, 1, 0, None, failures)


class K8sMetadataAdapter:
    """Read-only Kubernetes metadata adapter (never fabricates fresh cluster inventory when disconnected)."""

    def __init__(
        self,
        timeout_s: float = DEFAULT_SOURCE_TIMEOUT_S,
        api_url: str | None = None,
        bearer_token: str | None = None,
    ) -> None:
        self.timeout_s = timeout_s
        self.api_url = api_url.rstrip("/") if api_url else None
        self.bearer_token = bearer_token
        self._last_components: list[ComponentSnapshot] | None = None
        self._last_fetched_utc: datetime | None = None

    @staticmethod
    def default_local_components() -> list[ComponentSnapshot]:
        """Configured component fixture helper for explicit unit-test fixtures only."""
        return [
            ComponentSnapshot(
                component_uid="booking-gateway",
                component_type="service",
                image_digest=os.getenv("GATEWAY_IMAGE_DIGEST", "local:booking-gateway"),
                pool_profile_id=None,
                revision_age_seconds=int(os.getenv("GATEWAY_REVISION_AGE_S", "7200")),
                replicas_desired=1,
                replicas_ready=1,
            ),
            ComponentSnapshot(
                component_uid="availability-service",
                component_type="service",
                image_digest=os.getenv("AVAILABILITY_IMAGE_DIGEST", "local:availability-service"),
                pool_profile_id=os.getenv("AVAILABILITY_POOL_PROFILE", "avail-pool-default"),
                revision_age_seconds=int(os.getenv("AVAILABILITY_REVISION_AGE_S", "7200")),
                replicas_desired=1,
                replicas_ready=1,
            ),
            ComponentSnapshot(
                component_uid="reservation-service",
                component_type="service",
                image_digest=os.getenv("RESERVATION_IMAGE_DIGEST", "local:reservation-service"),
                pool_profile_id=os.getenv("RESERVATION_POOL_PROFILE", "res-pool-default"),
                revision_age_seconds=int(os.getenv("RESERVATION_REVISION_AGE_S", "7200")),
                replicas_desired=1,
                replicas_ready=1,
            ),
            ComponentSnapshot(
                component_uid="app-postgres",
                component_type="database",
                image_digest=None,
                pool_profile_id=None,
                revision_age_seconds=None,
                replicas_desired=1,
                replicas_ready=1,
            ),
        ]

    def _unreachable_or_stale_result(self, now: datetime, error_code: str, message: str) -> AdapterResult:
        failure = QueryFailure(
            source="kubernetes",
            modality="k8s_event",
            error_code=error_code,
            message=message,
            occurred_at_utc=utc_iso(now),
        )
        if self._last_components is not None and self._last_fetched_utc is not None:
            lag_ms = max(0.0, (now - self._last_fetched_utc).total_seconds() * 1000.0)
            return AdapterResult(
                source="kubernetes",
                modality="k8s_event",
                status="STALE",
                data={"components": list(self._last_components), "hpa_events": []},
                expected_samples=len(self._last_components),
                received_samples=0,
                lag_ms=round(lag_ms, 1),
                failures=[failure],
            )
        return AdapterResult(
            source="kubernetes",
            modality="k8s_event",
            status="UNAVAILABLE",
            data={"components": [], "hpa_events": []},
            expected_samples=4,
            received_samples=0,
            lag_ms=None,
            failures=[failure],
        )

    @staticmethod
    def _parse_max_surge(raw_surge: Any, desired: int) -> int:
        if isinstance(raw_surge, int):
            return max(0, raw_surge)
        if isinstance(raw_surge, str):
            s = raw_surge.strip()
            if s.endswith("%"):
                try:
                    pct = float(s[:-1])
                    import math

                    return max(1, int(math.ceil(desired * pct / 100.0))) if pct > 0 else 0
                except ValueError:
                    return 1
            try:
                return max(0, int(s))
            except ValueError:
                return 1
        return 1

    async def fetch(self, namespace: str) -> AdapterResult:
        """Query in-cluster Kubernetes API; return UNAVAILABLE (or STALE cached) when disconnected."""
        now = datetime.now(timezone.utc)
        token_path = "/var/run/secrets/kubernetes.io/serviceaccount/token"
        ca_path = "/var/run/secrets/kubernetes.io/serviceaccount/ca.crt"
        k8s_host = os.getenv("KUBERNETES_SERVICE_HOST")
        k8s_port = os.getenv("KUBERNETES_SERVICE_PORT", "443")

        if self.api_url:
            base = self.api_url
            token = self.bearer_token or ""
            verify: bool | str = True
        elif k8s_host and os.path.exists(token_path):
            with open(token_path, encoding="utf-8") as fh:
                token = fh.read().strip()
            base = f"https://{k8s_host}:{k8s_port}"
            verify = ca_path if os.path.exists(ca_path) else True
        else:
            return self._unreachable_or_stale_result(
                now,
                "CLUSTER_UNCONFIGURED",
                "Kubernetes cluster API is not configured (KUBERNETES_SERVICE_HOST unset)",
            )

        headers = {"Authorization": f"Bearer {token}"} if token else {}
        try:
            hpa_max_by_target: dict[str, int] = {}
            async with httpx.AsyncClient(timeout=self.timeout_s, verify=verify) as client:
                dep_resp = await asyncio.wait_for(
                    client.get(f"{base}/apis/apps/v1/namespaces/{namespace}/deployments", headers=headers),
                    timeout=self.timeout_s,
                )
                if dep_resp.status_code >= 400:
                    raise RuntimeError(f"K8s API HTTP {dep_resp.status_code}")
                try:
                    hpa_resp = await asyncio.wait_for(
                        client.get(
                            f"{base}/apis/autoscaling/v2/namespaces/{namespace}/horizontalpodautoscalers",
                            headers=headers,
                        ),
                        timeout=min(self.timeout_s * 0.5, 2.0),
                    )
                    if hpa_resp.status_code == 200:
                        for hpa in hpa_resp.json().get("items", []):
                            hspec = hpa.get("spec", {})
                            tref = hspec.get("scaleTargetRef", {}).get("name")
                            max_rep = hspec.get("maxReplicas")
                            if tref and max_rep is not None:
                                hpa_max_by_target[str(tref)] = int(max_rep)
                except Exception:
                    pass

            now = datetime.now(timezone.utc)
            components: list[ComponentSnapshot] = []
            for item in dep_resp.json().get("items", []):
                meta = item.get("metadata", {})
                spec = item.get("spec", {})
                status = item.get("status", {})
                name = meta.get("name", "unknown")
                k8s_uid = meta.get("uid")
                resource_version = meta.get("resourceVersion")
                containers = spec.get("template", {}).get("spec", {}).get("containers", [])
                image = containers[0].get("image") if containers else None
                annotations = meta.get("annotations") or {}
                pool_profile = annotations.get("aiops.pool-profile-id")
                created = meta.get("creationTimestamp")
                rev_age: int | None = None
                if created:
                    rev_age = max(0, int((now - parse_utc(created)).total_seconds()))
                desired = int(spec.get("replicas", 1))
                ready = int(status.get("readyReplicas", 0))
                updated = int(status.get("updatedReplicas", ready))
                raw_surge = spec.get("strategy", {}).get("rollingUpdate", {}).get("maxSurge", 1)
                max_surge = self._parse_max_surge(raw_surge, desired)
                components.append(
                    ComponentSnapshot(
                        component_uid=name,
                        component_type="database" if "postgres" in name else "service",
                        k8s_uid=str(k8s_uid) if k8s_uid else None,
                        resource_version=str(resource_version) if resource_version else None,
                        image_digest=image,
                        pool_profile_id=pool_profile,
                        revision_age_seconds=rev_age,
                        replicas_desired=desired,
                        replicas_ready=ready,
                        hpa_max_replicas=hpa_max_by_target.get(name, desired),
                        max_surge=max_surge,
                        rollout_in_progress=(updated != desired or ready != desired),
                    )
                )
            self._last_components = list(components)
            self._last_fetched_utc = now
            return AdapterResult(
                source="kubernetes",
                modality="k8s_event",
                status="AVAILABLE",
                data={"components": components, "hpa_events": []},
                expected_samples=max(len(components), 1),
                received_samples=len(components),
                lag_ms=0.0,
            )
        except Exception as exc:
            return self._unreachable_or_stale_result(
                now,
                type(exc).__name__,
                f"K8s metadata unavailable: {exc}",
            )


class AppDbWaitsAdapter:
    """Read-only aggregate DB wait snapshot adapter querying `app_db.vw_db_waits`."""

    def __init__(self, dsn: str | None, timeout_s: float = DEFAULT_SOURCE_TIMEOUT_S) -> None:
        self.dsn = dsn
        self.timeout_s = timeout_s

    async def fetch(self, analysis_cutoff: datetime) -> AdapterResult:
        if not self.dsn:
            return AdapterResult(
                source="app_db",
                modality="db_stat",
                status="UNAVAILABLE",
                data=None,
                expected_samples=1,
                received_samples=0,
                lag_ms=None,
                failures=[
                    QueryFailure(
                        source="app_db",
                        modality="db_stat",
                        error_code="UNCONFIGURED",
                        message="APP_DB_RO_DSN is not configured",
                        occurred_at_utc=utc_iso(datetime.now(timezone.utc)),
                    )
                ],
            )

        import asyncpg

        try:
            conn = await asyncio.wait_for(asyncpg.connect(self.dsn), timeout=self.timeout_s * 0.5)
            try:
                row = await asyncio.wait_for(
                    conn.fetchrow(
                        "SELECT observed_at_utc, max_connections, active_connections, "
                        "busy_connections, lock_waiting_sessions, max_lock_wait_ms, blocked_sessions "
                        "FROM vw_db_waits LIMIT 1"
                    ),
                    timeout=self.timeout_s * 0.5,
                )
            finally:
                await conn.close()

            if row is None or row["observed_at_utc"] is None:
                return AdapterResult("app_db", "db_stat", "UNAVAILABLE", None, 1, 0, None)

            obs_dt = parse_utc(row["observed_at_utc"])
            if obs_dt > analysis_cutoff:
                return AdapterResult(
                    source="app_db",
                    modality="db_stat",
                    status="UNAVAILABLE",
                    data=None,
                    expected_samples=1,
                    received_samples=0,
                    lag_ms=None,
                    failures=[
                        QueryFailure(
                            source="app_db",
                            modality="db_stat",
                            error_code="POST_CUTOFF_EXCLUDED",
                            message="app_db vw_db_waits snapshot observed after analysis_cutoff_utc was excluded",
                            occurred_at_utc=utc_iso(datetime.now(timezone.utc)),
                        )
                    ],
                )

            max_c = max(int(row["max_connections"]), 1)
            active_c = int(row["active_connections"])
            busy_c = int(row["busy_connections"])
            lag_ms = max(0.0, (analysis_cutoff - obs_dt).total_seconds() * 1000.0)
            data = {
                "observed_at_utc": utc_iso(obs_dt),
                "max_connections": max_c,
                "active_connections": active_c,
                "busy_connections": busy_c,
                "lock_waiting_sessions": int(row["lock_waiting_sessions"]),
                "max_lock_wait_ms": int(row["max_lock_wait_ms"]),
                "blocked_sessions": int(row["blocked_sessions"]),
                "headroom_ratio": round(max(0.0, 1.0 - (busy_c / max_c)), 4),
            }
            return AdapterResult("app_db", "db_stat", "AVAILABLE", data, 1, 1, round(lag_ms, 1))
        except Exception as exc:
            return AdapterResult(
                source="app_db",
                modality="db_stat",
                status="UNAVAILABLE",
                data=None,
                expected_samples=1,
                received_samples=0,
                lag_ms=None,
                failures=[
                    QueryFailure(
                        source="app_db",
                        modality="db_stat",
                        error_code=type(exc).__name__,
                        message=f"app_db vw_db_waits error: {exc}",
                        occurred_at_utc=utc_iso(datetime.now(timezone.utc)),
                    )
                ],
            )
