"""FR-002, FR-010, FR-013: ensure source isolation and honest missing values."""
from datetime import datetime, timezone
import httpx
import pytest
from worker import observer_loop


@pytest.mark.asyncio
async def test_no_cross_service_or_unobserved_evidence(monkeypatch):
    queries = []
    async def query(client, url, expression, cutoff):
        queries.append(expression)
        if 'http_requests_total' in expression and 'status_class' not in expression:
            return 1.0
        if 'order_dns_errors_total' in expression:
            return 1.0
        return None

    async def failed_search(self, url, **kwargs):
        return httpx.Response(200 if url.endswith('/ready') else 503)

    monkeypatch.setattr(observer_loop, '_prom_query_scalar', query)
    monkeypatch.setattr(httpx.AsyncClient, 'get', failed_search)
    signals, evidence, health, _, _ = await observer_loop._collect_app_signals_from_sources(
        app_id='example', namespace='app-workload',
        services=[{'logical_name':'order-processor'}, {'logical_name':'booking-gateway'}],
        prometheus_url='http://metrics', loki_url='http://logs', tempo_url='http://traces',
        now_utc=datetime.now(timezone.utc))
    assert 'dns_direct_ip_ok' not in signals['order-processor']
    assert not any(e['measure']=='dns_direct_ip_ok' for e in evidence)
    assert 'cpu_util' not in signals['booking-gateway']
    assert health['traces']==health['logs']=='UNAVAILABLE'
    assert not any('order_http_requests_total{status_class' in q for q in queries)


def test_discovery_uses_actual_uids_and_reports_missing_scrapes():
    """FND-02. Filter other registrations and retain both replicas."""
    targets = [
        {"labels": {"namespace": namespace, "service": "api", "pod": uid, "pod_uid": uid},
         "health": health}
        for namespace, uid, health in [("orders", "first", "up"), ("orders", "second", "down"),
                                       ("elsewhere", "other", "up")]
    ]
    result = observer_loop._discover_targets(targets, "orders", {"api"})
    assert result["distinct_pod_uids"] == ["first", "second"]
    assert result["uncovered_pod_uids"] == ["second"]
    assert result["scrape_coverage_status"] == "PARTIAL"
    assert observer_loop._discover_targets([], "orders", {"api"})["scrape_coverage_status"] == "UNAVAILABLE"


def test_repeated_polls_and_gaps_do_not_extend_breach_streak(monkeypatch):
    """FR-008. Only distinct adjacent closed windows count."""
    monkeypatch.setattr(observer_loop, "_CONSECUTIVE_BREACHES", {})
    record = observer_loop._record_window
    assert [record("api", bucket, 60, True) for bucket in (60, 60, 120, 60, 300)] == [1, 1, 2, 0, 1]
    assert record("api", 360, 60, False) == 0
    assert record("api", 420, 60, True) == 1


def test_evidence_shift_signature_ignores_baseline_trace_count_oscillation():
    """Baseline-only observed_trace_count presence must not oscillate evidence signatures."""
    base_items = [
        {"entity_uid": "order-processor", "source": "prometheus", "measure": "queue_age_z", "value": 4.2},
        {"entity_uid": "order-processor", "source": "prometheus", "measure": "consumer_rate_drop", "value": 1.0},
    ]
    with_trace = base_items + [
        {"entity_uid": "order-processor", "source": "tempo", "measure": "observed_trace_count", "value": 2.0},
    ]
    health = {"metrics": "AVAILABLE", "logs": "AVAILABLE", "traces": "AVAILABLE"}
    assert observer_loop._evidence_shift_signature(base_items, health) == observer_loop._evidence_shift_signature(with_trace, health)


@pytest.mark.asyncio
async def test_evidence_shift_does_not_strand_incident_when_job_deduped():
    """If reanalyze-v2 dedupe key already exists, status and recommendations must stay intact."""
    from datetime import timedelta
    from tests.integration.test_task1_task5_incidents_and_notifications import _StatefulFakeConn

    observer_loop._CONSECUTIVE_BREACHES.clear()
    conn = _StatefulFakeConn()
    t0 = datetime(2026, 12, 17, 6, 0, 0, tzinfo=timezone.utc)
    fault = {
        "order-processor": {
            "signals_by_entity": {"order-processor": {"sli_degraded": 1.0, "queue_age_z": 4.2, "consumer_rate_drop": 1.0}},
            "raw_items": [
                {"entity_uid": "order-processor", "source": "prometheus", "signal_type": "metric", "measure": "sli_degraded", "unit": "flag", "value": 1.0, "event_time_utc": t0, "observed_time_utc": t0, "ingested_time_utc": t0},
                {"entity_uid": "order-processor", "source": "prometheus", "signal_type": "metric", "measure": "queue_age_z", "unit": "zscore", "value": 4.2, "event_time_utc": t0, "observed_time_utc": t0, "ingested_time_utc": t0},
                {"entity_uid": "order-processor", "source": "prometheus", "signal_type": "metric", "measure": "consumer_rate_drop", "unit": "ratio", "value": 1.0, "event_time_utc": t0, "observed_time_utc": t0, "ingested_time_utc": t0},
            ],
            "source_health": {"metrics": "AVAILABLE", "logs": "AVAILABLE", "traces": "AVAILABLE"},
            "offered_rps": 20.0,
            "baseline_rps": 20.0,
        }
    }
    await observer_loop.observe_registered_applications_once(conn, now_utc=t0, telemetry_override=fault)
    await observer_loop.observe_registered_applications_once(conn, now_utc=t0 + timedelta(seconds=60), telemetry_override=fault)
    inc = conn.incidents[0]
    inc["status"] = "ACTION_PENDING"
    conn.recommendations.append({"incident_id": inc["incident_id"], "status": "ELIGIBLE", "version": 1})

    # Pre-seed the exact reanalyze-v2 dedupe key for a shifted log signature so enqueue_durable_job returns re_new=False
    t2 = t0 + timedelta(seconds=120)
    shifted_items = [
        {"entity_uid": "order-processor", "source": "prometheus", "signal_type": "metric", "measure": "sli_degraded", "unit": "flag", "value": 1.0, "event_time_utc": t2, "observed_time_utc": t2, "ingested_time_utc": t2},
        {"entity_uid": "order-processor", "source": "prometheus", "signal_type": "metric", "measure": "queue_age_z", "unit": "zscore", "value": 4.2, "event_time_utc": t2, "observed_time_utc": t2, "ingested_time_utc": t2},
        {"entity_uid": "order-processor", "source": "prometheus", "signal_type": "metric", "measure": "consumer_rate_drop", "unit": "ratio", "value": 1.0, "event_time_utc": t2, "observed_time_utc": t2, "ingested_time_utc": t2},
        {"entity_uid": "order-processor", "source": "loki", "signal_type": "log", "measure": "server_exception_count", "unit": "count", "value": 3.0, "event_time_utc": t2, "observed_time_utc": t2, "ingested_time_utc": t2},
    ]
    shifted_sig = observer_loop._evidence_shift_signature(shifted_items, {"metrics": "AVAILABLE", "logs": "AVAILABLE", "traces": "AVAILABLE"})
    conn.durable_jobs.append({"job_id": "prior-job", "dedupe_key": f"reanalyze-v2:{inc['incident_id']}:{shifted_sig}"})

    shifted_fault = {
        "order-processor": {
            "signals_by_entity": {"order-processor": {"sli_degraded": 1.0, "queue_age_z": 4.2, "consumer_rate_drop": 1.0, "server_exception_count": 3.0}},
            "raw_items": shifted_items,
            "source_health": {"metrics": "AVAILABLE", "logs": "AVAILABLE", "traces": "AVAILABLE"},
            "offered_rps": 20.0,
            "baseline_rps": 20.0,
        }
    }
    await observer_loop.observe_registered_applications_once(conn, now_utc=t2, telemetry_override=shifted_fault)
    assert inc["status"] == "ACTION_PENDING"
    assert conn.recommendations[0]["status"] == "ELIGIBLE"


@pytest.mark.asyncio
async def test_observer_collects_cfs_throttling_and_tempo_self_time_to_avoid_unk01(monkeypatch):
    """SLI slowdown with Tempo high local self-time must diagnose APP-03/RES-02, not UNK-01."""
    from datetime import timedelta
    from ranking.generalized_engine import diagnose_generalized_incident
    from tests.integration.test_task1_task5_incidents_and_notifications import _StatefulFakeConn

    now = datetime(2026, 12, 17, 6, 57, 0, tzinfo=timezone.utc)
    trace_payload = {
        "batches": [
            {
                "resource": {"attributes": [{"key": "service.name", "value": {"stringValue": "order-processor"}}]},
                "scopeSpans": [
                    {
                        "spans": [
                            {
                                "spanId": "sp1",
                                "parentSpanId": "",
                                "name": "POST /orders",
                                "startTimeUnixNano": "1000000000",
                                "endTimeUnixNano": "1737500000",
                            }
                        ]
                    }
                ],
            }
        ]
    }

    async def fake_prom(client, prom_url, query, cutoff):
        if "order_http_duration_seconds_bucket" in query:
            return 737.5
        if "container_cpu_usage_seconds_total" in query:
            return 0.155
        if "container_cpu_cfs_throttled_periods_total" in query:
            return 0.42
        if "order_http_requests_total" in query and "status_class" not in query:
            return 1.0
        if "order_http_requests_total" in query:
            return 0.0
        return 0.0

    async def fake_get(self, url, **kwargs):
        req = httpx.Request("GET", str(url))
        if url.endswith("/ready"):
            return httpx.Response(200, request=req, json={"status": "ready"})
        if "/api/search" in url:
            return httpx.Response(200, request=req, json={"traces": [{"traceID": "t-cpu-1"}]})
        if "/api/traces/t-cpu-1" in url:
            return httpx.Response(200, request=req, json=trace_payload)
        return httpx.Response(404, request=req)

    monkeypatch.setattr(observer_loop, "_prom_query_scalar", fake_prom)
    monkeypatch.setattr(httpx.AsyncClient, "get", fake_get)

    signals, raw_items, sh, _, _ = await observer_loop._collect_app_signals_from_sources(
        app_id="order-processor",
        namespace="app-workload",
        services=[{"logical_name": "order-processor", "component_type": "service"}],
        prometheus_url="http://prom.invalid",
        loki_url=None,
        tempo_url="http://tempo.invalid",
        now_utc=now,
    )
    assert sh["traces"] == "AVAILABLE"
    assert signals["order-processor"]["cpu_throttled_ratio"] == pytest.approx(0.42)
    assert signals["order-processor"]["local_self_time_ratio"] >= 0.99
    diag = diagnose_generalized_incident(incident_id="inc-cpu-1", signals_by_entity=signals, analysis_cutoff_utc=now)
    assert not diag.abstained
    assert diag.hypotheses[0].catalogue_id in ("RES-02", "APP-03")
    assert diag.hypotheses[0].entity_id == "order-processor"

    observer_loop._CONSECUTIVE_BREACHES.clear()
    conn = _StatefulFakeConn()
    ov = {"order-processor": {"signals_by_entity": signals, "raw_items": raw_items, "source_health": sh, "offered_rps": 1.0, "baseline_rps": 10.0}}
    await observer_loop.observe_registered_applications_once(conn, now_utc=now, telemetry_override=ov)
    await observer_loop.observe_registered_applications_once(conn, now_utc=now + timedelta(seconds=60), telemetry_override=ov)
    assert len(conn.incidents) == 1
    assert "p95 738ms" in conn.incidents[0]["trigger_symptom"]


@pytest.mark.asyncio
async def test_verifier_reports_prometheus_window_failure_reason(monkeypatch):
    """When HTTP probes succeed (3/3) but Prometheus measure_recovery returns None, record explicit reason."""
    from unittest.mock import AsyncMock
    from verifier import main as verifier_main

    monkeypatch.setenv("ORDER_PROCESSOR_URL", "http://orders.invalid")
    conn = AsyncMock()
    conn.fetchval.side_effect = lambda q, *a: False if "approval_bindings" in str(q) else True
    conn.fetch.return_value = []
    conn.fetchrow.return_value = {"app_id": "order-processor", "state_version": 2, "status": "ACTION_PENDING"}

    async def fake_http(self, url, **kwargs):
        return httpx.Response(
            200,
            request=httpx.Request("GET", str(url)),
            json={"service": "order-processor", "queue_depth": 0},
        )

    async def fake_measure(*args, **kwargs):
        return None

    monkeypatch.setattr(httpx.AsyncClient, "get", fake_http)
    monkeypatch.setattr(verifier_main, "measure_recovery", fake_measure)

    inputs, meta = await verifier_main.collect_independent_recovery_inputs(
        conn, inc_id="00000000-0000-0000-0000-000000000001", action_id="A6-ACT-019", job_id="job-1"
    )
    assert inputs.missing_required_signals is True
    assert len(meta["observed_windows"]) == 3
    assert meta["prometheus_windows"] == 0
    assert meta["prometheus_failure_reason"] == "PROMETHEUS_GATES_UNMET_OR_COOLDOWN"

