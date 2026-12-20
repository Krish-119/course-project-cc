"""Fixture-parsing and negative-path tests for dual-workload HTTP traffic and Prom/Loki/Tempo/K8s collectors."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
from typing import Any

import httpx
import pytest

from experiments.collection.collectors import (
    collect_kubernetes,
    collect_loki,
    collect_prometheus,
    collect_tempo,
)
from experiments.collection.traffic import collect_bounded_workload_traffic
from experiments.collection.validators import CollectionBounds, PrivateKubeconfig


def _make_kubeconfig(tmp_path: Path) -> PrivateKubeconfig:
    return PrivateKubeconfig(
        source_path=tmp_path / "priv.kubeconfig",
        context_name="kind-local",
        cluster_name="kind-local",
        user_name="ro-user",
        server_url="https://127.0.0.1:6443",
        insecure_skip_tls_verify=True,
        bearer_token="test-token",
    )


@pytest.mark.req("FR-08, FT-01")
@pytest.mark.asyncio
async def test_bounded_traffic_hits_both_workloads_and_avoids_fault_endpoints() -> None:
    seen_paths: list[tuple[str, str, str]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen_paths.append((request.method, str(request.url.host), request.url.path))
        assert "traceparent" in request.headers
        assert "/_test/fault-mode" not in request.url.path
        if request.url.path == "/availability":
            return httpx.Response(200, json={"seats": []})
        if request.url.path == "/reservations":
            return httpx.Response(201, json={"reservation_id": "res-1"})
        if request.url.path == "/orders":
            return httpx.Response(202, json={"order_id": "ord-1", "status": "QUEUED"})
        if request.url.path == "/orders/stats":
            return httpx.Response(200, json={"queue_depth": 0, "processed_count": 4})
        return httpx.Response(404, json={"detail": "not found"})

    bounds = CollectionBounds(seat_requests=4, order_requests=3, concurrency=2, timeout_s=2.0, flush_wait_s=0.0)
    res = await collect_bounded_workload_traffic(
        gateway_url="http://127.0.0.1:18001",
        order_url="http://127.0.0.1:8010",
        bounds=bounds,
        transport=httpx.MockTransport(handler),
    )

    assert res["workloads"]["seat_reservation"]["requests_sent"] == 4
    assert res["workloads"]["seat_reservation"]["availability"] == "AVAILABLE"
    assert res["workloads"]["order_processor"]["requests_sent"] == 3
    assert res["workloads"]["order_processor"]["availability"] == "AVAILABLE"
    assert res["workloads"]["order_processor"]["stats_snapshot"]["processed_count"] == 4
    assert ("GET", "127.0.0.1", "/availability") in seen_paths
    assert ("POST", "127.0.0.1", "/reservations") in seen_paths
    assert ("POST", "127.0.0.1", "/orders") in seen_paths


@pytest.mark.req("FR-08, OBS-01")
@pytest.mark.asyncio
async def test_bounded_traffic_reports_unavailable_on_transport_error() -> None:
    def fail_handler(_request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("connection refused")

    bounds = CollectionBounds(seat_requests=2, order_requests=2, concurrency=2, timeout_s=1.0, flush_wait_s=0.0)
    res = await collect_bounded_workload_traffic(
        gateway_url="http://127.0.0.1:18001",
        order_url="http://127.0.0.1:8010",
        bounds=bounds,
        transport=httpx.MockTransport(fail_handler),
    )
    assert res["workloads"]["seat_reservation"]["availability"] == "UNAVAILABLE"
    assert res["workloads"]["order_processor"]["availability"] == "UNAVAILABLE"
    assert res["workloads"]["seat_reservation"]["transport_errors"] == 2


@pytest.mark.req("FR-08, FT-02")
@pytest.mark.asyncio
async def test_collect_prometheus_parses_fixtures_and_rejects_future_and_stale() -> None:
    cutoff = datetime(2026, 12, 16, 12, 0, 0, tzinfo=timezone.utc)
    start = cutoff - timedelta(minutes=2)

    def prom_handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/api/v1/targets":
            return httpx.Response(
                200,
                json={
                    "status": "success",
                    "data": {
                        "activeTargets": [
                            {
                                "labels": {"namespace": "app-workload", "service": "booking-gateway", "pod": "gw-1", "pod_uid": "uid-gw-1"},
                                "health": "up",
                                "lastScrape": "2026-12-16T11:59:55Z",
                            }
                        ]
                    },
                },
            )
        return httpx.Response(
            200,
            json={
                "status": "success",
                "data": {
                    "result": [
                        {
                            "metric": {"service": "booking-gateway"},
                            "values": [
                                [str((start - timedelta(seconds=30)).timestamp()), "1.0"],  # pre-window
                                [str((cutoff - timedelta(seconds=10)).timestamp()), "12.5"],  # valid
                                [str((cutoff + timedelta(seconds=20)).timestamp()), "99.0"],  # future
                            ],
                        }
                    ]
                },
            },
        )

    bounds = CollectionBounds(freshness_budget_ms=60_000.0)
    res = await collect_prometheus(
        prometheus_url="http://127.0.0.1:9090",
        namespace="app-workload",
        window_start_utc=start,
        window_end_utc=cutoff,
        analysis_cutoff_utc=cutoff,
        bounds=bounds,
        transport=httpx.MockTransport(prom_handler),
    )
    assert res["availability"] == "AVAILABLE"
    assert res["rejected_future_samples"] > 0
    assert res["rejected_out_of_window_samples"] > 0
    assert len(res["targets"]) == 1

    # Stale when sample lag exceeds freshness_budget_ms
    stale_bounds = CollectionBounds(freshness_budget_ms=2_000.0)
    stale_res = await collect_prometheus(
        prometheus_url="http://127.0.0.1:9090",
        namespace="app-workload",
        window_start_utc=start,
        window_end_utc=cutoff,
        analysis_cutoff_utc=cutoff,
        bounds=stale_bounds,
        transport=httpx.MockTransport(prom_handler),
    )
    assert stale_res["availability"] == "STALE"
    assert stale_res["lag_ms"] == pytest.approx(10_000.0, abs=10.0)


@pytest.mark.req("FR-08, OBS-01")
@pytest.mark.asyncio
async def test_collect_prometheus_negative_unavailable() -> None:
    def fail_prom(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(503, json={"status": "error"})

    cutoff = datetime(2026, 12, 16, 12, 0, 0, tzinfo=timezone.utc)
    res = await collect_prometheus(
        prometheus_url="http://127.0.0.1:9090",
        namespace="app-workload",
        window_start_utc=cutoff - timedelta(minutes=2),
        window_end_utc=cutoff,
        analysis_cutoff_utc=cutoff,
        bounds=CollectionBounds(),
        transport=httpx.MockTransport(fail_prom),
    )
    assert res["availability"] == "UNAVAILABLE"
    assert res["queries_succeeded"] == 0


@pytest.mark.req("FR-08, FT-02")
@pytest.mark.asyncio
async def test_collect_loki_parses_dedups_and_handles_unavailable() -> None:
    cutoff = datetime(2026, 12, 16, 12, 0, 0, tzinfo=timezone.utc)
    start = cutoff - timedelta(minutes=2)
    valid_ns = str(int((cutoff - timedelta(seconds=15)).timestamp() * 1e9))
    future_ns = str(int((cutoff + timedelta(seconds=30)).timestamp() * 1e9))

    def loki_handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={
                "data": {
                    "result": [
                        {
                            "stream": {"service_namespace": "app-workload", "service_name": "reservation-service"},
                            "values": [
                                [valid_ns, json.dumps({"level": "ERROR", "service": "reservation-service", "error_category": "POOL_TIMEOUT", "trace_id": "t1", "message": "timeout"})],
                                [valid_ns, json.dumps({"level": "ERROR", "service": "reservation-service", "error_category": "POOL_TIMEOUT", "trace_id": "t1", "message": "timeout dup"})],
                                [future_ns, json.dumps({"level": "ERROR", "service": "reservation-service", "error_category": "POOL_TIMEOUT", "trace_id": "t2", "message": "future"})],
                            ],
                        }
                    ]
                }
            },
        )

    res = await collect_loki(
        loki_url="http://127.0.0.1:3100",
        namespace="app-workload",
        window_start_utc=start,
        window_end_utc=cutoff,
        analysis_cutoff_utc=cutoff,
        bounds=CollectionBounds(),
        transport=httpx.MockTransport(loki_handler),
    )
    assert res["availability"] == "AVAILABLE"
    assert res["rejected_future_logs"] == 1
    assert res["summaries_by_service"]["reservation-service"]["raw_log_count"] == 2
    assert res["summaries_by_service"]["reservation-service"]["dedup_group_count"] == 1

    fail_res = await collect_loki(
        loki_url="http://127.0.0.1:3100",
        namespace="app-workload",
        window_start_utc=start,
        window_end_utc=cutoff,
        analysis_cutoff_utc=cutoff,
        bounds=CollectionBounds(),
        transport=httpx.MockTransport(lambda _r: httpx.Response(500, text="down")),
    )
    assert fail_res["availability"] == "UNAVAILABLE"

    valid_info_ns = str(int((cutoff - timedelta(seconds=10)).timestamp() * 1e9))

    def healthy_loki_handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={
                "data": {
                    "result": [
                        {
                            "stream": {"service_namespace": "app-workload", "service_name": "booking-gateway", "severity_text": "INFO"},
                            "values": [[valid_info_ns, json.dumps({"level": "INFO", "service": "booking-gateway", "message": "ok"})]],
                        },
                        {
                            "stream": {"service_namespace": "app-workload", "service_name": "order-processor", "severity_text": "INFO"},
                            "values": [[valid_info_ns, json.dumps({"level": "INFO", "service": "order-processor", "message": "queued"})]],
                        },
                    ]
                }
            },
        )

    healthy_res = await collect_loki(
        loki_url="http://127.0.0.1:3100",
        namespace="app-workload",
        window_start_utc=start,
        window_end_utc=cutoff,
        analysis_cutoff_utc=cutoff,
        bounds=CollectionBounds(),
        transport=httpx.MockTransport(healthy_loki_handler),
    )
    assert healthy_res["total_records_in_window"] == 2
    assert healthy_res["healthy_logs_filtered_count"] == 2
    assert healthy_res["error_warn_records_in_window"] == 0
    assert healthy_res["summaries_by_service"]["booking-gateway"]["total_log_count"] == 1
    assert healthy_res["summaries_by_service"]["order-processor"]["healthy_info_filtered_count"] == 1
    assert healthy_res["raw_items"] == []


@pytest.mark.req("FR-08, FT-02")
@pytest.mark.asyncio
async def test_collect_tempo_parses_traces_enforces_cutoff_and_reports_partial() -> None:
    cutoff = datetime(2026, 12, 16, 12, 0, 0, tzinfo=timezone.utc)
    start = cutoff - timedelta(minutes=2)
    t0_ns = int((cutoff - timedelta(seconds=20)).timestamp() * 1e9)
    t1_ns = t0_ns + 50_000_000
    fut_ns = int((cutoff + timedelta(seconds=10)).timestamp() * 1e9)

    def tempo_handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/api/search":
            return httpx.Response(200, json={"traces": [{"traceID": "aaa111"}, {"traceID": "bbb222"}]})
        if request.url.path == "/api/traces/aaa111":
            return httpx.Response(
                200,
                json={
                    "batches": [
                        {
                            "resource": {"attributes": [{"key": "service.name", "value": {"stringValue": "booking-gateway"}}]},
                            "scopeSpans": [
                                {
                                    "spans": [
                                        {
                                            "traceId": "aaa111",
                                            "spanId": "sp1",
                                            "name": "POST /reservations",
                                            "kind": 2,
                                            "startTimeUnixNano": str(t0_ns),
                                            "endTimeUnixNano": str(t1_ns),
                                        },
                                        {
                                            "traceId": "aaa111",
                                            "spanId": "sp-future",
                                            "name": "POST /future",
                                            "kind": 2,
                                            "startTimeUnixNano": str(fut_ns),
                                            "endTimeUnixNano": str(fut_ns + 10_000_000),
                                        },
                                    ]
                                }
                            ],
                        }
                    ]
                },
            )
        if request.url.path == "/api/traces/bbb222":
            return httpx.Response(500, text="trace backend error")
        return httpx.Response(404)

    res = await collect_tempo(
        tempo_url="http://127.0.0.1:3200",
        window_start_utc=start,
        window_end_utc=cutoff,
        analysis_cutoff_utc=cutoff,
        bounds=CollectionBounds(),
        transport=httpx.MockTransport(tempo_handler),
    )
    assert res["availability"] == "PARTIAL"
    assert res["traces_parsed"] == 1
    assert res["rejected_future_spans"] == 1
    assert "booking-gateway" in res["components"]


@pytest.mark.req("FR-08, FND-02")
@pytest.mark.asyncio
async def test_collect_kubernetes_identities_topology_events_and_partial_rbac(tmp_path: Path) -> None:
    cutoff = datetime(2026, 12, 16, 12, 0, 0, tzinfo=timezone.utc)
    start = cutoff - timedelta(minutes=2)
    kc = _make_kubeconfig(tmp_path)

    fixtures: dict[str, dict[str, Any]] = {
        "/api/v1/namespaces/app-workload/pods": {
            "items": [
                {
                    "metadata": {
                        "name": "reservation-service-abc",
                        "uid": "pod-uid-1",
                        "resourceVersion": "101",
                        "labels": {"app": "reservation-service"},
                        "ownerReferences": [{"uid": "rs-uid-1", "kind": "ReplicaSet"}],
                    },
                    "spec": {"nodeName": "kind-worker"},
                    "status": {"containerStatuses": [{"ready": True, "restartCount": 0, "imageID": "sha256:aaa"}]},
                }
            ]
        },
        "/apis/apps/v1/namespaces/app-workload/deployments": {
            "items": [
                {
                    "metadata": {"name": "reservation-service", "uid": "dep-uid-1", "resourceVersion": "55", "annotations": {"aiops.pool-profile-id": "prof-default"}},
                    "spec": {"replicas": 1, "template": {"spec": {"containers": [{"image": "aiops/reservation-service:0.1.0"}]}}},
                    "status": {"readyReplicas": 1, "updatedReplicas": 1},
                }
            ]
        },
        "/apis/apps/v1/namespaces/app-workload/replicasets": {
            "items": [
                {
                    "metadata": {"name": "reservation-service-rs", "uid": "rs-uid-1", "ownerReferences": [{"uid": "dep-uid-1", "kind": "Deployment"}], "annotations": {"deployment.kubernetes.io/revision": "1"}},
                    "spec": {"replicas": 1},
                }
            ]
        },
        "/api/v1/namespaces/app-workload/services": {
            "items": [{"metadata": {"name": "reservation-service", "uid": "svc-uid-1", "resourceVersion": "20"}, "spec": {"type": "ClusterIP", "selector": {"app": "reservation-service"}, "ports": [{"port": 8003}]}}]
        },
        "/api/v1/namespaces/app-workload/endpoints": {
            "items": [{"metadata": {"name": "reservation-service"}, "subsets": [{"addresses": [{"targetRef": {"uid": "pod-uid-1"}}]}]}]
        },
        "/apis/autoscaling/v2/namespaces/app-workload/horizontalpodautoscalers": {
            "items": [{"metadata": {"name": "gw-hpa", "uid": "hpa-uid-1"}, "spec": {"scaleTargetRef": {"name": "reservation-service"}}}]
        },
        "/api/v1/namespaces/app-workload/events": {
            "items": [
                {
                    "type": "Normal",
                    "reason": "Started",
                    "message": "Started container reservation-service",
                    "lastTimestamp": (cutoff - timedelta(seconds=30)).isoformat().replace("+00:00", "Z"),
                    "involvedObject": {"kind": "Pod", "name": "reservation-service-abc", "uid": "pod-uid-1"},
                },
                {
                    "type": "Warning",
                    "reason": "FutureEvent",
                    "message": "Should be excluded",
                    "lastTimestamp": (cutoff + timedelta(seconds=45)).isoformat().replace("+00:00", "Z"),
                    "involvedObject": {"kind": "Pod", "name": "reservation-service-abc", "uid": "pod-uid-1"},
                },
            ]
        },
        "/api/v1/nodes": {
            "items": [
                {
                    "metadata": {"name": "kind-worker", "uid": "node-uid-1"},
                    "spec": {"unschedulable": False},
                    "status": {"conditions": [{"type": "Ready", "status": "True"}]},
                }
            ]
        },
    }

    def k8s_handler(request: httpx.Request) -> httpx.Response:
        assert request.method == "GET"
        body = fixtures.get(request.url.path)
        if body is None:
            return httpx.Response(404)
        return httpx.Response(200, json=body)

    res = await collect_kubernetes(
        kubeconfig=kc,
        namespace="app-workload",
        window_start_utc=start,
        window_end_utc=cutoff,
        analysis_cutoff_utc=cutoff,
        bounds=CollectionBounds(),
        transport=httpx.MockTransport(k8s_handler),
    )
    assert res["availability"] == "AVAILABLE"
    assert res["rejected_future_events"] == 1
    assert len(res["events"]) == 1
    assert res["identities"]["pods"][0]["controller_uid"] == "dep-uid-1"
    edge_types = {e["relation_type"] for e in res["topology"]["edges"]}
    assert {"CONTROLLED_BY", "RUNS_ON", "ROUTES_TO", "SCALES"}.issubset(edge_types)

    # Partial when /api/v1/nodes returns 403 Forbidden
    def rbac_partial_handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/api/v1/nodes":
            return httpx.Response(403, json={"message": "forbidden"})
        return k8s_handler(request)

    partial = await collect_kubernetes(
        kubeconfig=kc,
        namespace="app-workload",
        window_start_utc=start,
        window_end_utc=cutoff,
        analysis_cutoff_utc=cutoff,
        bounds=CollectionBounds(),
        transport=httpx.MockTransport(rbac_partial_handler),
    )
    assert partial["availability"] == "PARTIAL"
    assert any(f["resource"] == "nodes" for f in partial["failures"])
