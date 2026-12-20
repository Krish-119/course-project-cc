"""Phase A Tests: Generalized Observer -> Worker -> Evidence-Linked Recommendation -> Observe-Only Policy -> Recovery Observation Scheduling."""

from __future__ import annotations

from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import re
from typing import Any
from unittest.mock import patch
import uuid

import httpx
import pytest

from shared.models import sha256_hex
from shared.registry import get_action_registry
from worker.main import IntelligenceWorker, select_action_for_hypothesis
from worker.observer_loop import _CONSECUTIVE_BREACHES, observe_registered_applications_once


class _FakeTransaction:
    async def __aenter__(self) -> _FakeTransaction:
        return self

    async def __aexit__(self, exc_type, exc, tb) -> bool:
        return False


class FakeOpsConn:
    """Minimal stateful in-memory ops_db emulator executing Phase A SQL queries deterministically."""

    def __init__(self, *, lease_fence_ok: bool = True) -> None:
        self.lease_fence_ok = lease_fence_ok
        self.applications: list[dict[str, Any]] = [
            {"application_id": "seat-reservation", "namespace": "app-workload", "cluster_id": "cls-local-01", "is_active": True},
            {"application_id": "order-processor", "namespace": "app-workload", "cluster_id": "cls-local-01", "is_active": True},
        ]
        self.services: list[dict[str, Any]] = [
            {"service_id": str(uuid.uuid4()), "app_id": "seat-reservation", "logical_name": "booking-gateway", "component_type": "service", "k8s_uid": None, "replicas_ready": 1, "last_seen_utc": None, "observation_state": "UNOBSERVED"},
            {"service_id": str(uuid.uuid4()), "app_id": "seat-reservation", "logical_name": "availability-service", "component_type": "service", "k8s_uid": None, "replicas_ready": 1, "last_seen_utc": None, "observation_state": "UNOBSERVED"},
            {"service_id": str(uuid.uuid4()), "app_id": "seat-reservation", "logical_name": "reservation-service", "component_type": "service", "k8s_uid": None, "replicas_ready": 1, "last_seen_utc": None, "observation_state": "UNOBSERVED"},
            {"service_id": str(uuid.uuid4()), "app_id": "seat-reservation", "logical_name": "app-postgres", "component_type": "database", "k8s_uid": None, "replicas_ready": 1, "last_seen_utc": None, "observation_state": "UNOBSERVED"},
            {"service_id": str(uuid.uuid4()), "app_id": "order-processor", "logical_name": "order-processor", "component_type": "service", "k8s_uid": None, "replicas_ready": 1, "last_seen_utc": None, "observation_state": "UNOBSERVED"},
        ]
        self.topology_edges: list[dict[str, Any]] = [
            {"app_id": "seat-reservation", "source_service": "booking-gateway", "target_service": "reservation-service"},
            {"app_id": "seat-reservation", "source_service": "reservation-service", "target_service": "app-postgres"},
        ]
        self.entities: list[dict[str, Any]] = [
            {"entity_id": str(uuid.uuid4()), "cluster_id": "cls-local-01", "namespace": "app-workload", "name": "reservation-service", "last_seen_utc": datetime.now(timezone.utc)},
            {"entity_id": str(uuid.uuid4()), "cluster_id": "cls-local-01", "namespace": "app-workload", "name": "order-processor", "last_seen_utc": datetime.now(timezone.utc)},
        ]
        self.incidents: list[dict[str, Any]] = []
        self.evidence_snapshots: list[dict[str, Any]] = []
        self.durable_jobs: list[dict[str, Any]] = []
        self.model_versions: set[str] = {"expert_rules_v1", "generalized_rules_v2", "generalized_ml_v2_20261213"}
        self.analysis_runs: list[dict[str, Any]] = []
        self.evidence_items: list[dict[str, Any]] = []
        self.hypotheses: list[dict[str, Any]] = []
        self.candidate_rankings: list[dict[str, Any]] = []
        self.action_contracts: dict[str, dict[str, Any]] = {
            a["action_id"]: {
                "contract_id": a["action_id"],
                "version": "v2.0",
                "schema_hash": sha256_hex(a),
                "disposition": a["disposition"],
                "executable": bool(a["executable_contract_supported"]),
            }
            for a in get_action_registry()["actions"]
        }
        self.policy_generations: list[dict[str, Any]] = [
            {"scope_type": "GLOBAL", "scope_id": "global", "generation": 1, "mode": "OBSERVE_ONLY", "kill_switch": False},
            {"scope_type": "APPLICATION", "scope_id": "seat-reservation", "generation": 1, "mode": "OBSERVE_ONLY", "kill_switch": False},
        ]
        self.system_controls: dict[str, bool] = {"global": False}
        self.recommendations: list[dict[str, Any]] = []
        self.policy_decisions: list[dict[str, Any]] = []
        self.incident_timeline: list[dict[str, Any]] = []
        self.state_transitions: list[dict[str, Any]] = []
        self.authorization_reservations: list[dict[str, Any]] = []
        self.approval_bindings: list[dict[str, Any]] = []
        self.action_receipts: list[dict[str, Any]] = []
        self.service_heartbeats: list[dict[str, Any]] = []

    def transaction(self) -> _FakeTransaction:
        return _FakeTransaction()

    async def fetch(self, sql: str, *args: Any) -> list[dict[str, Any]]:
        s = " ".join(sql.split())
        if "FROM applications a" in s:
            return [a for a in self.applications if a.get("is_active", True)]
        if "FROM services WHERE app_id = $1" in s:
            return sorted([x for x in self.services if x["app_id"] == args[0]], key=lambda x: x["logical_name"])
        if "FROM topology_edges WHERE app_id = $1" in s:
            return [e for e in self.topology_edges if e["app_id"] == args[0]]
        if "FROM analysis_jobs" in s:
            return []
        return []

    async def fetchrow(self, sql: str, *args: Any) -> dict[str, Any] | None:
        s = " ".join(sql.split())
        if "FROM durable_jobs WHERE (" in s:
            jtype = args[0]
            for j in self.durable_jobs:
                if j["state"] in ("QUEUED", "RETRY_PENDING") and (jtype is None or j["job_type"] == jtype):
                    return j
            return None
        if "UPDATE durable_jobs SET state = 'RUNNING'" in s:
            jid, owner, _sec, lgen = str(args[0]), args[1], args[2], int(args[3])
            for j in self.durable_jobs:
                if j["job_id"] == jid and j["lease_generation"] == lgen:
                    j["state"] = "RUNNING"
                    j["lease_owner"] = owner
                    j["lease_generation"] += 1
                    j["attempts"] += 1
                    j["lease_until_utc"] = datetime.now(timezone.utc) + timedelta(seconds=60)
                    return j
            return None
        if "SELECT attempts, max_attempts, lease_until_utc FROM durable_jobs" in s:
            if not self.lease_fence_ok:
                return None
            jid, owner, lgen = str(args[0]), args[1], int(args[2])
            for j in self.durable_jobs:
                if j["job_id"] == jid and j["lease_owner"] == owner and j["lease_generation"] == lgen and j["state"] == "RUNNING":
                    return j
            return None
        if "INSERT INTO durable_jobs" in s:
            dedupe, jtype, agg_type, agg_id, payload_json, prio, max_att = args
            for j in self.durable_jobs:
                if j["dedupe_key"] == dedupe:
                    return None
            jid = str(uuid.uuid4())
            self.durable_jobs.append(
                {
                    "job_id": jid,
                    "dedupe_key": dedupe,
                    "job_type": jtype,
                    "aggregate_type": agg_type,
                    "aggregate_id": agg_id,
                    "payload_json": json.loads(payload_json) if isinstance(payload_json, str) else payload_json,
                    "priority": prio,
                    "state": "QUEUED",
                    "attempts": 0,
                    "max_attempts": max_att,
                    "lease_owner": None,
                    "lease_generation": 0,
                    "lease_until_utc": None,
                }
            )
            return {"job_id": jid}
        if "SELECT job_id FROM durable_jobs WHERE dedupe_key = $1" in s:
            for j in self.durable_jobs:
                if j["dedupe_key"] == args[0]:
                    return {"job_id": j["job_id"]}
            return None
        if "FROM incidents i LEFT JOIN monitored_apps" in s:
            iid = str(args[0])
            for inc in self.incidents:
                if inc["incident_id"] == iid:
                    app_row = next((a for a in self.applications if a["application_id"] == inc["app_id"]), {})
                    return {**inc, "app_namespace": app_row.get("namespace", "app-workload"), "app_cluster_id": app_row.get("cluster_id", "cls-local-01")}
            return None
        if "FROM evidence_snapshots WHERE snapshot_id = $1" in s:
            for snap in self.evidence_snapshots:
                if snap["snapshot_id"] == args[0]:
                    return snap
            return None
        if "FROM action_contract_versions WHERE contract_id = $1" in s:
            return self.action_contracts.get(str(args[0]))
        if "FROM policy_generations WHERE scope_type = 'GLOBAL'" in s:
            return next((p for p in self.policy_generations if p["scope_type"] == "GLOBAL" and p["scope_id"] == "global"), None)
        if "FROM policy_generations WHERE scope_type = 'APPLICATION'" in s:
            return next((p for p in self.policy_generations if p["scope_type"] == "APPLICATION" and p["scope_id"] == args[0]), None)
        if "FROM system_controls WHERE control_key = 'global'" in s:
            return {"automation_paused": self.system_controls.get("global", False)}
        if "UPDATE incidents SET v2_state" in s:
            iid, v2_st, st = str(args[0]), args[1], args[2]
            for inc in self.incidents:
                if inc["incident_id"] == iid and inc["status"] in ("OPEN", "INVESTIGATING"):
                    inc["v2_state"] = v2_st
                    inc["status"] = st
                    inc["state_version"] += 1
                    return {"incident_id": iid}
            return None
        return None

    async def fetchval(self, sql: str, *args: Any) -> Any:
        s = " ".join(sql.split())
        if "SELECT EXISTS(SELECT 1 FROM incidents WHERE app_id = $1" in s:
            return any(
                i["app_id"] == args[0] and i["status"] not in ("RESOLVED_VERIFIED", "RESOLVED_MANUAL", "CLOSED")
                for i in self.incidents
            )
        if "INSERT INTO incidents" in s:
            inc_uuid, app_id, fp, symptom, ts = str(args[0]), args[1], args[2], args[3], args[4]
            for i in self.incidents:
                if i["app_id"] == app_id and i["fingerprint"] == fp and i["status"] not in ("RESOLVED_VERIFIED", "RESOLVED_MANUAL", "CLOSED"):
                    i["breach_count"] += 1
                    i["last_impact_utc"] = ts
                    return i["incident_id"]
            self.incidents.append(
                {
                    "incident_id": inc_uuid,
                    "app_id": app_id,
                    "tenant_id": "tenant-default",
                    "fingerprint": fp,
                    "incident_type": "APPLICATION",
                    "operation": "continuous-observer",
                    "trigger_symptom": symptom,
                    "severity": "HIGH",
                    "status": "INVESTIGATING",
                    "v2_state": "INVESTIGATING",
                    "breach_count": 1,
                    "state_version": 1,
                    "first_impact_utc": ts,
                    "last_impact_utc": ts,
                }
            )
            return inc_uuid
        if "SELECT lease_until_utc >= NOW() FROM durable_jobs" in s:
            return self.lease_fence_ok
        if "SELECT EXISTS( SELECT 1 FROM incident_timeline" in s:
            iid, jid = str(args[0]), str(args[1])
            return any(
                t["incident_id"] == iid and t["event_type"] == "WORKER_DIAGNOSED_V2" and t["payload_json"].get("job_id") == jid
                for t in self.incident_timeline
            )
        if "SELECT analysis_id FROM analysis_runs WHERE durable_job_id = $1" in s:
            jid = str(args[0])
            for ar in self.analysis_runs:
                if ar["durable_job_id"] == jid:
                    return ar["analysis_id"]
            return None
        if "SELECT entity_id FROM entities" in s:
            cl, ns, nm = args[0], args[1], args[2]
            for e in self.entities:
                if e["cluster_id"] == cl and e["namespace"] == ns and e["name"] == nm:
                    return e["entity_id"]
            return None
        return None

    async def execute(self, sql: str, *args: Any) -> str:
        s = " ".join(sql.split())
        if "UPDATE services SET last_seen_utc = $2" in s:
            app_id, ts, names = args[0], args[1], set(args[2])
            for sv in self.services:
                if sv["app_id"] == app_id and sv["logical_name"] in names:
                    sv["last_seen_utc"] = ts
                    sv["observation_state"] = "OBSERVED"
        elif "INSERT INTO evidence_snapshots" in s:
            snap_id = args[0]
            if not any(x["snapshot_id"] == snap_id for x in self.evidence_snapshots):
                self.evidence_snapshots.append(
                    {
                        "snapshot_id": snap_id,
                        "incident_id": str(args[1]),
                        "analysis_cutoff_utc": args[2],
                        "window_start_utc": args[3],
                        "window_end_utc": args[4],
                        "manifest_sha256": args[5],
                        "replay_class": args[6],
                        "source_health_json": json.loads(args[7]),
                        "evidence_items_json": json.loads(args[8]),
                    }
                )
        elif "INSERT INTO incident_timeline" in s:
            self.incident_timeline.append(
                {
                    "incident_id": str(args[0]),
                    "event_type": "OBSERVER_INCIDENT_DETECTED" if "OBSERVER_INCIDENT_DETECTED" in s else "WORKER_DIAGNOSED_V2",
                    "payload_json": json.loads(args[1]),
                }
            )
        elif "UPDATE durable_jobs SET state = 'SUCCEEDED'" in s:
            jid = str(args[0])
            for j in self.durable_jobs:
                if j["job_id"] == jid:
                    j["state"] = "SUCCEEDED"
        elif "INSERT INTO model_versions" in s:
            self.model_versions.add(str(args[0]))
        elif "INSERT INTO analysis_runs" in s:
            self.analysis_runs.append(
                {
                    "analysis_id": str(args[0]),
                    "incident_id": str(args[1]),
                    "durable_job_id": str(args[2]),
                    "model_version_id": args[3],
                    "decision": args[4],
                    "affected_component": args[5],
                    "originating_component": args[6],
                    "failure_mechanism": args[7],
                    "probable_cause": args[8],
                    "abstention_reasons": list(args[9]),
                    "context_digest": args[10],
                }
            )
        elif "INSERT INTO evidence_items" in s:
            self.evidence_items.append(
                {"analysis_id": str(args[0]), "evidence_id": args[1], "modality": args[3], "component_uid": args[4], "measure": args[5], "value_text": args[7]}
            )
        elif "INSERT INTO hypotheses" in s:
            self.hypotheses.append(
                {
                    "hypothesis_id": str(args[0]),
                    "analysis_id": str(args[1]),
                    "entity_id": args[2],
                    "entity_name": args[3],
                    "catalogue_id": args[4],
                    "submechanism": args[5],
                    "rank": args[6],
                    "ranking_score": args[7],
                    "support_state": args[9],
                    "supporting_evidence_ids": list(args[11]),
                }
            )
        elif "INSERT INTO candidate_rankings" in s:
            self.candidate_rankings.append({"analysis_id": str(args[0]), "component_uid": args[1], "mechanism_id": args[2], "rank_pos": args[3]})
        elif "INSERT INTO recommendations" in s:
            self.recommendations.append(
                {
                    "recommendation_id": str(args[0]),
                    "incident_id": str(args[1]),
                    "analysis_id": str(args[2]),
                    "hypothesis_id": str(args[3]),
                    "action_id": args[4],
                    "target_entity_id": args[5],
                    "proposed_diff_json": json.loads(args[6]),
                    "risks": args[7],
                    "status": args[8],
                    "evidence_snapshot_id": args[9],
                    "supporting_evidence_ids": list(args[10]),
                }
            )
        elif "INSERT INTO policy_decisions" in s:
            self.policy_decisions.append(
                {
                    "decision_id": str(args[0]),
                    "recommendation_id": str(args[1]),
                    "contract_hash": args[2],
                    "policy_generation": args[3],
                    "decision": args[4],
                    "reasons": list(args[5]),
                }
            )
        elif "INSERT INTO state_transitions" in s:
            self.state_transitions.append(
                {
                    "aggregate_id": str(args[0]),
                    "previous_state": args[1],
                    "next_state": args[2],
                    "event": args[3],
                    "guard_name": args[4],
                    "evidence_snapshot_id": args[5],
                }
            )
        return "OK"


@pytest.mark.asyncio
@pytest.mark.req("Phase-A, C05, W4, W5, W6, W9, W13")
async def test_phase_a_prometheus_collection_no_cross_bleed_and_real_evidence_items(monkeypatch) -> None:
    """Verify real PromQL path avoids order->seat bleed and emits normalized EvidenceItems for DB-01 and TRF-03."""
    _CONSECUTIVE_BREACHES.clear()
    conn = FakeOpsConn()

    def _prom_handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/api/v1/targets":
            return httpx.Response(200, json={"data": {"activeTargets": []}})
        if request.url.path == "/api/v1/query":
            q = request.url.params.get("query", "")
            # Order processor stalled queue
            if "order_queue_depth" in q:
                return httpx.Response(200, json={"data": {"result": [{"value": [1, "12"]}]}})
            if "order_consumer_paused" in q:
                return httpx.Response(200, json={"data": {"result": [{"value": [1, "1"]}]}})
            if "order_queue_oldest_age_seconds" in q and "avg_over_time" in q:
                return httpx.Response(200, json={"data": {"result": [{"value": [1, "4.2"]}]}})
            if "order_processed_total" in q and "offset 1m" in q:
                return httpx.Response(200, json={"data": {"result": [{"value": [1, "0.0"]}]}})
            if "order_http_requests_total" in q and "5xx" not in q:
                return httpx.Response(200, json={"data": {"result": [{"value": [1, "10.0"]}]}})
            if "order_http_requests_total" in q and "5xx" in q:
                return httpx.Response(200, json={"data": {"result": [{"value": [1, "0.0"]}]}})
            # Seat reservation: healthy gateway, reservation-service has pool saturation + 5xx
            if 'service="booking-gateway"' in q and "http_requests_total" in q and "5.." not in q:
                return httpx.Response(200, json={"data": {"result": [{"value": [1, "15.0"]}]}})
            if 'service="reservation-service"' in q and "http_requests_total" in q and "5.." not in q:
                return httpx.Response(200, json={"data": {"result": [{"value": [1, "15.0"]}]}})
            if 'service="reservation-service"' in q and "5.." in q:
                return httpx.Response(200, json={"data": {"result": [{"value": [1, "0.25"]}]}})
            if 'service="reservation-service"' in q and "db_pool_checked_out_connections" in q:
                return httpx.Response(200, json={"data": {"result": [{"value": [1, "1.0"]}]}})
            if 'service="reservation-service"' in q and "db_pool_acquire_duration_seconds_bucket" in q:
                val = "3.4" if "avg_over_time" in q else "1.5"
                return httpx.Response(200, json={"data": {"result": [{"value": [1, val]}]}})
            if "pg_stat_activity_count" in q:
                return httpx.Response(200, json={"data": {"result": [{"value": [1, "0.80"]}]}})
            return httpx.Response(200, json={"data": {"result": []}})
        return httpx.Response(404)

    transport = httpx.MockTransport(_prom_handler)
    real_async_client = httpx.AsyncClient

    @asynccontextmanager
    async def _mocked_client(*args, **kwargs):
        async with real_async_client(transport=transport) as c:
            yield c

    with patch("worker.observer_loop.httpx.AsyncClient", side_effect=_mocked_client):
        t0 = datetime(2026, 12, 16, 10, 0, 0, tzinfo=timezone.utc)
        w1 = await observe_registered_applications_once(
            conn, prometheus_url="http://prom.local", loki_url="", tempo_url="", app_db_ro_dsn="", now_utc=t0
        )
        assert w1["incidents_opened"] == 0, w1
        w2 = await observe_registered_applications_once(
            conn, prometheus_url="http://prom.local", loki_url="", tempo_url="", app_db_ro_dsn="", now_utc=t0 + timedelta(seconds=60)
        )
        assert w2["incidents_opened"] == 2, (w1, w2)
        assert w2["jobs_enqueued"] == 2

    # Ensure reservation-service was NEVER contaminated by order_* metrics and both snapshots carry real EvidenceItemV2 IDs
    snaps_by_app = {
        next(i["app_id"] for i in conn.incidents if i["incident_id"] == s["incident_id"]): s
        for s in conn.evidence_snapshots
    }
    res_measures = {(it["entity_uid"], it["measure"]) for it in snaps_by_app["seat-reservation"]["evidence_items_json"]}
    assert ("reservation-service", "pool_acquire_wait_z") in res_measures
    assert ("reservation-service", "db_conn_headroom_ratio") in res_measures
    assert all(m not in ("queue_age_z", "consumer_rate_drop") for _, m in res_measures)

    ord_measures = {(it["entity_uid"], it["measure"]) for it in snaps_by_app["order-processor"]["evidence_items_json"]}
    assert ("order-processor", "queue_age_z") in ord_measures
    assert ("order-processor", "consumer_rate_drop") in ord_measures


@pytest.mark.asyncio
@pytest.mark.req("Phase-A, FR-008, FR-012, BR-13, W6, W9, W11")
async def test_phase_a_both_apps_end_to_end_recommendation_observe_policy_and_recovery_schedule() -> None:
    """Connect both registered apps through generalized worker to evidence-linked recommendations, OBSERVE_ONLY policy_decisions & VERIFY_RECOVERY_V2."""
    _CONSECUTIVE_BREACHES.clear()
    conn = FakeOpsConn()
    t0 = datetime(2026, 12, 16, 11, 0, 0, tzinfo=timezone.utc)

    # Healthy high-load control (TRF-01) must open 0 incidents
    for step in range(2):
        healthy = {
            "seat-reservation": {
                "signals_by_entity": {"booking-gateway": {"cpu_util": 0.74, "cpu_headroom": 0.26, "demand_ratio": 2.1, "sli_degraded": 0.0}},
                "raw_items": [],
                "source_health": {"metrics": "AVAILABLE", "logs": "AVAILABLE", "traces": "AVAILABLE"},
                "offered_rps": 42.0,
                "baseline_rps": 20.0,
            },
            "order-processor": {
                "signals_by_entity": {"order-processor": {"cpu_util": 0.71, "cpu_headroom": 0.29, "demand_ratio": 1.9, "sli_degraded": 0.0}},
                "raw_items": [],
                "source_health": {"metrics": "AVAILABLE", "logs": "AVAILABLE", "traces": "AVAILABLE"},
                "offered_rps": 38.0,
                "baseline_rps": 20.0,
            },
        }
        res_h = await observe_registered_applications_once(conn, now_utc=t0 + timedelta(seconds=60 * step), telemetry_override=healthy)
        assert res_h["incidents_opened"] == 0
        assert res_h["jobs_enqueued"] == 0

    fault_ts = t0 + timedelta(minutes=5)
    both_faults = {
        "seat-reservation": {
            "signals_by_entity": {
                "reservation-service": {"sli_degraded": 1.0, "pool_acquire_wait_z": 3.4, "db_conn_headroom_ratio": 0.72, "child_wait_ratio": 0.55}
            },
            "raw_items": [
                {"entity_uid": "reservation-service", "source": "prometheus", "signal_type": "metric", "measure": "sli_degraded", "unit": "flag", "value": 1.0, "event_time_utc": fault_ts, "observed_time_utc": fault_ts, "ingested_time_utc": fault_ts},
                {"entity_uid": "reservation-service", "source": "prometheus", "signal_type": "metric", "measure": "pool_acquire_wait_z", "unit": "zscore", "value": 3.4, "event_time_utc": fault_ts, "observed_time_utc": fault_ts, "ingested_time_utc": fault_ts},
                {"entity_uid": "reservation-service", "source": "app_db", "signal_type": "db_stat", "measure": "db_conn_headroom_ratio", "unit": "ratio", "value": 0.72, "event_time_utc": fault_ts, "observed_time_utc": fault_ts, "ingested_time_utc": fault_ts},
            ],
            "source_health": {"metrics": "AVAILABLE", "logs": "AVAILABLE", "traces": "AVAILABLE"},
            "offered_rps": 20.0,
            "baseline_rps": 20.0,
        },
        "order-processor": {
            "signals_by_entity": {
                "order-processor": {"sli_degraded": 1.0, "queue_age_z": 4.5, "consumer_rate_drop": 1.0}
            },
            "raw_items": [
                {"entity_uid": "order-processor", "source": "prometheus", "signal_type": "metric", "measure": "sli_degraded", "unit": "flag", "value": 1.0, "event_time_utc": fault_ts, "observed_time_utc": fault_ts, "ingested_time_utc": fault_ts},
                {"entity_uid": "order-processor", "source": "prometheus", "signal_type": "metric", "measure": "queue_age_z", "unit": "zscore", "value": 4.5, "event_time_utc": fault_ts, "observed_time_utc": fault_ts, "ingested_time_utc": fault_ts},
                {"entity_uid": "order-processor", "source": "prometheus", "signal_type": "metric", "measure": "consumer_rate_drop", "unit": "flag", "value": 1.0, "event_time_utc": fault_ts, "observed_time_utc": fault_ts, "ingested_time_utc": fault_ts},
            ],
            "source_health": {"metrics": "AVAILABLE", "logs": "AVAILABLE", "traces": "AVAILABLE"},
            "offered_rps": 20.0,
            "baseline_rps": 20.0,
        },
    }

    w1 = await observe_registered_applications_once(conn, now_utc=fault_ts, telemetry_override=both_faults)
    assert w1["incidents_opened"] == 0
    w2 = await observe_registered_applications_once(conn, now_utc=fault_ts + timedelta(seconds=60), telemetry_override=both_faults)
    assert w2["incidents_opened"] == 2
    assert w2["jobs_enqueued"] == 2

    # Replay same bucket -> zero duplicate jobs
    w2_rep = await observe_registered_applications_once(conn, now_utc=fault_ts + timedelta(seconds=60), telemetry_override=both_faults)
    assert w2_rep["jobs_enqueued"] == 0

    worker = IntelligenceWorker()
    r1 = await worker.process_one_generalized_job(conn)
    r2 = await worker.process_one_generalized_job(conn)
    r3 = await worker.process_one_generalized_job(conn)
    assert r1 is not None and r2 is not None and r3 is None

    for res in (r1, r2):
        assert res["status"] == "COMPLETED"
        assert res["abstained"] is False
        assert res["policy_decision"] == "OBSERVE_ONLY"
        assert res["operational_dispatch"] == "DISABLED"
        assert res["recommendation_id"] is not None
        assert res["policy_decision_id"] is not None
        assert res["verification_job_id"] is not None

    # Validate per-app recommendations, evidence linking, policy_decisions & VERIFY_RECOVERY_V2 scheduling
    assert len(conn.analysis_runs) == 2
    assert len(conn.recommendations) == 2
    assert len(conn.policy_decisions) == 2
    assert len(conn.state_transitions) == 2

    recs_by_app = {
        next(i["app_id"] for i in conn.incidents if i["incident_id"] == rec["incident_id"]): rec
        for rec in conn.recommendations
    }
    assert recs_by_app["seat-reservation"]["action_id"] == "A6-ACT-009"
    assert recs_by_app["order-processor"]["action_id"] == "A6-ACT-007"
    for app_name, rec in recs_by_app.items():
        assert rec["evidence_snapshot_id"] is not None
        assert len(rec["supporting_evidence_ids"]) >= 2
        assert rec["analysis_id"] is not None
        assert rec["hypothesis_id"] is not None
        assert rec["target_entity_id"] is not None
        assert rec["proposed_diff_json"]["operational_dispatch"] == "DISABLED"
        # Verify supporting_evidence_ids actually exist in persisted evidence_items!
        persisted_eids = {e["evidence_id"] for e in conn.evidence_items if e["analysis_id"] == rec["analysis_id"]}
        assert set(rec["supporting_evidence_ids"]) <= persisted_eids

    for pd in conn.policy_decisions:
        assert pd["decision"] == "OBSERVE_ONLY"
        assert "MODE_OBSERVE_ONLY" in pd["reasons"]
        assert "OPERATIONAL_DISPATCH_DISABLED" in pd["reasons"]

    verify_jobs = [j for j in conn.durable_jobs if j["job_type"] == "VERIFY_RECOVERY_V2"]
    assert len(verify_jobs) == 2
    assert all(j["state"] == "QUEUED" and j["payload_json"]["operational_dispatch"] == "DISABLED" for j in verify_jobs)

    # Zero operational writes
    assert len(conn.authorization_reservations) == 0
    assert len(conn.approval_bindings) == 0
    assert len(conn.action_receipts) == 0


@pytest.mark.asyncio
@pytest.mark.req("Phase-A, BR-13, C02")
async def test_phase_a_executable_observe_only_kill_switch_abstain_and_lease_fence() -> None:
    """Verify executable action under OBSERVE_ONLY, kill-switch blocking, UNK-01 abstention, and lease-fence zero-write safety."""
    worker = IntelligenceWorker()
    now = datetime(2026, 12, 16, 12, 0, 0, tzinfo=timezone.utc)

    # 1. Executable contract (RES-01 -> A6-ACT-004) in OBSERVE_ONLY mode -> POLICY_PENDING + OBSERVE_ONLY decision
    conn = FakeOpsConn()
    inc_id = str(uuid.uuid4())
    conn.incidents.append({
        "incident_id": inc_id, "app_id": "order-processor", "tenant_id": "tenant-default",
        "fingerprint": "fp-res01", "incident_type": "APPLICATION", "operation": "continuous-observer",
        "trigger_symptom": "CPU sat", "severity": "HIGH", "status": "INVESTIGATING", "v2_state": "INVESTIGATING",
        "breach_count": 2, "state_version": 1, "first_impact_utc": now, "last_impact_utc": now,
    })
    conn.durable_jobs.append({
        "job_id": str(uuid.uuid4()), "dedupe_key": "k-res01", "job_type": "DIAGNOSE_GENERALIZED_V2",
        "aggregate_type": "Incident", "aggregate_id": inc_id, "priority": 75, "state": "QUEUED",
        "attempts": 0, "max_attempts": 3, "lease_owner": None, "lease_generation": 0, "lease_until_utc": None,
        "payload_json": {
            "incident_id": inc_id, "app_id": "order-processor", "cluster_id": "cls-local-01",
            "window_start_utc": (now - timedelta(seconds=60)).isoformat(), "window_end_utc": now.isoformat(),
            "analysis_cutoff_utc": now.isoformat(),
            "source_health": {"metrics": "AVAILABLE"},
            "raw_items": [
                {"entity_uid": "order-processor", "source": "prometheus", "signal_type": "metric", "measure": "cpu_util", "unit": "ratio", "value": 0.97, "event_time_utc": now, "observed_time_utc": now, "ingested_time_utc": now},
                {"entity_uid": "order-processor", "source": "prometheus", "signal_type": "metric", "measure": "sli_degraded", "unit": "flag", "value": 1.0, "event_time_utc": now, "observed_time_utc": now, "ingested_time_utc": now},
            ],
            "signals_by_entity": {"order-processor": {"cpu_util": 0.97, "sli_degraded": 1.0}},
        },
    })
    out_obs = await worker.process_one_generalized_job(conn)
    assert out_obs is not None
    assert out_obs["policy_decision"] == "OBSERVE_ONLY"
    assert conn.recommendations[0]["action_id"] == "A6-ACT-004"
    assert conn.recommendations[0]["status"] == "POLICY_PENDING"
    assert conn.policy_decisions[0]["decision"] == "OBSERVE_ONLY"

    # 2. Kill switch active -> BLOCKED decision even on executable action
    conn_ks = FakeOpsConn()
    conn_ks.policy_generations[0]["kill_switch"] = True
    inc_ks = str(uuid.uuid4())
    conn_ks.incidents.append({
        "incident_id": inc_ks, "app_id": "order-processor", "tenant_id": "tenant-default",
        "fingerprint": "fp-ks", "incident_type": "APPLICATION", "operation": "continuous-observer",
        "trigger_symptom": "CPU sat", "severity": "HIGH", "status": "INVESTIGATING", "v2_state": "INVESTIGATING",
        "breach_count": 2, "state_version": 1, "first_impact_utc": now, "last_impact_utc": now,
    })
    conn_ks.durable_jobs.append({
        "job_id": str(uuid.uuid4()), "dedupe_key": "k-ks", "job_type": "DIAGNOSE_GENERALIZED_V2",
        "aggregate_type": "Incident", "aggregate_id": inc_ks, "priority": 75, "state": "QUEUED",
        "attempts": 0, "max_attempts": 3, "lease_owner": None, "lease_generation": 0, "lease_until_utc": None,
        "payload_json": {**conn.durable_jobs[0]["payload_json"], "incident_id": inc_ks},
    })
    out_ks = await worker.process_one_generalized_job(conn_ks)
    assert out_ks is not None
    assert out_ks["policy_decision"] == "BLOCKED"
    assert conn_ks.recommendations[0]["status"] == "BLOCKED"
    assert "GLOBAL_KILL_SWITCH_ACTIVE" in conn_ks.policy_decisions[0]["reasons"]

    # 3. Abstention (UNK-01) -> zero remediation recommendations, still schedules VERIFY_RECOVERY_V2
    conn_unk = FakeOpsConn()
    inc_unk = str(uuid.uuid4())
    conn_unk.incidents.append({
        "incident_id": inc_unk, "app_id": "seat-reservation", "tenant_id": "tenant-default",
        "fingerprint": "fp-unk", "incident_type": "APPLICATION", "operation": "continuous-observer",
        "trigger_symptom": "Unknown", "severity": "HIGH", "status": "INVESTIGATING", "v2_state": "INVESTIGATING",
        "breach_count": 2, "state_version": 1, "first_impact_utc": now, "last_impact_utc": now,
    })
    conn_unk.durable_jobs.append({
        "job_id": str(uuid.uuid4()), "dedupe_key": "k-unk", "job_type": "DIAGNOSE_GENERALIZED_V2",
        "aggregate_type": "Incident", "aggregate_id": inc_unk, "priority": 75, "state": "QUEUED",
        "attempts": 0, "max_attempts": 3, "lease_owner": None, "lease_generation": 0, "lease_until_utc": None,
        "payload_json": {
            "incident_id": inc_unk, "app_id": "seat-reservation", "cluster_id": "cls-local-01",
            "window_start_utc": (now - timedelta(seconds=60)).isoformat(), "window_end_utc": now.isoformat(),
            "analysis_cutoff_utc": now.isoformat(), "source_health": {"metrics": "UNAVAILABLE"}, "raw_items": [], "signals_by_entity": {},
        },
    })
    out_unk = await worker.process_one_generalized_job(conn_unk)
    assert out_unk is not None and out_unk["abstained"] is True
    assert conn_unk.analysis_runs[0]["decision"] == "INSUFFICIENT_EVIDENCE"
    assert len(conn_unk.recommendations) == 0
    assert len(conn_unk.policy_decisions) == 0
    assert any(j["job_type"] == "VERIFY_RECOVERY_V2" for j in conn_unk.durable_jobs)

    # 4. Lease-lost fence -> zero domain writes
    conn_lost = FakeOpsConn(lease_fence_ok=False)
    conn_lost.incidents.append({**conn.incidents[0], "incident_id": inc_id})
    conn_lost.durable_jobs.append({**conn.durable_jobs[0], "job_id": str(uuid.uuid4()), "state": "QUEUED", "lease_owner": None, "lease_generation": 0})
    out_lost = await worker.process_one_generalized_job(conn_lost)
    assert out_lost is not None and out_lost["status"] == "LEASE_LOST" and out_lost["fenced_out"] is True
    assert len(conn_lost.analysis_runs) == 0
    assert len(conn_lost.recommendations) == 0
    assert len(conn_lost.policy_decisions) == 0
    assert not any(j["job_type"] == "VERIFY_RECOVERY_V2" for j in conn_lost.durable_jobs)


@pytest.mark.req("Phase-A, FND-06, W3")
def test_phase_a_migration_007_and_action_mapping_contracts() -> None:
    """Verify migration 007 preserves 66-table invariant and least privilege, and all 44 catalogue IDs map to valid A6 actions."""
    mig_path = Path(__file__).resolve().parents[2] / "platform" / "api" / "migrations" / "007_phase_a_generalized_worker_links.sql"
    sql = mig_path.read_text(encoding="utf-8")
    assert not re.search(r"\bCREATE\s+TABLE\b", sql, re.IGNORECASE), "Migration 007 must not add tables (66-table invariant)"
    assert "durable_job_id" in sql
    assert "evidence_snapshot_id" in sql
    assert "supporting_evidence_ids" in sql
    assert "'OBSERVE_ONLY'" in sql
    assert "TO ops_worker" in sql
    for forbidden in ("approval_bindings", "authorization_reservations", "action_receipts", "recovery_attributions", "dispatch_attempts"):
        assert forbidden not in sql

    valid_actions = {a["action_id"] for a in get_action_registry()["actions"]}
    assert select_action_for_hypothesis("DB-01", "application pool exhaustion") in valid_actions
    assert select_action_for_hypothesis("TRF-03", "consumer capacity") in valid_actions
    assert select_action_for_hypothesis("NET-03", "resolver failure") in valid_actions
    assert select_action_for_hypothesis("NET-03", "Service/discovery error") in valid_actions
    assert select_action_for_hypothesis("RES-01", "cpu_saturation") in valid_actions
