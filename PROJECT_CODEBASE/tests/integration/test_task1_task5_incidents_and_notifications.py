"""Task 1 & Task 5 verification: per-mechanism incident correlation, evidence-shift reanalysis & tenant notifications."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
import threading
import time
from typing import Any
import uuid

import asyncpg
import pytest

from shared.notifications import dispatch_pending_deliveries, enqueue_incident_notification, validate_webhook_target_url
from worker import observer_loop
from worker.observer_loop import _CONSECUTIVE_BREACHES, observe_registered_applications_once


class _StatefulFakeConn:
    """In-memory asyncpg-compatible connection supporting Task 1 incident/snapshot/reanalysis state transitions."""

    def __init__(self) -> None:
        self.applications = [{"application_id": "order-processor", "namespace": "app-workload", "cluster_id": "cls-local-01", "is_active": True}]
        self.services = [{"service_id": uuid.uuid4(), "app_id": "order-processor", "logical_name": "order-processor", "component_type": "worker", "k8s_uid": None, "replicas_ready": 1}]
        self.topology_edges: list[dict[str, Any]] = []
        self.incidents: list[dict[str, Any]] = []
        self.evidence_snapshots: list[dict[str, Any]] = []
        self.recommendations: list[dict[str, Any]] = []
        self.remediation_actions: list[dict[str, Any]] = []
        self.durable_jobs: list[dict[str, Any]] = []
        self.timeline: list[dict[str, Any]] = []
        self.outbox_events: list[dict[str, Any]] = []

    class _Tx:
        async def __aenter__(self):
            return self

        async def __aexit__(self, exc_type, exc, tb):
            return False

    def transaction(self):
        return self._Tx()

    async def fetch(self, sql: str, *args: Any) -> list[dict[str, Any]]:
        s = " ".join(sql.split())
        if "FROM applications a" in s:
            return list(self.applications)
        if "FROM services WHERE app_id = $1" in s:
            return [x for x in self.services if x["app_id"] == args[0]]
        if "FROM topology_edges WHERE app_id = $1" in s:
            return [x for x in self.topology_edges if x["app_id"] == args[0]]
        return []

    async def fetchrow(self, sql: str, *args: Any) -> dict[str, Any] | None:
        s = " ".join(sql.split())
        if "FROM incidents WHERE app_id = $1 AND fingerprint = $2" in s:
            app_id, fp = args[0], args[1]
            for inc in reversed(self.incidents):
                if inc["app_id"] == app_id and inc["fingerprint"] == fp and inc["status"] not in ("RESOLVED_VERIFIED", "RESOLVED_MANUAL", "CLOSED"):
                    return dict(inc)
            return None
        if "FROM evidence_snapshots WHERE incident_id = $1" in s:
            iid = str(args[0])
            for snap in reversed(self.evidence_snapshots):
                if str(snap["incident_id"]) == iid:
                    return snap
            return None
        if "INSERT INTO durable_jobs" in s:
            dedupe, jtype, agg_type, agg_id, payload_json, prio, max_att = args
            if any(j["dedupe_key"] == dedupe for j in self.durable_jobs):
                return None
            jid = str(uuid.uuid4())
            self.durable_jobs.append({
                "job_id": jid, "dedupe_key": dedupe, "job_type": jtype, "aggregate_type": agg_type,
                "aggregate_id": agg_id, "payload_json": json.loads(payload_json), "priority": prio, "max_attempts": max_att,
            })
            return {"job_id": jid}
        if "SELECT job_id FROM durable_jobs WHERE dedupe_key = $1" in s:
            for j in self.durable_jobs:
                if j["dedupe_key"] == args[0]:
                    return {"job_id": j["job_id"]}
        return None

    async def fetchval(self, sql: str, *args: Any) -> Any:
        s = " ".join(sql.split())
        if "SELECT EXISTS(SELECT 1 FROM incidents" in s:
            app_id, fp = args[0], args[1]
            return any(i["app_id"] == app_id and i["fingerprint"] == fp and i["status"] not in ("RESOLVED_VERIFIED", "RESOLVED_MANUAL", "CLOSED") for i in self.incidents)
        if "FROM remediation_actions" in s and "SELECT EXISTS(" in s:
            iid, cutoff = str(args[0]), args[1]
            return any(
                str(a["incident_id"]) == iid
                and (
                    a["state"] in ("AUTHORIZED", "CLAIMED", "SUBMITTED", "OBSERVED", "VERIFIED_RECOVERY")
                    or (a["state"] == "PROPOSED_AWAITING_APPROVAL" and a["expires_at_utc"] > cutoff)
                )
                for a in self.remediation_actions
            )
        if "INSERT INTO incidents (" in s:
            inc_id, app_id, fp, symptom = args[0], args[1], args[2], args[3]
            first_ts = args[4]
            last_ts = args[5] if len(args) > 5 else args[4]
            if any(i["app_id"] == app_id and i["fingerprint"] == fp and i["status"] not in ("RESOLVED_VERIFIED", "RESOLVED_MANUAL", "CLOSED") for i in self.incidents):
                return None
            self.incidents.append({
                "incident_id": inc_id, "app_id": app_id, "fingerprint": fp, "trigger_symptom": symptom,
                "status": "INVESTIGATING", "v2_state": "INVESTIGATING", "breach_count": 1,
                "first_impact_utc": first_ts, "last_impact_utc": last_ts, "state_version": 1,
            })
            return inc_id
        if "INSERT INTO outbox_events" in s:
            return None
        return None

    async def execute(self, sql: str, *args: Any) -> str:
        s = " ".join(sql.split())
        if "UPDATE incidents SET breach_count = breach_count + 1" in s:
            app_id, fp, ts = args
            for inc in self.incidents:
                if inc["app_id"] == app_id and inc["fingerprint"] == fp and inc["last_impact_utc"] < ts:
                    inc["breach_count"] += 1
                    inc["last_impact_utc"] = ts
            return "UPDATE 1"
        if "INSERT INTO evidence_snapshots" in s:
            snap_id, inc_id, cutoff, w_s, w_e, sha, r_cls, health_json, items_json = args
            self.evidence_snapshots.append({
                "snapshot_id": snap_id, "incident_id": inc_id, "analysis_cutoff_utc": cutoff,
                "window_start_utc": w_s, "window_end_utc": w_e, "manifest_sha256": sha,
                "replay_class": r_cls, "source_health_json": health_json, "evidence_items_json": items_json,
            })
            return "INSERT 0 1"
        if "UPDATE recommendations SET status = 'SUPERSEDED'" in s:
            iid = args[0]
            for rec in self.recommendations:
                if rec["incident_id"] == iid and rec["status"] in ("PROPOSED", "POLICY_PENDING", "ELIGIBLE"):
                    rec["status"] = "SUPERSEDED"
                    rec["version"] += 1
            return "UPDATE 1"
        if "UPDATE incidents SET v2_state = 'INVESTIGATING'" in s:
            iid = args[0]
            for inc in self.incidents:
                if inc["incident_id"] == iid and inc["status"] in ("ACTION_PENDING", "ESCALATED", "OPEN"):
                    inc["status"] = "INVESTIGATING"
                    inc["v2_state"] = "INVESTIGATING"
                    inc["state_version"] += 1
            return "UPDATE 1"
        if "INSERT INTO incident_timeline" in s:
            self.timeline.append({"incident_id": args[0], "payload": args[1]})
        return "OK"


@pytest.mark.asyncio
@pytest.mark.req("FR-008, FR-009, FR-035")
async def test_task1_concurrent_distinct_mechanisms_and_evidence_shift_reanalysis() -> None:
    _CONSECUTIVE_BREACHES.clear()
    conn = _StatefulFakeConn()
    t0 = datetime(2026, 12, 16, 12, 0, 0, tzinfo=timezone.utc)

    # 1. Open TRF-03 queue backpressure incident across 2 windows
    queue_fault = {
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
    await observe_registered_applications_once(conn, now_utc=t0, telemetry_override=queue_fault)
    res_q = await observe_registered_applications_once(conn, now_utc=t0 + timedelta(seconds=60), telemetry_override=queue_fault)
    assert res_q["incidents_opened"] == 1
    assert len(conn.incidents) == 1
    q_inc = conn.incidents[0]
    q_inc["status"] = "ACTION_PENDING"
    conn.recommendations.append({"incident_id": q_inc["incident_id"], "status": "ELIGIBLE", "version": 1})

    # 2. While TRF-03 stays open, concurrent NET-03 DNS fault arrives on the SAME app -> MUST open 2nd distinct incident!
    t2 = t0 + timedelta(seconds=120)
    t3 = t0 + timedelta(seconds=180)
    for ts in (t2, t3):
        both_faults = {
            "order-processor": {
                "signals_by_entity": {
                    "order-processor": {
                        "sli_degraded": 1.0, "queue_age_z": 4.2, "consumer_rate_drop": 1.0,
                        "dns_errors": 2.0, "dns_lookup_error": 1.0, "server_exception_count": 4.0,
                    }
                },
                "raw_items": [
                    {"entity_uid": "order-processor", "source": "prometheus", "signal_type": "metric", "measure": "sli_degraded", "unit": "flag", "value": 1.0, "event_time_utc": ts, "observed_time_utc": ts, "ingested_time_utc": ts},
                    {"entity_uid": "order-processor", "source": "prometheus", "signal_type": "metric", "measure": "queue_age_z", "unit": "zscore", "value": 4.2, "event_time_utc": ts, "observed_time_utc": ts, "ingested_time_utc": ts},
                    {"entity_uid": "order-processor", "source": "prometheus", "signal_type": "metric", "measure": "consumer_rate_drop", "unit": "ratio", "value": 1.0, "event_time_utc": ts, "observed_time_utc": ts, "ingested_time_utc": ts},
                    {"entity_uid": "order-processor", "source": "prometheus", "signal_type": "metric", "measure": "dns_lookup_error", "unit": "flag", "value": 1.0, "event_time_utc": ts, "observed_time_utc": ts, "ingested_time_utc": ts},
                    {"entity_uid": "order-processor", "source": "loki", "signal_type": "log", "measure": "server_exception_count", "unit": "count", "value": 4.0, "event_time_utc": ts, "observed_time_utc": ts, "ingested_time_utc": ts},
                ],
                "source_health": {"metrics": "AVAILABLE", "logs": "AVAILABLE", "traces": "AVAILABLE"},
                "offered_rps": 20.0,
                "baseline_rps": 20.0,
            }
        }
        r = await observe_registered_applications_once(conn, now_utc=ts, telemetry_override=both_faults)

    assert len(conn.incidents) == 2
    assert conn.incidents[0]["fingerprint"] != conn.incidents[1]["fingerprint"]
    # Evidence shift on TRF-03 (new server_exception_count arrived from loki) superseded its stale ELIGIBLE recommendation & re-enqueued RCA!
    assert conn.recommendations[0]["status"] == "SUPERSEDED"
    assert q_inc["status"] == "INVESTIGATING"
    assert any(j["dedupe_key"].startswith(f"reanalyze-v2:{q_inc['incident_id']}:") for j in conn.durable_jobs)
    assert any(j["payload_json"]["signals_by_entity"]["order-processor"].get("dns_lookup_error") == 1.0 for j in conn.durable_jobs if j["aggregate_id"] == str(conn.incidents[1]["incident_id"]))


@pytest.mark.asyncio
@pytest.mark.req("FR-036, FR-037")
async def test_task5_ssrf_and_live_http_receiver_retry_and_outcome_unknown() -> None:
    with pytest.raises(ValueError, match="SSRF"):
        validate_webhook_target_url("http://169.254.169.254/latest/meta-data/")

    received: list[dict[str, Any]] = []
    attempt_counter = {"503": 0}

    class _Handler(BaseHTTPRequestHandler):
        def log_message(self, fmt: str, *args: Any) -> None:
            return

        def do_POST(self) -> None:
            n = int(self.headers.get("Content-Length") or "0")
            body = json.loads(self.rfile.read(n).decode("utf-8")) if n else {}
            received.append({"path": self.path, "key": self.headers.get("Idempotency-Key"), "body": body})
            if self.path == "/ok":
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b'{"ack":true}')
            elif self.path == "/fail":
                attempt_counter["503"] += 1
                self.send_response(503)
                self.end_headers()
                self.wfile.write(b"unavailable")
            elif self.path == "/timeout":
                time.sleep(3.5)
                try:
                    self.send_response(200)
                    self.end_headers()
                except OSError:
                    pass

    srv = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    port = srv.server_port
    thr = threading.Thread(target=srv.serve_forever, daemon=True)
    thr.start()
    try:
        deliveries = [
            {"delivery_id": 1, "event_id": 10, "incident_id": 100, "attempts": 0, "status": "QUEUED", "channel_id": "ch-ok", "target_ref": f"http://127.0.0.1:{port}/ok", "channel_type": "WEBHOOK", "enabled": True, "event_type": "INCIDENT_DETECTED", "payload_json": {"app": "a"}},
            {"delivery_id": 2, "event_id": 11, "incident_id": 100, "attempts": 2, "status": "RETRY_PENDING", "channel_id": "ch-fail", "target_ref": f"http://127.0.0.1:{port}/fail", "channel_type": "WEBHOOK", "enabled": True, "event_type": "INCIDENT_DETECTED", "payload_json": {"app": "a"}},
            {"delivery_id": 3, "event_id": 12, "incident_id": 100, "attempts": 2, "status": "RETRY_PENDING", "channel_id": "ch-to", "target_ref": f"http://127.0.0.1:{port}/timeout", "channel_type": "WEBHOOK", "enabled": True, "event_type": "INCIDENT_DETECTED", "payload_json": {"app": "a"}},
        ]
        events = {10: {"status": "PENDING"}, 11: {"status": "PENDING"}, 12: {"status": "PENDING"}}

        class _DispatchDB:
            async def fetch(self, sql: str, *args: Any):
                claimed = []
                for d in deliveries:
                    if d["status"] in ("QUEUED", "RETRY_PENDING"):
                        d["status"] = "IN_FLIGHT"
                        d["attempts"] += 1
                        claimed.append(dict(d))
                return claimed

            async def execute(self, sql: str, *args: Any):
                s = " ".join(sql.split())
                if "UPDATE notification_deliveries" in s:
                    did, st = args[0], args[1]
                    for d in deliveries:
                        if d["delivery_id"] == did and d["status"] == "IN_FLIGHT":
                            d["status"] = st
                            d["error_class"] = args[2] if len(args) > 2 else d.get("error_class")
                elif "UPDATE outbox_events" in s:
                    ev_id, st = args[0], args[1]
                    events[ev_id]["status"] = st

            async def fetchval(self, sql: str, *args: Any):
                ev_id = args[0]
                if "IN ('QUEUED', 'IN_FLIGHT', 'RETRY_PENDING')" in sql:
                    return sum(1 for d in deliveries if d["event_id"] == ev_id and d["status"] in ("QUEUED", "IN_FLIGHT", "RETRY_PENDING"))
                return sum(1 for d in deliveries if d["event_id"] == ev_id and d["status"] in ("FAILED", "OUTCOME_UNKNOWN", "DEAD_LETTER"))

        out = await dispatch_pending_deliveries(_DispatchDB(), max_attempts=3)
        by_id = {x["delivery_id"]: x for x in out}
        assert by_id["1"]["status"] == "SENT"
        assert by_id["2"]["status"] == "DEAD_LETTER"
        assert by_id["3"]["status"] == "OUTCOME_UNKNOWN"
        assert events[10]["status"] == "DISPATCHED"
        assert events[11]["status"] == "FAILED"
        assert events[12]["status"] == "FAILED"
        assert len(received) >= 3
        assert received[0]["key"] == "delivery-1-event-10"
    finally:
        srv.shutdown()
        srv.server_close()


@pytest.mark.asyncio
@pytest.mark.req("FR-008, FR-009, FR-035, FR-036, FR-037")
async def test_task1_task5_live_postgres_e2e_grants_dedupe_and_approval_revocation() -> None:
    admin_dsn = os.getenv("OPS_DB_ADMIN_URL")
    worker_dsn = os.getenv("OPS_DB_WORKER_URL")
    if not admin_dsn or not worker_dsn:
        pytest.skip("Requires OPS_DB_ADMIN_URL and OPS_DB_WORKER_URL")

    admin_conn = await asyncpg.connect(admin_dsn)
    worker_conn = await asyncpg.connect(worker_dsn)
    try:
        mig_sql = open("platform/api/migrations/009_notification_uniqueness_and_worker_grants.sql", encoding="utf-8").read()
        await admin_conn.execute(mig_sql)

        # Verify ops_worker CANNOT write approval_bindings directly (least privilege preserved)
        with pytest.raises(asyncpg.InsufficientPrivilegeError):
            await worker_conn.execute("UPDATE approval_bindings SET status = 'REVOKED' WHERE FALSE")

        # Tenant isolation + duplicate suppression + live receiver
        tenant_b = "tenant-task5-b"
        await admin_conn.execute("INSERT INTO tenants (tenant_id, slug, status) VALUES ($1, $1, 'ACTIVE') ON CONFLICT DO NOTHING", tenant_b)
        inc_id = await admin_conn.fetchval(
            """
            INSERT INTO incidents (app_id, fingerprint, incident_type, operation, trigger_symptom, severity, status, v2_state, first_impact_utc, last_impact_utc)
            VALUES ('seat-reservation', $1, 'APPLICATION', 'test', 'symptom', 'HIGH', 'ACTION_PENDING', 'CAUSE_PROBABLE', NOW(), NOW())
            RETURNING incident_id
            """,
            f"test-t15-{uuid.uuid4()}",
        )
        # Verify Task 1 evidence-shift recommendation superseding revokes stale APPROVED approval_bindings cleanly!
        d_job_id = await admin_conn.fetchval(
            "INSERT INTO durable_jobs (dedupe_key, job_type, aggregate_type, aggregate_id, payload_json, state) VALUES ($1, 'DIAGNOSE_GENERALIZED_V2', 'Incident', $2, '{}'::jsonb, 'SUCCEEDED') RETURNING job_id",
            f"t1-job-{uuid.uuid4().hex[:8]}", str(inc_id),
        )
        ana_id = await admin_conn.fetchval(
            """
            INSERT INTO analysis_runs (incident_id, durable_job_id, model_version_id, decision, affected_component, originating_component, failure_mechanism, probable_cause, context_digest, bundle_s3_uri, bundle_export_state, coverage_summary, duration_ms, analysis_cutoff_utc)
            VALUES ($1, $2, 'generalized_rules_v2', 'DIAGNOSED', 'reservation-service', 'reservation-service', 'DB-01', 'pool exhaustion', repeat('0', 64), 'pg://test', 'EXPORTED', '{}'::jsonb, 12, NOW())
            RETURNING analysis_id
            """,
            inc_id, d_job_id,
        )
        rec_id = await admin_conn.fetchval(
            """
            INSERT INTO recommendations (incident_id, analysis_id, action_id, contract_version, proposed_diff_json, risks, status)
            VALUES ($1, $2, 'A6-ACT-001', 'v2.0', '{"replicas":2}'::jsonb, 'test', 'ELIGIBLE')
            RETURNING recommendation_id
            """,
            inc_id, ana_id,
        )
        appr_id = await admin_conn.fetchval(
            """
            INSERT INTO approval_bindings (incident_id, recommendation_id, action_id, contract_hash, normalized_param_hash, target_uid, policy_generation, actor, status, expires_at_utc)
            VALUES ($1, $2, 'A6-ACT-001', repeat('a', 64), repeat('b', 64), 'reservation-service', 1, 'op1', 'APPROVED', NOW() + INTERVAL '1 hour')
            RETURNING approval_id
            """,
            inc_id, rec_id,
        )
        await worker_conn.execute(
            "UPDATE recommendations SET status = 'SUPERSEDED', version = version + 1 WHERE recommendation_id = $1",
            rec_id,
        )
        appr_status = await admin_conn.fetchval("SELECT status FROM approval_bindings WHERE approval_id = $1", appr_id)
        assert appr_status == "REVOKED"
        received: list[dict[str, Any]] = []

        class _OkHandler(BaseHTTPRequestHandler):
            def log_message(self, fmt: str, *args: Any) -> None:
                return

            def do_POST(self) -> None:
                n = int(self.headers.get("Content-Length") or "0")
                received.append(json.loads(self.rfile.read(n).decode("utf-8")))
                self.send_response(200)
                self.end_headers()

        srv = ThreadingHTTPServer(("127.0.0.1", 0), _OkHandler)
        thr = threading.Thread(target=srv.serve_forever, daemon=True)
        thr.start()
        try:
            ch_default = f"ch-def-{uuid.uuid4().hex[:8]}"
            ch_other = f"ch-oth-{uuid.uuid4().hex[:8]}"
            await admin_conn.execute(
                "INSERT INTO notification_channels (channel_id, tenant_id, channel_type, target_ref, enabled) VALUES ($1, 'tenant-default', 'WEBHOOK', $2, TRUE), ($3, $4, 'WEBHOOK', $2, TRUE)",
                ch_default, f"http://127.0.0.1:{srv.server_port}/hook", ch_other, tenant_b,
            )
            dk = f"dedupe-task5-{uuid.uuid4().hex[:8]}"
            ev1, q1 = await enqueue_incident_notification(
                worker_conn, incident_id=inc_id, app_id="seat-reservation",
                event_type="INCIDENT_DETECTED", payload={"hello": "world"}, dedupe_key=dk,
            )
            ev2, q2 = await enqueue_incident_notification(
                worker_conn, incident_id=inc_id, app_id="seat-reservation",
                event_type="INCIDENT_DETECTED", payload={"hello": "world"}, dedupe_key=dk,
            )
            assert ev1 is not None and q1 >= 1
            assert ev2 is None and q2 == 0
            # Ensure ONLY tenant-default received a delivery, NEVER tenant_b!
            cnt_other = await admin_conn.fetchval(
                "SELECT COUNT(*) FROM notification_deliveries WHERE event_id = $1::uuid AND channel_id = $2",
                ev1, ch_other,
            )
            assert int(cnt_other) == 0

            res = await dispatch_pending_deliveries(worker_conn)
            assert any(r["status"] == "SENT" for r in res)
            assert any(p.get("event_id") == ev1 for p in received)
        finally:
            srv.shutdown()
            srv.server_close()
    finally:
        await worker_conn.close()
        await admin_conn.close()


@pytest.mark.asyncio
@pytest.mark.req("R2, R4, FR-15, FR-16, BR-14, BR-16")
async def test_m3_notifications_inbox_first_impact_filters_refresh_and_approval_bindings() -> None:
    """Verify observer first_impact_utc, /notifications/inbox, /incidents filter aliases, refresh superseding, and approval_bindings."""
    from fastapi.testclient import TestClient

    from api.deps import get_db
    from api.main import create_app
    from shared.config import get_settings
    from shared.models import sha256_hex
    from shared.security import create_access_token

    # 1. observer_loop must set first_impact_utc <= window_start (< window_end)
    _CONSECUTIVE_BREACHES.clear()
    obs_conn = _StatefulFakeConn()
    t0 = datetime(2026, 12, 20, 8, 0, 0, tzinfo=timezone.utc)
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
    await observe_registered_applications_once(obs_conn, now_utc=t0, telemetry_override=fault)
    t1 = t0 + timedelta(seconds=60)
    res_open = await observe_registered_applications_once(obs_conn, now_utc=t1, telemetry_override=fault)
    assert res_open["incidents_opened"] == 1
    opened_inc = obs_conn.incidents[0]
    assert opened_inc["first_impact_utc"] <= t0
    assert opened_inc["last_impact_utc"] == t1
    assert opened_inc["first_impact_utc"] < opened_inc["last_impact_utc"]

    # 2. API tests with stub DB tracking approval_bindings, recommendations, actions, and SQL filter clauses
    get_settings.cache_clear()
    settings = get_settings()
    users: dict[str, dict[str, Any]] = {}
    hdrs: dict[str, dict[str, str]] = {}
    for role in ("VIEWER", "OPERATOR", "ADMIN"):
        uid = str(uuid.uuid4())
        users[uid] = {"user_id": uid, "username": f"{role.lower()}-m3", "role": role, "is_active": True, "tokens_valid_after_utc": None}
        tok = create_access_token(user_id=uid, username=f"{role.lower()}-m3", role=role, secret=settings.jwt_secret)
        hdrs[role] = {"Authorization": f"Bearer {tok}"}

    now = datetime.now(timezone.utc)
    inc_id = uuid.uuid4()
    ana_id = uuid.uuid4()
    pol_id = uuid.uuid4()
    act_id = uuid.uuid4()
    act_reject_id = uuid.uuid4()
    digest = sha256_hex({"pool_profile_id": "reservation-pool-good-v1"})

    class _Tx:
        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            return False

    class _Conn:
        def __init__(self, db):
            self.db = db

        def transaction(self):
            return _Tx()

        async def fetchrow(self, q, *a):
            return await self.db.fetchrow(q, *a)

        async def fetchval(self, q, *a):
            return await self.db.fetchval(q, *a)

        async def fetch(self, q, *a):
            return await self.db.fetch(q, *a)

        async def execute(self, q, *a):
            return await self.db.execute(q, *a)

    class _PoolCtx:
        def __init__(self, db):
            self.db = db

        async def __aenter__(self):
            return _Conn(self.db)

        async def __aexit__(self, *args):
            return False

    class _M3ApiDB:
        def __init__(self) -> None:
            self.incidents = {
                str(inc_id): {
                    "incident_id": inc_id,
                    "app_id": "seat-reservation",
                    "severity": "HIGH",
                    "trigger_symptom": "Continuous SLI breach detected on seat-reservation [reservation-service:db_pool] (p95 950ms)",
                    "status": "ACTION_PENDING",
                    "v2_state": "CAUSE_PROBABLE",
                    "breach_count": 3,
                    "first_impact_utc": now - timedelta(seconds=90),
                    "last_impact_utc": now - timedelta(seconds=10),
                    "created_at_utc": now - timedelta(seconds=30),
                }
            }
            self.actions: dict[str, dict[str, Any]] = {
                str(act_id): {
                    "action_id": act_id,
                    "incident_id": inc_id,
                    "analysis_id": ana_id,
                    "policy_id": pol_id,
                    "action_type": "RESTORE_POOL_PROFILE",
                    "target_namespace": "app-workload",
                    "target_workload": "reservation-service",
                    "expected_k8s_uid": "uid-res-m3",
                    "expected_resource_version": "77",
                    "proposed_change_json": {"pool_profile_id": "reservation-pool-good-v1", "pool_size": 10},
                    "action_digest": digest,
                    "state": "PROPOSED_AWAITING_APPROVAL",
                    "expires_at_utc": now + timedelta(minutes=15),
                    "updated_at_utc": now - timedelta(seconds=20),
                },
                str(act_reject_id): {
                    "action_id": act_reject_id,
                    "incident_id": inc_id,
                    "analysis_id": ana_id,
                    "policy_id": pol_id,
                    "action_type": "RESTORE_POOL_PROFILE",
                    "target_namespace": "app-workload",
                    "target_workload": "reservation-service",
                    "expected_k8s_uid": "uid-res-m3",
                    "expected_resource_version": "77",
                    "proposed_change_json": {"pool_profile_id": "reservation-pool-good-v1", "pool_size": 10},
                    "action_digest": digest,
                    "state": "PROPOSED_AWAITING_APPROVAL",
                    "expires_at_utc": now + timedelta(minutes=15),
                    "updated_at_utc": now - timedelta(seconds=20),
                },
            }
            self.recommendations: list[dict[str, Any]] = []
            self.approval_bindings: list[dict[str, Any]] = [
                {
                    "approval_id": uuid.uuid4(),
                    "incident_id": inc_id,
                    "recommendation_id": uuid.uuid4(),
                    "action_id": "A6-ACT-009",
                    "status": "PENDING",
                    "actor": "system",
                    "version": 1,
                }
            ]
            self.idempotency: dict[tuple[str, str], dict[str, Any]] = {}
            self.queries: list[str] = []

        def connection(self):
            return _PoolCtx(self)

        async def fetchval(self, query: str, *args: Any) -> Any:
            self.queries.append(query)
            q = " ".join(query.lower().split())
            if "select least(ar.analysis_cutoff_utc" in q:
                return now - timedelta(seconds=15)
            if "select automation_paused from system_controls" in q:
                return False
            if "from policy_generations" in q:
                if "exists(" in q:
                    return False
                return 3
            if "select schema_hash from action_contract_versions" in q:
                return "c" * 64
            if "from applications where application_id" in q:
                return True
            if "from evidence_snapshots" in q or "from analysis_runs" in q:
                return True
            return None

        async def fetchrow(self, query: str, *args: Any) -> dict[str, Any] | None:
            self.queries.append(query)
            q = " ".join(query.lower().split())
            if "from users where user_id" in q:
                return users.get(str(args[0]))
            if "from api_idempotency_keys" in q and len(args) >= 2:
                return self.idempotency.get((str(args[0]), str(args[1])))
            if "from remediation_actions where action_id" in q:
                return self.actions.get(str(args[0]))
            if "from remediation_policies where policy_id" in q:
                return {"is_active": True, "expires_at_utc": now + timedelta(minutes=30), "allowed_targets": ["reservation-service"], "allowed_actions": ["RESTORE_POOL_PROFILE"]}
            if "from recommendations where incident_id" in q:
                return self.recommendations[-1] if self.recommendations else None
            if "update remediation_actions set state = 'authorized'" in q:
                act = self.actions[str(args[1])]
                act["state"] = "AUTHORIZED"
                act["approved_by"] = args[0]
                act["approved_at_utc"] = now
                return act
            if "update remediation_actions set state = 'rejected_by_policy'" in q:
                act = self.actions[str(args[1])]
                act["state"] = "REJECTED_BY_POLICY"
                act["approved_by"] = args[0]
                act["approved_at_utc"] = now
                return act
            if "select incident_id, app_id, status from incidents" in q:
                return self.incidents.get(str(args[0]))
            if "from durable_jobs where dedupe_key" in q:
                return None
            if "insert into durable_jobs" in q:
                return {"job_id": uuid.uuid4(), "state": "PENDING"}
            if "as total," in q and "from incidents i" in q:
                return {"total": 1, "active": 1, "newly_detected": 1, "under_investigation": 0, "awaiting_action": 1, "verifying_recovery": 0, "resolved": 0, "total_breaches": 3}
            return None

        async def fetch(self, query: str, *args: Any) -> list[dict[str, Any]]:
            self.queries.append(query)
            q = " ".join(query.lower().split())
            if "from incidents i" in q and "i.status not in ('closed', 'resolved_manual', 'resolved_verified')" in q and "left join lateral" in q:
                return [
                    {
                        **self.incidents[str(inc_id)],
                        "affected_service": None,
                        "originating_component": None,
                        "failure_mechanism": None,
                        "analysis_completed_at_utc": None,
                        "entity_name": None,
                    }
                ]
            if "from incidents i" in q and "left join lateral" in q:
                return [
                    {
                        **self.incidents[str(inc_id)],
                        "latest_analysis_id": ana_id,
                        "latest_decision": "DIAGNOSED",
                        "failure_mechanism": "DB-01",
                        "affected_service": "reservation-service",
                        "originating_component": "reservation-service",
                        "probable_cause": "DB-01 pool exhaustion",
                        "latest_analysis_at_utc": now,
                        "latest_action_id": "A6-ACT-009",
                        "latest_recommendation_status": "POLICY_PENDING",
                        "latest_verification_verdict": None,
                        "latest_verification_attribution": None,
                        "latest_verification_safe_to_close": None,
                        "latest_verification_at_utc": None,
                        "verification_in_progress": False,
                    }
                ]
            return []

        async def execute(self, query: str, *args: Any) -> str:
            self.queries.append(query)
            q = " ".join(query.lower().split())
            if "insert into recommendations" in q:
                self.recommendations.append(
                    {
                        "recommendation_id": args[0],
                        "incident_id": args[1],
                        "analysis_id": args[2],
                        "action_id": args[3],
                        "status": "ELIGIBLE",
                    }
                )
            elif "insert into approval_bindings" in q:
                self.approval_bindings.append(
                    {
                        "approval_id": args[0],
                        "incident_id": args[1],
                        "recommendation_id": args[2],
                        "action_id": args[3],
                        "contract_hash": args[4],
                        "normalized_param_hash": args[5],
                        "target_uid": args[6],
                        "policy_generation": args[7],
                        "actor": args[8],
                        "status": "APPROVED",
                        "expires_at_utc": args[9],
                    }
                )
            elif "update approval_bindings set status = 'rejected'" in q:
                for b in self.approval_bindings:
                    if b["incident_id"] == args[0] and b["status"] == "PENDING":
                        b["status"] = "REJECTED"
                        b["actor"] = args[1]
            elif "update remediation_actions set state = 'superseded'" in q:
                for a in self.actions.values():
                    if a["incident_id"] == args[0] and a["state"] == "PROPOSED_AWAITING_APPROVAL":
                        a["state"] = "SUPERSEDED"
            elif "insert into api_idempotency_keys" in q:
                self.idempotency[(str(args[0]), str(args[1]))] = {"request_hash": args[2], "status_code": args[3], "response_json": args[4]}
            return "OK"

    db = _M3ApiDB()
    app = create_app()
    app.dependency_overrides[get_db] = lambda: db
    client = TestClient(app, raise_server_exceptions=False)

    # 2a. GET /api/v1/notifications/inbox
    assert client.get("/api/v1/notifications/inbox").status_code == 401
    r_inbox = client.get("/api/v1/notifications/inbox", headers=hdrs["VIEWER"])
    assert r_inbox.status_code == 200
    inbox_items = r_inbox.json()["items"]
    assert len(inbox_items) == 1
    assert inbox_items[0]["affected_service"] == "reservation-service"
    assert inbox_items[0]["detection_to_record_ms"] == 60000
    assert inbox_items[0]["breach_count"] == 3

    # 2b. GET /api/v1/incidents filter aliases
    for qs, expected_sql in (
        ("status=open&app_id=seat-reservation&severity=high", "i.status NOT IN ('RESOLVED_VERIFIED', 'RESOLVED_MANUAL', 'CLOSED')"),
        ("status=awaiting_approval", "i.status IN ('ACTION_PENDING', 'ESCALATED')"),
        ("status=verifying", "i.status = 'VERIFYING'"),
        ("status=resolved", "i.status IN ('RESOLVED_VERIFIED', 'RESOLVED_MANUAL', 'CLOSED')"),
    ):
        db.queries.clear()
        r_f = client.get(f"/api/v1/incidents?{qs}", headers=hdrs["VIEWER"])
        assert r_f.status_code == 200
        assert any(expected_sql in q for q in db.queries)

    # 2c. 409 PROPOSAL_CHANGED on expected_analysis_id / expected_updated_at_utc drift
    base_approve = {
        "decision": "APPROVE",
        "action_digest": digest,
        "expected_resource_version": "77",
        "expected_analysis_id": str(ana_id),
        "expected_updated_at_utc": db.actions[str(act_id)]["updated_at_utc"].isoformat(),
        "reason": "Verified pool exhaustion in lab",
    }
    r_drift_ana = client.post(
        f"/api/v1/actions/{act_id}/approval",
        headers={**hdrs["ADMIN"], "Idempotency-Key": "m3-drift-ana"},
        json={**base_approve, "expected_analysis_id": str(uuid.uuid4())},
    )
    assert r_drift_ana.status_code == 409
    assert r_drift_ana.json()["error"]["code"] == "PROPOSAL_CHANGED"
    assert r_drift_ana.json()["error"]["message"] == "This proposal changed. Review the new version."

    r_drift_ts = client.post(
        f"/api/v1/actions/{act_id}/approval",
        headers={**hdrs["ADMIN"], "Idempotency-Key": "m3-drift-ts"},
        json={**base_approve, "expected_updated_at_utc": (now - timedelta(minutes=5)).isoformat()},
    )
    assert r_drift_ts.status_code == 409
    assert r_drift_ts.json()["error"]["code"] == "PROPOSAL_CHANGED"

    # 2d. OPERATOR cannot APPROVE (403), but OPERATOR can REJECT (202) and updates PENDING approval_bindings
    r_op_app = client.post(
        f"/api/v1/actions/{act_reject_id}/approval",
        headers={**hdrs["OPERATOR"], "Idempotency-Key": "m3-op-app"},
        json=base_approve,
    )
    assert r_op_app.status_code == 403

    r_op_rej = client.post(
        f"/api/v1/actions/{act_reject_id}/approval",
        headers={**hdrs["OPERATOR"], "Idempotency-Key": "m3-op-rej"},
        json={**base_approve, "decision": "REJECT"},
    )
    assert r_op_rej.status_code == 202
    assert r_op_rej.json()["state"] == "REJECTED_BY_POLICY"
    assert db.approval_bindings[0]["status"] == "REJECTED"

    # 2e. ADMIN APPROVE inserts recommendations (if absent) + APPROVED approval_bindings row
    r_adm_app = client.post(
        f"/api/v1/actions/{act_id}/approval",
        headers={**hdrs["ADMIN"], "Idempotency-Key": "m3-adm-app"},
        json=base_approve,
    )
    assert r_adm_app.status_code == 202
    assert r_adm_app.json()["state"] == "AUTHORIZED"
    assert r_adm_app.json()["approval_id"]
    assert len(db.recommendations) == 1
    approved_bindings = [b for b in db.approval_bindings if b["status"] == "APPROVED"]
    assert len(approved_bindings) == 1
    assert approved_bindings[0]["action_id"] == "A6-ACT-009"
    assert approved_bindings[0]["target_uid"] == "uid-res-m3"
    assert approved_bindings[0]["recommendation_id"] == db.recommendations[0]["recommendation_id"]

    # 2f. Refresh evidence & proposal supersedes PROPOSED_AWAITING_APPROVAL action
    db.actions[str(act_id)]["state"] = "PROPOSED_AWAITING_APPROVAL"
    r_refresh = client.post(
        f"/api/v1/incidents/{inc_id}/analyses",
        headers={**hdrs["OPERATOR"], "Idempotency-Key": "m3-refresh-1"},
        json={"window_seconds": 120, "refresh_proposal": True},
    )
    assert r_refresh.status_code == 202
    assert datetime.fromisoformat(r_refresh.json()["analysis_cutoff_utc"]) <= datetime.now(timezone.utc)
    assert db.actions[str(act_id)]["state"] == "SUPERSEDED"


@pytest.mark.asyncio
@pytest.mark.req("BR-14, FR-008, K01")
async def test_k8s_sync_preserves_deployment_uid_on_entity_error_and_pod_scrape(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Any,
) -> None:
    """_sync_k8s_deployment_metadata adds svc_name to synced even if entities insert fails,
    and observer_loop never overwrites Deployment k8s_uid with a Pod UID."""
    import httpx

    tok_file = tmp_path / "token"
    tok_file.write_text("test-sa-token", encoding="utf-8")
    monkeypatch.setattr(observer_loop, "_SA_TOKEN_PATH", tok_file)
    monkeypatch.setattr(observer_loop, "_SA_CA_PATH", tmp_path / "missing-ca.crt")
    observer_loop._CONSECUTIVE_BREACHES.clear()

    class _SyncFakeConn:
        def __init__(self) -> None:
            self.service = {
                "service_id": uuid.uuid4(),
                "app_id": "seat-reservation",
                "logical_name": "reservation-service",
                "component_type": "service",
                "k8s_uid": None,
                "replicas_ready": 1,
            }
            self.pod_update_sqls: list[tuple[str, tuple[Any, ...]]] = []

        async def fetch(self, sql: str, *args: Any) -> list[dict[str, Any]]:
            s = " ".join(sql.split())
            if "FROM applications a" in s:
                assert "COALESCE( sc.cluster_id," in s
                return [{"application_id": "seat-reservation", "namespace": "app-workload", "cluster_id": "cls-local-01"}]
            if "FROM services WHERE app_id = $1" in s:
                return [dict(self.service)]
            return []

        async def fetchval(self, sql: str, *args: Any) -> Any:
            s = " ".join(sql.split())
            if "SELECT cluster_id FROM clusters WHERE cluster_id = $1" in s:
                return "cls-local-01" if args[0] == "cls-local-01" else None
            if "SELECT cluster_id FROM clusters ORDER BY" in s:
                return "cls-local-01"
            if "INSERT INTO entities" in s:
                raise RuntimeError("simulated entities_cluster_id_fkey failure")
            return False

        async def fetchrow(self, sql: str, *args: Any) -> None:
            return None

        async def execute(self, sql: str, *args: Any) -> str:
            s = " ".join(sql.split())
            if "UPDATE services SET k8s_uid = $3" in s:
                self.service["k8s_uid"] = args[2]
            elif "UPDATE services SET replicas_ready = $3" in s:
                self.pod_update_sqls.append((s, args))
                assert "COALESCE(NULLIF(k8s_uid, ''), $4)" in s
                if not self.service["k8s_uid"]:
                    self.service["k8s_uid"] = args[3]
                self.service["replicas_ready"] = args[2]
            return "UPDATE 1"

    dep_payload = {
        "apiVersion": "apps/v1",
        "kind": "Deployment",
        "metadata": {"name": "reservation-service", "namespace": "app-workload", "uid": "deploy-uid-real", "resourceVersion": "42"},
        "spec": {"replicas": 1, "template": {"spec": {"containers": [{"name": "app", "image": "res:v1"}]}}},
        "status": {"readyReplicas": 1},
    }
    prom_targets = {
        "status": "success",
        "data": {
            "activeTargets": [
                {
                    "labels": {"namespace": "app-workload", "service": "reservation-service", "pod": "res-0", "pod_uid": "pod-uid-999"},
                    "health": "up",
                }
            ]
        },
    }

    async def _fake_get(self: Any, url: str, **kwargs: Any) -> httpx.Response:
        req = httpx.Request("GET", url)
        if url.endswith("/horizontalpodautoscalers"):
            return httpx.Response(200, json={"items": []}, request=req)
        if url.endswith("/deployments/reservation-service"):
            return httpx.Response(200, json=dep_payload, request=req)
        if url.endswith("/api/v1/targets"):
            return httpx.Response(200, json=prom_targets, request=req)
        return httpx.Response(404, request=req)

    monkeypatch.setattr(httpx.AsyncClient, "get", _fake_get)
    conn = _SyncFakeConn()
    now = datetime(2026, 12, 20, 12, 0, 0, tzinfo=timezone.utc)

    # 1. Even when INSERT INTO entities fails, synced still contains reservation-service and Deployment UID is persisted.
    synced = await observer_loop._sync_k8s_deployment_metadata(
        conn,
        app_id="seat-reservation",
        cluster_id="kind-aiops",
        namespace="app-workload",
        services=[dict(conn.service)],
        now_utc=now,
    )
    assert "reservation-service" in synced
    assert conn.service["k8s_uid"] == "deploy-uid-real"

    # 2. Even if k8s_synced were empty later, observer_loop's pod fallback never overwrites Deployment k8s_uid.
    async def _empty_sync(*args: Any, **kwargs: Any) -> set[str]:
        return set()

    async def _fake_collect(*args: Any, **kwargs: Any):
        return (
            {"reservation-service": {"cpu_util": 0.2}},
            [],
            {"metrics": "AVAILABLE", "logs": "AVAILABLE", "traces": "AVAILABLE"},
            10.0,
            10.0,
        )

    monkeypatch.setattr(observer_loop, "_sync_k8s_deployment_metadata", _empty_sync)
    monkeypatch.setattr(observer_loop, "_collect_app_signals_from_sources", _fake_collect)
    await observe_registered_applications_once(
        conn,
        now_utc=now,
        prometheus_url="http://prom.local:9090",
    )
    assert conn.pod_update_sqls
    assert conn.service["k8s_uid"] == "deploy-uid-real"


@pytest.mark.asyncio
@pytest.mark.req("FR-009, FR-035, BR-14")
async def test_observer_skips_evidence_shift_reanalysis_when_unexpired_proposal_exists() -> None:
    """An unexpired PROPOSED_AWAITING_APPROVAL (or active) action must suppress observer reanalyze-v2
    so latest_analysis never drifts past action.analysis_id while still advancing breach_count/last_impact_utc."""
    _CONSECUTIVE_BREACHES.clear()
    conn = _StatefulFakeConn()
    t0 = datetime(2026, 12, 20, 14, 0, 0, tzinfo=timezone.utc)
    base_fault = {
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
    await observe_registered_applications_once(conn, now_utc=t0, telemetry_override=base_fault)
    await observe_registered_applications_once(conn, now_utc=t0 + timedelta(seconds=60), telemetry_override=base_fault)
    assert len(conn.incidents) == 1
    inc = conn.incidents[0]
    inc["status"] = "ACTION_PENDING"
    initial_jobs = len(conn.durable_jobs)
    initial_snaps = len(conn.evidence_snapshots)

    # Seed an unexpired PROPOSED_AWAITING_APPROVAL action
    t2 = t0 + timedelta(seconds=120)
    action_row = {
        "incident_id": inc["incident_id"],
        "state": "PROPOSED_AWAITING_APPROVAL",
        "expires_at_utc": t2 + timedelta(minutes=10),
    }
    conn.remediation_actions.append(action_row)

    shifted_fault = {
        "order-processor": {
            "signals_by_entity": {"order-processor": {"sli_degraded": 1.0, "queue_age_z": 4.2, "consumer_rate_drop": 1.0, "server_exception_count": 5.0}},
            "raw_items": [
                {"entity_uid": "order-processor", "source": "prometheus", "signal_type": "metric", "measure": "sli_degraded", "unit": "flag", "value": 1.0, "event_time_utc": t2, "observed_time_utc": t2, "ingested_time_utc": t2},
                {"entity_uid": "order-processor", "source": "prometheus", "signal_type": "metric", "measure": "queue_age_z", "unit": "zscore", "value": 4.2, "event_time_utc": t2, "observed_time_utc": t2, "ingested_time_utc": t2},
                {"entity_uid": "order-processor", "source": "prometheus", "signal_type": "metric", "measure": "consumer_rate_drop", "unit": "ratio", "value": 1.0, "event_time_utc": t2, "observed_time_utc": t2, "ingested_time_utc": t2},
                {"entity_uid": "order-processor", "source": "loki", "signal_type": "log", "measure": "server_exception_count", "unit": "count", "value": 5.0, "event_time_utc": t2, "observed_time_utc": t2, "ingested_time_utc": t2},
            ],
            "source_health": {"metrics": "AVAILABLE", "logs": "AVAILABLE", "traces": "AVAILABLE"},
            "offered_rps": 20.0,
            "baseline_rps": 20.0,
        }
    }
    await observe_registered_applications_once(conn, now_utc=t2, telemetry_override=shifted_fault)

    # Breach count and last_impact_utc still advance, but NO reanalyze-v2 job or snapshot is created
    assert inc["breach_count"] == 2
    assert inc["last_impact_utc"] == t2
    assert len(conn.durable_jobs) == initial_jobs
    assert len(conn.evidence_snapshots) == initial_snaps
    assert inc["status"] == "ACTION_PENDING"

    # Once the proposal expires, evidence shift on the next tick DOES enqueue reanalyze-v2
    t3 = t2 + timedelta(seconds=60)
    action_row["expires_at_utc"] = t3 - timedelta(seconds=1)
    await observe_registered_applications_once(conn, now_utc=t3, telemetry_override=shifted_fault)
    assert len(conn.durable_jobs) == initial_jobs + 1
    assert any(j["dedupe_key"].startswith(f"reanalyze-v2:{inc['incident_id']}:") for j in conn.durable_jobs)


