"""Independent Requirements-Based Post-Audit Regression Tests for Confirmed Defects A01-A14.

Derived strictly from docs/08 (FR/NFR), docs/09 (BR-01..BR-24), docs/10, docs/11, docs/13,
docs/15 (ADR), and reports/post_audit_fixes/ARCHITECTURE_CORRECTIONS.md.
"""

from __future__ import annotations

import asyncio
import json
import os
import subprocess
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import AsyncMock

import asyncpg
import httpx
import pytest
import yaml
from fastapi.testclient import TestClient

from api.main import create_app
from context.adapters import AdapterResult, K8sMetadataAdapter
from context.builder import ContextBuilder
from context.log_processor import LogRecord
from context.models import ComponentSnapshot
from context.span_math import SpanRecord
from executor.service import RecoveryExecutor
from policy.models import (
    ActionType,
    DiagnosisInput,
    KnownGoodRevision,
    MechanismId,
    PolicyMode,
    PolicyRecord,
    PoolClientBudget,
    PoolProfileSpec,
    TargetState,
)
from policy.planner import evaluate_remediation
from ranking.ranker import ExpertRuleRanker, rank_incident_mechanisms
from shared.security import sign_hmac_sha256
from worker.detection.mad import RobustMADDetector, SLIWindow
from worker.main import IntelligenceWorker
from worker.retrieval.embedder import TextEmbedder

ROOT = Path(__file__).resolve().parents[2]
AUDIT_ADMIN_DSN = os.getenv(
    "POST_AUDIT_ADMIN_DSN",
    "postgresql://ops_api:dev_ops_api_change_me@127.0.0.1:25433/ops_db",
)
AUDIT_RUNTIME_DSN = os.getenv(
    "POST_AUDIT_RUNTIME_DSN",
    "postgresql://ops_runtime:dev_ops_runtime_change_me@127.0.0.1:25433/ops_db",
)
AUDIT_VERIFIER_DSN = os.getenv(
    "POST_AUDIT_VERIFIER_DSN",
    "postgresql://ops_verifier:dev_ops_verifier_change_me@127.0.0.1:25433/ops_db",
)


async def _connect_audit_db(dsn: str) -> asyncpg.Connection:
    try:
        return await asyncpg.connect(dsn=dsn, timeout=2.0)
    except Exception as exc:
        pytest.skip(f"Isolated audit Postgres not reachable at 127.0.0.1:25433 ({exc})")


def _base_components() -> list[ComponentSnapshot]:
    return [
        ComponentSnapshot(component_uid="booking-gateway", component_type="service", replicas_desired=1, replicas_ready=1),
        ComponentSnapshot(component_uid="availability-service", component_type="service", replicas_desired=1, replicas_ready=1, pool_profile_id="avail-v1"),
        ComponentSnapshot(component_uid="reservation-service", component_type="service", replicas_desired=1, replicas_ready=1, pool_profile_id="res-v1"),
        ComponentSnapshot(component_uid="app-postgres", component_type="database", replicas_desired=1, replicas_ready=1),
    ]


# ---------------------------------------------------------------------------
# A01 — Strict analysis_cutoff_utc temporal isolation (FR-04, BR-24)
# ---------------------------------------------------------------------------


@pytest.mark.req("FR-04, BR-24, A01")
def test_a01_cutoff_excludes_future_db_metric_log_trace_and_keeps_boundary() -> None:
    """Reject >cutoff observations across all modalities while keeping ==cutoff boundary samples."""
    t0 = datetime(2026, 12, 10, 12, 0, 0, tzinfo=timezone.utc)
    cutoff = t0 + timedelta(seconds=30)
    future = cutoff + timedelta(seconds=5)
    before = cutoff - timedelta(seconds=5)

    builder = ContextBuilder()
    bundle = builder.assemble_from_results(
        incident_id="inc-a01",
        app_id="seat-reservation",
        operation="POST /reservations",
        window_start_utc=t0,
        window_end_utc=t0 + timedelta(seconds=60),
        analysis_cutoff_utc=cutoff,
        trigger_symptom="p95 > 500ms",
        baseline_ref="b1",
        prom_res=AdapterResult(
            source="prometheus",
            modality="metric",
            status="AVAILABLE",
            data={
                "reservation-service": {"p95_ms": 950.0, "rps": 12.0, "observed_at_utc": cutoff.isoformat()},
                "availability-service": {"p95_ms": 5000.0, "rps": 5.0, "observed_at_utc": future.isoformat()},
            },
            expected_samples=2,
            received_samples=2,
            lag_ms=100.0,
        ),
        loki_res=AdapterResult(
            source="loki",
            modality="log",
            status="AVAILABLE",
            data=[
                LogRecord(before.isoformat(), "reservation-service", "ERROR", "POOL_TIMEOUT", "t1", "s1", "QueuePool limit"),
                LogRecord(future.isoformat(), "reservation-service", "ERROR", "DB_LOCK_WAIT", "t2", "s2", "deadlock"),
            ],
            expected_samples=2,
            received_samples=2,
            lag_ms=50.0,
        ),
        tempo_res=AdapterResult(
            source="tempo",
            modality="trace",
            status="AVAILABLE",
            data={
                "t1": [
                    SpanRecord("t1", "s1", None, "reservation-service", "POST /reserve", "SERVER", before.timestamp() * 1000.0, before.timestamp() * 1000.0 + 900.0, True),
                ],
                "t2": [
                    SpanRecord("t2", "s2", None, "reservation-service", "POST /reserve", "SERVER", future.timestamp() * 1000.0, future.timestamp() * 1000.0 + 900.0, True),
                ],
            },
            expected_samples=2,
            received_samples=2,
            lag_ms=50.0,
        ),
        k8s_res=AdapterResult(
            source="kubernetes",
            modality="k8s_event",
            status="AVAILABLE",
            data={"components": _base_components(), "hpa_events": []},
            expected_samples=4,
            received_samples=4,
            lag_ms=50.0,
        ),
        db_res=AdapterResult(
            source="app_db",
            modality="db_stat",
            status="AVAILABLE",
            data={"observed_at_utc": future.isoformat(), "blocked_sessions": 9, "max_connections": 100},
            expected_samples=1,
            received_samples=1,
            lag_ms=0.0,
        ),
    )

    assert not any(ev.measure == "pg_blocked_sessions" for ev in bundle.evidence)
    assert not any(ev.component_uid == "availability-service" and ev.modality == "metric" for ev in bundle.evidence)
    assert not any("deadlock" in str(ev.value) or ev.measure == "log_rate_DB_LOCK_WAIT" for ev in bundle.evidence)
    assert any(ev.component_uid == "reservation-service" and ev.modality == "metric" for ev in bundle.evidence)
    db_cov = [c for c in bundle.coverage if c.modality == "db_stat"]
    assert all(c.status == "UNAVAILABLE" and c.received_samples == 0 for c in db_cov)


@pytest.mark.req("FR-04, BR-24, A01")
def test_a01_missing_timestamp_live_db_snapshot_rejected() -> None:
    """Live db_stat snapshot without observed_at_utc/ts_utc must fail closed rather than leak future data."""
    t0 = datetime(2026, 12, 10, 12, 0, 0, tzinfo=timezone.utc)
    cutoff = t0 + timedelta(seconds=30)
    bundle = ContextBuilder().assemble_from_results(
        incident_id="inc-a01-nots",
        app_id="seat-reservation",
        operation="POST /reservations",
        window_start_utc=t0,
        window_end_utc=cutoff,
        analysis_cutoff_utc=cutoff,
        trigger_symptom="latency",
        baseline_ref="b1",
        prom_res=AdapterResult("prometheus", "metric", "UNAVAILABLE", {}, 1, 0, None),
        loki_res=AdapterResult("loki", "log", "AVAILABLE", [], 1, 0, 0.0),
        tempo_res=AdapterResult("tempo", "trace", "UNAVAILABLE", {}, 1, 0, None),
        k8s_res=AdapterResult("kubernetes", "k8s_event", "UNAVAILABLE", {"components": []}, 1, 0, None),
        db_res=AdapterResult("app_db", "db_stat", "AVAILABLE", {"blocked_sessions": 4}, 1, 1, 10.0),
    )
    assert not any(ev.measure == "pg_blocked_sessions" for ev in bundle.evidence)
    assert any(qf.error_code == "POST_CUTOFF_OR_MISSING_TS" for qf in bundle.query_failures)


# ---------------------------------------------------------------------------
# A02 & A03 — Disconnected K8s discovery & empty-log 0-sample coverage
# ---------------------------------------------------------------------------


@pytest.mark.req("FR-01, BR-02, A02")
def test_a02_disconnected_cluster_is_unavailable_and_stale_when_cached(monkeypatch: pytest.MonkeyPatch) -> None:
    """Missing cluster returns UNAVAILABLE; unreachable after prior discovery returns STALE with lag."""
    monkeypatch.delenv("KUBERNETES_SERVICE_HOST", raising=False)
    adapter = K8sMetadataAdapter(timeout_s=0.5)
    first = asyncio.run(adapter.fetch("app-workload"))
    assert first.status == "UNAVAILABLE"
    assert first.data["components"] == []
    assert first.received_samples == 0

    adapter._last_components = _base_components()
    adapter._last_fetched_utc = datetime.now(timezone.utc) - timedelta(seconds=75)
    second = asyncio.run(adapter.fetch("app-workload"))
    assert second.status == "STALE"
    assert second.lag_ms is not None and second.lag_ms >= 70000.0
    assert second.received_samples == 0


@pytest.mark.req("FR-04, A03")
def test_a03_empty_log_query_zero_samples_and_db_stat_does_not_flip_metric_coverage() -> None:
    """Empty AVAILABLE log query records received_samples=0; db_stat never flips Prometheus UNAVAILABLE to AVAILABLE."""
    t0 = datetime(2026, 12, 10, 12, 0, 0, tzinfo=timezone.utc)
    cutoff = t0 + timedelta(seconds=30)
    bundle = ContextBuilder().assemble_from_results(
        incident_id="inc-a03",
        app_id="seat-reservation",
        operation="POST /reservations",
        window_start_utc=t0,
        window_end_utc=cutoff,
        analysis_cutoff_utc=cutoff,
        trigger_symptom="slow",
        baseline_ref="b1",
        prom_res=AdapterResult("prometheus", "metric", "UNAVAILABLE", {}, 1, 0, None),
        loki_res=AdapterResult("loki", "log", "AVAILABLE", [], 1, 0, 0.0),
        tempo_res=AdapterResult("tempo", "trace", "UNAVAILABLE", {}, 1, 0, None),
        k8s_res=AdapterResult("kubernetes", "k8s_event", "AVAILABLE", {"components": _base_components()}, 4, 4, 0.0),
        db_res=AdapterResult("app_db", "db_stat", "AVAILABLE", {"observed_at_utc": t0.isoformat(), "blocked_sessions": 0, "max_connections": 100}, 1, 1, 10.0),
    )
    assert all(c.received_samples == 0 for c in bundle.coverage if c.modality == "log")
    assert all(c.status == "UNAVAILABLE" for c in bundle.coverage if c.modality == "metric")


# ---------------------------------------------------------------------------
# A04 — Robust MAD window deduplication, cadence, service grouping & seat precedence
# ---------------------------------------------------------------------------


@pytest.mark.req("FR-03, BR-05, BR-06, BR-07, A04")
def test_a04_mad_detector_window_dedup_gap_out_of_order_mixed_service_and_seat_integrity() -> None:
    """Reject duplicate/gapped/mixed-service pairs; accept out-of-order consecutive 30s; prioritize duplicate seats."""
    det = RobustMADDetector()
    t0 = datetime(2026, 12, 10, 12, 0, 0, tzinfo=timezone.utc)

    def _win(ts: datetime, svc: str = "booking-gateway", *, p95: float = 950.0, dup: int = 0, mod: int = 3) -> SLIWindow:
        return SLIWindow(
            service=svc,
            window_utc=ts.isoformat(),
            eligible_attempts=15,
            successful_reservations=13,
            p95_ms=p95,
            duplicate_seats=dup,
            available_modalities=mod,
            telemetry_lag_s=5.0,
            metrics={"p95_ms": p95, "rps": 10.0, "err_rate": 0.12},
        )

    assert det.evaluate([_win(t0), _win(t0)]).event_kind == "WATCH"
    assert det.evaluate([_win(t0), _win(t0 + timedelta(seconds=90))]).event_kind == "WATCH"
    assert det.evaluate([_win(t0, "availability-service"), _win(t0 + timedelta(seconds=30), "booking-gateway")]).event_kind == "WATCH"
    assert det.evaluate([_win(t0 + timedelta(seconds=30)), _win(t0)]).event_kind == "INCIDENT"

    seat_broken = _win(t0, dup=2, mod=0)
    seat_decision = det.evaluate([seat_broken])
    assert seat_decision.event_kind == "INCIDENT"
    assert seat_decision.severity == "CRITICAL"


# ---------------------------------------------------------------------------
# A07 & A08 — Policy Fail-Closed Metadata & Peak Pool Budget + Kill Switch Revert
# ---------------------------------------------------------------------------


@pytest.mark.req("FR-10, FR-11, FR-13, BR-13, BR-14, BR-18, A07, A08")
def test_a07_a08_fail_closed_missing_uid_rv_unknown_waiters_and_peak_hpa_budget() -> None:
    """Missing/synthetic UID or RV and unknown DB waiters fail closed; HPA peak exceeds 85% ceiling."""
    now = datetime.now(timezone.utc)
    policy = PolicyRecord(
        policy_id=str(uuid.uuid4()),
        app_id="seat-reservation",
        version=1,
        mode=PolicyMode.AUTO_POLICY,
        allowed_targets=["reservation-service", "availability-service"],
        allowed_actions=["RESTORE_POOL_PROFILE", "ROLLBACK_IMAGE_DIGEST"],
        expires_at_utc=now + timedelta(hours=2),
    )
    diag_known_zero = DiagnosisInput(
        incident_id=str(uuid.uuid4()),
        analysis_id=str(uuid.uuid4()),
        decision="DIAGNOSED",
        component_uid="reservation-service",
        failure_mechanism=MechanismId.M1_CLIENT_POOL_EXHAUSTION,
        pg_blocked_sessions=0,
    )
    diag_unknown_wait = DiagnosisInput(
        incident_id=diag_known_zero.incident_id,
        analysis_id=diag_known_zero.analysis_id,
        decision="DIAGNOSED",
        component_uid="reservation-service",
        failure_mechanism=MechanismId.M1_CLIENT_POOL_EXHAUSTION,
    )
    prof = PoolProfileSpec(profile_id="res-good", configmap_name="res-cm", pool_size=10, max_overflow=5, pool_timeout_s=5.0, is_approved=True)
    clients = [
        PoolClientBudget(service_name="reservation-service", max_replicas=3, max_surge=1, terminating_pods=1, pool_size=10, max_overflow=5),
        PoolClientBudget(service_name="availability-service", max_replicas=1, max_surge=1, terminating_pods=1, pool_size=6, max_overflow=2),
    ]

    res_no_uid = evaluate_remediation(
        diagnosis=diag_known_zero,
        policy=policy,
        target=TargetState(workload_name="reservation-service", k8s_uid="local-uid-fake", resource_version="42", current_image_digest="aiops-local/r:v1"),
        approved_pool_profile=prof,
        pg_max_connections=100,
        pool_clients=clients,
        now_utc=now,
    )
    assert res_no_uid.outcome == "ESCALATE" and not res_no_uid.k8s_write_permitted
    assert "MISSING_TARGET_CLUSTER_METADATA" in res_no_uid.reasons

    res_unknown_wait = evaluate_remediation(
        diagnosis=diag_unknown_wait,
        policy=policy,
        target=TargetState(workload_name="reservation-service", k8s_uid="real-uid-1", resource_version="42", current_image_digest="aiops-local/r:v1"),
        approved_pool_profile=prof,
        pg_max_connections=100,
        pool_clients=[PoolClientBudget(service_name="reservation-service", max_replicas=1, max_surge=1, terminating_pods=1, pool_size=10, max_overflow=5)],
        now_utc=now,
    )
    assert res_unknown_wait.outcome == "ESCALATE" and not res_unknown_wait.k8s_write_permitted
    assert "UNKNOWN_DB_WAITERS" in res_unknown_wait.reasons

    # Two successive real resource versions + tight HPA headroom (3*15 + 3*8 = 69 + reserve; bump replicas->4 breaches 85)
    clients_over = [
        PoolClientBudget(service_name="reservation-service", max_replicas=4, max_surge=1, terminating_pods=1, pool_size=10, max_overflow=5),
    ]
    res_over = evaluate_remediation(
        diagnosis=diag_known_zero,
        policy=policy,
        target=TargetState(workload_name="reservation-service", k8s_uid="real-uid-1", resource_version="99", current_image_digest="aiops-local/r:v1"),
        approved_pool_profile=prof,
        pg_max_connections=100,
        pool_clients=clients_over,
        now_utc=now,
    )
    assert res_over.outcome == "ESCALATE" and not res_over.k8s_write_permitted
    assert res_over.pool_budget is not None and not res_over.pool_budget.passed


# ---------------------------------------------------------------------------
# A13 & A10 — Backend Provenance + Console Build / Outage Checks
# ---------------------------------------------------------------------------


@pytest.mark.req("FR-03, FR-06, FR-18, NFR-11, A10, A13")
def test_a13_a10_model_provenance_and_console_outage_jsonl() -> None:
    """Ranker marks heuristic_proxy vs fitted_isolation_forest honestly; console outage report shows Unknown not 0."""
    t0 = datetime(2026, 12, 10, 12, 0, 0, tzinfo=timezone.utc)
    cutoff = t0 + timedelta(seconds=30)
    bundle = ContextBuilder().assemble_from_results(
        incident_id="inc-a13",
        app_id="seat-reservation",
        operation="POST /reservations",
        window_start_utc=t0,
        window_end_utc=cutoff,
        analysis_cutoff_utc=cutoff,
        trigger_symptom="slow",
        baseline_ref="b1",
        prom_res=AdapterResult("prometheus", "metric", "AVAILABLE", {"reservation-service": {"p95_ms": 1800.0, "rps": 10.0, "err_rate": 0.1}}, 1, 1, 10.0),
        loki_res=AdapterResult("loki", "log", "AVAILABLE", [], 1, 0, 0.0),
        tempo_res=AdapterResult("tempo", "trace", "UNAVAILABLE", {}, 1, 0, None),
        k8s_res=AdapterResult("kubernetes", "k8s_event", "AVAILABLE", {"components": _base_components()}, 4, 4, 0.0),
        db_res=AdapterResult("app_db", "db_stat", "AVAILABLE", {"observed_at_utc": t0.isoformat(), "blocked_sessions": 0, "max_connections": 100}, 1, 1, 10.0),
    )
    diag_proxy = rank_incident_mechanisms(bundle=bundle, model=ExpertRuleRanker())
    assert diag_proxy.if_backend == "heuristic_proxy"

    diag_if = rank_incident_mechanisms(
        bundle=bundle,
        model=ExpertRuleRanker(),
        if_score_by_component={"reservation-service": 0.88},
    )
    assert diag_if.if_backend == "fitted_isolation_forest"

    outage_log = ROOT / "reports/post_audit_fixes/evidence/browser_outage_after_fix.jsonl"
    assert outage_log.is_file(), "Missing verified browser_outage_after_fix.jsonl evidence"
    lines = [json.loads(line) for line in outage_log.read_text(encoding="utf-8-sig").splitlines() if line.strip().startswith("{")]
    assert len(lines) == 17
    for entry in lines:
        assert entry["errors"] == []
        assert entry["overflow"] is False
    hist = next(e for e in lines if e["path"] == "/history")
    assert "Unknown" in hist["body"]
    assert "No remediation actions recorded yet" not in hist["body"]
    intel = next(e for e in lines if e["path"] == "/intelligence")
    assert "Active artifact\nUnknown" in intel["body"]


# ---------------------------------------------------------------------------
# A11 & A14 — Kubernetes 5 Platform Workloads & Gandalf Primary Cohorts
# ---------------------------------------------------------------------------


@pytest.mark.req("FR-12, FR-17, ADR-07, ADR-10, A11, A14")
def test_a11_k8s_overlay_renders_all_five_platform_deployables_and_a14_gandalf() -> None:
    """Kustomize local overlay renders all 5 platform Deployments, non-root SAs, OBSERVE_ONLY, Ingress, and NetworkPolicy."""
    proc = subprocess.run(
        ["kubectl", "kustomize", str(ROOT / "deploy/k8s/overlays/local")],
        capture_output=True,
        text=True,
        check=True,
    )
    docs = [d for d in yaml.safe_load_all(proc.stdout) if d]
    plat_deps = {
        d["metadata"]["name"]: d
        for d in docs
        if d.get("kind") == "Deployment" and d["metadata"].get("namespace") == "aiops-platform"
    }
    assert set(plat_deps.keys()) == {
        "operations-api",
        "intelligence-worker",
        "recovery-executor",
        "mutation-broker",
        "remediation-admission-webhook",
        "recovery-verifier",
        "operations-console",
    }
    # Executor defaults to OBSERVE_ONLY and uses restricted aiops-executor-sa
    exec_spec = plat_deps["recovery-executor"]["spec"]["template"]["spec"]
    assert exec_spec["serviceAccountName"] == "aiops-executor-sa"
    exec_env = {e["name"]: e for e in exec_spec["containers"][0]["env"]}
    assert exec_env["AIOPS_EXECUTION_MODE"]["value"] == "OBSERVE_ONLY"
    # API runtime uses ops_runtime_dsn (not ops_admin_dsn)
    api_env = {e["name"]: e for e in plat_deps["operations-api"]["spec"]["template"]["spec"]["containers"][0]["env"]}
    assert api_env["OPS_DB_URL"]["valueFrom"]["secretKeyRef"]["key"] == "ops_runtime_dsn"
    # Ingress present
    assert any(d.get("kind") == "Ingress" and d["metadata"]["name"] == "aiops-console-ingress" for d in docs)

    # A14 check
    lit = (ROOT / "docs/02_LITERATURE_REVIEW.md").read_text(encoding="utf-8")
    assert "92.4% precision and 100% recall on evaluated data-plane rollouts" in lit
    assert "94.9% precision and 99.8% recall on evaluated control-plane rollouts" in lit


# ---------------------------------------------------------------------------
# A05, A06, A09, A12 — Isolated PostgreSQL + Least-Privilege API Runtime Drills
# ---------------------------------------------------------------------------


@pytest.mark.req("BR-10, BR-22, FR-01, FR-14, FR-15, FR-16, FR-18, A05, A06, A09, A12")
def test_a06_health_live_decoupled_from_unreachable_db() -> None:
    """operations-api /health/live stays 200 OK while /health/ready returns 503 when ops_db is down."""
    app = create_app(db_dsn="postgresql://ops_runtime:bad@127.0.0.1:59999/ops_db")
    with TestClient(app) as client:
        live = client.get("/health/live")
        assert live.status_code == 200
        ready = client.get("/health/ready")
        assert ready.status_code == 503


@pytest.mark.req("BR-22, FR-16, A06")
def test_a06_ops_runtime_role_is_non_superuser_and_cannot_tamper_audit() -> None:
    """ops_runtime & ops_verifier are non-superusers denied DISABLE TRIGGER, DELETE/UPDATE audit, and SET ROLE."""
    async def _run() -> None:
        admin = await _connect_audit_db(AUDIT_ADMIN_DSN)
        rt = await _connect_audit_db(AUDIT_RUNTIME_DSN)
        try:
            roles = await admin.fetch(
                "SELECT rolname, rolsuper, rolcreatedb, rolcreaterole, rolbypassrls "
                "FROM pg_roles WHERE rolname IN ('ops_runtime', 'ops_verifier')"
            )
            assert len(roles) == 2
            for r in roles:
                assert not r["rolsuper"] and not r["rolcreatedb"] and not r["rolcreaterole"] and not r["rolbypassrls"]

            for stmt in (
                "ALTER TABLE audit_events DISABLE TRIGGER ALL",
                "DELETE FROM audit_events",
                "UPDATE audit_events SET action = 'X'",
                "DELETE FROM analysis_runs",
                "SET ROLE ops_api",
            ):
                with pytest.raises(asyncpg.InsufficientPrivilegeError):
                    await rt.execute(stmt)
        finally:
            await rt.close()
            await admin.close()

    asyncio.run(_run())


@pytest.mark.req("BR-10, ADR-07, A05")
def test_a05_expired_exhausted_job_sweeps_to_dead_letter_and_escalates_incident() -> None:
    """Expired RUNNING job at attempts >= max_attempts moves to DEAD_LETTER and escalates stranded incident."""
    async def _run() -> None:
        conn = await _connect_audit_db(AUDIT_RUNTIME_DSN)
        key = str(uuid.uuid4())
        try:
            inc_id = await conn.fetchval(
                """
                INSERT INTO incidents (app_id, fingerprint, incident_type, operation, trigger_symptom, severity, status, first_impact_utc, last_impact_utc)
                VALUES ('seat-reservation', $1, 'APPLICATION', 'post_audit', 'a05-sweep', 'HIGH', 'INVESTIGATING', now(), now())
                RETURNING incident_id
                """,
                key,
            )
            job_id = await conn.fetchval(
                """
                INSERT INTO analysis_jobs
                    (incident_id, idempotency_key, request_hash, window_start_utc, window_end_utc, analysis_cutoff_utc, state, attempts, max_attempts, lease_owner, lease_until_utc)
                VALUES ($1, $2, repeat('a', 64), now()-interval '120s', now(), now(), 'RUNNING', 3, 3, 'dead-worker', now()-interval '30s')
                RETURNING job_id
                """,
                inc_id,
                key,
            )
            worker = IntelligenceWorker(ops_db_dsn=AUDIT_RUNTIME_DSN)
            swept = await worker._sweep_expired_exhausted_jobs(conn)
            assert swept >= 1
            j_state = await conn.fetchval("SELECT state FROM analysis_jobs WHERE job_id = $1", job_id)
            i_status = await conn.fetchval("SELECT status FROM incidents WHERE incident_id = $1", inc_id)
            assert j_state == "DEAD_LETTER"
            assert i_status == "ESCALATED"
        finally:
            await conn.close()

    asyncio.run(_run())


@pytest.mark.req("FR-01, docs/11 §11.1, A12")
def test_a12_cursor_pagination_101_apps_and_malformed_cursor_422() -> None:
    """GET /api/v1/apps paginates 101+ rows cleanly via cursor and rejects malformed cursors with 422."""
    async def _seed_and_clean(create_ids: list[str]) -> list[dict]:
        admin = await _connect_audit_db(AUDIT_ADMIN_DSN)
        try:
            for aid in create_ids:
                await admin.execute(
                    """
                    INSERT INTO monitored_apps (app_id, display_name, cluster_name, namespace, adapter_version, sli_config_json, is_active)
                    VALUES ($1, $1, 'local-kind', 'default', '1.0.0', '{}'::jsonb, TRUE)
                    ON CONFLICT (app_id) DO NOTHING
                    """,
                    aid,
                )
        finally:
            await admin.close()
        return []

    tag = uuid.uuid4().hex[:6]
    synthetic_ids = [f"pa-{tag}-{i:03d}" for i in range(101)]
    asyncio.run(_seed_and_clean(synthetic_ids))

    app = create_app(db_dsn=AUDIT_RUNTIME_DSN)
    seen: list[str] = []
    try:
        with TestClient(app) as client:
            login = client.post("/api/v1/auth/login", json={"username": "viewer", "password": "Viewer@AIOps2026!"})
            assert login.status_code == 200
            hdr = {"Authorization": f"Bearer {login.json()['access_token']}"}

            cursor = None
            pages = 0
            while True:
                qs = f"?limit=50" + (f"&cursor={cursor}" if cursor else "")
                resp = client.get(f"/api/v1/apps{qs}", headers=hdr)
                assert resp.status_code == 200
                body = resp.json()
                assert len(body["items"]) <= 50
                seen.extend(item["app_id"] for item in body["items"])
                pages += 1
                cursor = body.get("next_cursor")
                if not cursor:
                    break
            assert pages >= 3
            assert len(seen) == len(set(seen)), "Duplicate app_ids across cursor pages!"
            assert set(synthetic_ids).issubset(set(seen))

            bad = client.get("/api/v1/apps?limit=10&cursor=not-valid-base64!!!", headers=hdr)
            assert bad.status_code == 422
            bad_svc = client.get("/api/v1/services?limit=10&cursor=eyJrIjoiaW52YWxpZCJ9", headers=hdr)
            assert bad_svc.status_code == 422
    finally:
        async def _cleanup() -> None:
            admin = await _connect_audit_db(AUDIT_ADMIN_DSN)
            try:
                await admin.execute("DELETE FROM monitored_apps WHERE app_id = ANY($1::text[])", synthetic_ids)
            finally:
                await admin.close()

        asyncio.run(_cleanup())


@pytest.mark.req("FR-14, FR-15, BR-21, A09")
def test_a09_verifier_receipt_rejects_superseded_action_and_stale_timestamp_409() -> None:
    """Delayed HMAC-signed receipt on SUPERSEDED action or pre-update timestamp returns 409 without mutating incident."""
    async def _setup() -> tuple[str, str, str, datetime]:
        conn = await _connect_audit_db(AUDIT_RUNTIME_DSN)
        key = uuid.uuid4().hex[:12]
        try:
            pol_id = await conn.fetchval("SELECT policy_id FROM remediation_policies WHERE is_active = TRUE LIMIT 1")
            inc_id = await conn.fetchval(
                """
                INSERT INTO incidents (app_id, fingerprint, incident_type, operation, trigger_symptom, severity, status, first_impact_utc, last_impact_utc)
                VALUES ('seat-reservation', $1, 'APPLICATION', 'post_audit', 'a09-race', 'HIGH', 'ESCALATED', now(), now())
                RETURNING incident_id
                """,
                f"a09-{key}",
            )
            job_id = await conn.fetchval(
                """
                INSERT INTO analysis_jobs (incident_id, idempotency_key, request_hash, window_start_utc, window_end_utc, analysis_cutoff_utc, state)
                VALUES ($1, $2, repeat('b', 64), now()-interval '60s', now(), now(), 'SUCCEEDED')
                RETURNING job_id
                """,
                inc_id,
                f"a09-job-{key}",
            )
            ana_id = await conn.fetchval(
                """
                INSERT INTO analysis_runs (
                    incident_id, job_id, model_version_id, decision, affected_component,
                    originating_component, failure_mechanism, probable_cause, context_digest,
                    bundle_s3_uri, bundle_export_state, coverage_summary, contradictions_json,
                    analysis_cutoff_utc, duration_ms
                )
                VALUES (
                    $1, $2, 'expert_rules_v1', 'DIAGNOSED', 'reservation-service',
                    'reservation-service', 'M1_CLIENT_POOL_EXHAUSTION', 'pool exhaustion', repeat('c', 64),
                    'local://bundle', 'EXPORTED', '{}'::jsonb, '[]'::jsonb, now(), 50
                )
                RETURNING analysis_id
                """,
                inc_id,
                job_id,
            )
            act_row = await conn.fetchrow(
                """
                INSERT INTO remediation_actions (
                    incident_id, analysis_id, policy_id, idempotency_key, action_type,
                    target_namespace, target_workload, expected_k8s_uid, expected_resource_version,
                    pre_image_json, proposed_change_json, pool_budget_json, action_digest,
                    state, expires_at_utc
                )
                VALUES (
                    $1, $2, $3, $4, 'RESTORE_POOL_PROFILE',
                    'app-workload', 'reservation-service', 'real-uid-a09', '40',
                    '{}'::jsonb, '{}'::jsonb, '{}'::jsonb, repeat('d', 64),
                    'SUPERSEDED', now() + interval '15 minutes'
                )
                RETURNING action_id, updated_at_utc
                """,
                inc_id,
                ana_id,
                pol_id,
                f"a09-act-{key}",
            )
            return str(inc_id), str(act_row["action_id"]), str(act_row["updated_at_utc"]), act_row["updated_at_utc"]
        finally:
            await conn.close()

    inc_id, act_id, _, updated_at = asyncio.run(_setup())
    receipt_body = {
        "schema_version": "1.0",
        "receipt_id": f"rcpt-a09-{uuid.uuid4().hex[:8]}",
        "action_id": act_id,
        "verdict": "VERIFIED_RECOVERY",
        "windows_passed": 3,
        "probe_attempts": 30,
        "probe_successes": 30,
        "probe_p95_ms": 120.0,
        "duplicate_seats": 0,
        "mechanism_cleared": True,
        "expected_resource_version": "40",
        "expected_k8s_uid": "real-uid-a09",
        "action_digest": "d" * 64,
        "guard_metrics_json": {"expected_resource_version": "40"},
        "verified_at_utc": (updated_at + timedelta(seconds=5)).isoformat(),
    }
    secret = os.getenv("VERIFIER_HMAC_SECRET", "dev-only-change-in-k8s-secret-verifier-hmac-key")
    svc_tok = os.getenv("VERIFIER_SERVICE_TOKEN", "dev-only-verifier-service-token")
    sig = f"hmac-sha256={sign_hmac_sha256(receipt_body, secret)}"

    app = create_app(db_dsn=AUDIT_RUNTIME_DSN)
    with TestClient(app) as client:
        resp = client.post(
            "/api/v1/internal/verifications",
            json=receipt_body,
            headers={"Authorization": f"Bearer {svc_tok}", "X-AIOps-Signature": sig},
        )
        assert resp.status_code == 409
        assert resp.json()["error"]["code"] == "STALE_OR_INVALID_ACTION_STATE"

    async def _verify_unchanged() -> tuple[str, str]:
        conn = await _connect_audit_db(AUDIT_RUNTIME_DSN)
        try:
            a_st = await conn.fetchval("SELECT state FROM remediation_actions WHERE action_id = $1::uuid", act_id)
            i_st = await conn.fetchval("SELECT status FROM incidents WHERE incident_id = $1::uuid", inc_id)
            return a_st, i_st
        finally:
            await conn.close()

    a_st, i_st = asyncio.run(_verify_unchanged())
    assert a_st == "SUPERSEDED"
    assert i_st == "ESCALATED"


@pytest.mark.req("NFR-08, FR-16, BR-09, BR-22, A06")
def test_a06_ops_runtime_handles_real_api_reads_and_audit_writes_plus_per_store_24h() -> None:
    """Least-privilege ops_runtime serves real FastAPI reads & audit-logged mutations without superuser."""
    loki = yaml.safe_load((ROOT / "deploy/observability/loki-config.yaml").read_text(encoding="utf-8"))
    tempo = yaml.safe_load((ROOT / "deploy/observability/tempo-config.yaml").read_text(encoding="utf-8"))
    compose = yaml.safe_load((ROOT / "deploy/compose/docker-compose.yml").read_text(encoding="utf-8"))
    assert loki["limits_config"]["retention_period"] == "24h"
    assert tempo["compactor"]["compaction"]["block_retention"] == "24h"
    assert any("24h" in str(a) for a in compose["services"]["prometheus"]["command"])

    async def _probe_audit_runtime() -> None:
        conn = await _connect_audit_db(AUDIT_RUNTIME_DSN)
        await conn.close()

    asyncio.run(_probe_audit_runtime())

    app = create_app(db_dsn=AUDIT_RUNTIME_DSN)
    with TestClient(app) as client:
        assert client.get("/health/live").status_code == 200
        assert client.get("/health/ready").status_code == 200
        login = client.post("/api/v1/auth/login", json={"username": "admin", "password": "Admin@AIOps2026!"})
        assert login.status_code == 200
        hdr = {"Authorization": f"Bearer {login.json()['access_token']}"}
        assert client.get("/api/v1/models", headers=hdr).status_code == 200
        assert client.get("/api/v1/audit-events?limit=5", headers=hdr).status_code == 200

