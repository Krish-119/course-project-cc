"""Phases C, D, E & F Comprehensive Live Cluster + Postgres + RAG/Ollama + Safety Verification."""

from __future__ import annotations

import asyncio
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import secrets
import shutil
import subprocess
import sys
import tempfile
import time
from typing import Any

import asyncpg
import httpx
import psutil

ROOT = Path(__file__).resolve().parents[2]
PLATFORM_DIR = ROOT / "platform"
for p in (str(ROOT), str(PLATFORM_DIR), str(ROOT / "scripts" / "startup")):
    if p not in sys.path:
        sys.path.insert(0, p)

import course  # noqa: E402
from context.models import ContextBundle, EvidenceItem, WorkloadContext, utc_iso  # noqa: E402
from ranking.generalized_engine import diagnose_generalized_incident  # noqa: E402
from ranking.schema import CandidateScore, CausalChain, DiagnosisResult  # noqa: E402
from scripts.backup_restore_verify import run_backup_restore_drill  # noqa: E402
from worker.graph.dependency import analyze_dependency_graph  # noqa: E402
from worker.investigation.agent import BoundedInvestigationAgent  # noqa: E402
from worker.retrieval.retriever import HybridRetriever  # noqa: E402

OUT_PATH = ROOT / "reports" / "final_deliverables" / "phases_c_to_f_verification.json"


def _kctl(*args: str, check: bool = True) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["kubectl", "--kubeconfig", str(course.CONFIG), *args],
        cwd=ROOT,
        text=True,
        capture_output=True,
        check=check,
    )


def verify_phase_c_live_incidents() -> dict[str, Any]:
    """Inspect real ops_db incident lifecycle, multimodal evidence, deduplication & rankings."""
    q = """
    SELECT json_build_object(
        'incidents_summary', COALESCE((
            SELECT json_agg(row_to_json(x)) FROM (
                SELECT i.incident_id::text, i.app_id, i.status, i.v2_state, i.breach_count,
                       i.fingerprint, i.first_impact_utc, i.last_impact_utc,
                       ar.decision, ar.failure_mechanism, ar.originating_component, ar.model_version_id,
                       (SELECT COUNT(*) FROM evidence_items ei WHERE ei.analysis_id = ar.analysis_id) AS evidence_count,
                       (SELECT json_object_agg(mod, cnt) FROM (
                           SELECT modality::text AS mod, COUNT(*) AS cnt
                           FROM evidence_items ei WHERE ei.analysis_id = ar.analysis_id
                           GROUP BY modality
                       ) m) AS modality_counts,
                       (SELECT COUNT(*) FROM candidate_rankings cr WHERE cr.analysis_id = ar.analysis_id) AS candidate_count,
                       (SELECT COUNT(*) FROM recommendations r WHERE r.incident_id = i.incident_id) AS rec_count
                FROM incidents i
                LEFT JOIN LATERAL (
                    SELECT * FROM analysis_runs a WHERE a.incident_id = i.incident_id ORDER BY a.created_at_utc DESC LIMIT 1
                ) ar ON TRUE
                ORDER BY i.created_at_utc DESC
                LIMIT 10
            ) x
        ), '[]'::json),
        'duplicate_open_fingerprints', (
            SELECT COUNT(*) FROM (
                SELECT app_id, fingerprint, COUNT(*) FROM incidents
                WHERE status NOT IN ('RESOLVED_VERIFIED', 'RESOLVED_MANUAL', 'CLOSED')
                GROUP BY app_id, fingerprint HAVING COUNT(*) > 1
            ) d
        )
    )::text;
    """
    res = _kctl("exec", "-n", "aiops-platform", "ops-postgres-0", "--", "psql", "-U", "ops_runtime", "-d", "ops_db", "-t", "-A", "-c", q)
    data = json.loads(res.stdout.strip())
    assert int(data["duplicate_open_fingerprints"]) == 0, data
    # Verify graceful UNK-01 abstention on missing mandatory telemetry
    unk_diag = diagnose_generalized_incident(
        incident_id="inc-phase-c-missing",
        signals_by_entity={"booking-gateway": {"child_wait_ratio": 0.9, "missing_downstream_telemetry": 1.0, "sli_degraded": 1.0}},
    )
    data["missing_downstream_abstention"] = {"abstained": unk_diag.abstained, "top_mechanism": unk_diag.hypotheses[0].catalogue_id}
    assert unk_diag.abstained and unk_diag.hypotheses[0].catalogue_id == "UNK-01"
    return data


async def verify_phase_d_rag_and_ollama() -> dict[str, Any]:
    """Verify deployed Postgres FTS+pgvector RRF retrieval inside worker pod + bounded Ollama qwen3.5:4b investigation."""
    # 1. Execute deployed Postgres FTS + pgvector retrieval inside running intelligence-worker pod
    pod_script = """
import asyncio, json, os, sys
sys.path.insert(0, '/app/platform')
from shared.db import DatabasePool
from worker.retrieval.retriever import HybridRetriever
async def run():
    p = DatabasePool(os.getenv('OPS_DB_DSN'))
    await p.connect()
    r = HybridRetriever(knowledge_dir='/app/knowledge')
    async with p.connection() as conn:
        db_res = await r.retrieve_from_db(conn, 'connection pool exhaustion acquisition wait', mechanism_filter=['DB-01'], is_blind_eval=False, top_k=3)
        op_res = await r.retrieve_from_db(conn, 'queue consumer paused lag', mechanism_filter=['TRF-03'], is_blind_eval=False, top_k=3)
        blind_res = await r.retrieve_from_db(conn, 'verified incident summary', doc_types=['VERIFIED_INCIDENT_SUMMARY'], is_blind_eval=True, top_k=3)
    await p.close()
    print(json.dumps({
        'db01_chunks': [c.to_dict() for c in db_res.chunks],
        'trf03_chunks': [c.to_dict() for c in op_res.chunks],
        'blind_eval_verified_summary_blocked': len(blind_res.chunks) == 0,
        'embedding_backend': r.embedder.backend,
    }))
asyncio.run(run())
"""
    pod_res = subprocess.run(
        ["kubectl", "--kubeconfig", str(course.CONFIG), "exec", "-i", "-n", "aiops-platform", "deploy/intelligence-worker", "--", "python", "-"],
        cwd=ROOT,
        input=pod_script,
        text=True,
        capture_output=True,
        check=True,
    )
    pg_rag = json.loads(pod_res.stdout.strip().splitlines()[-1])

    # 2. Local bounded qwen3.5:4b Ollama investigation + offline fallback check
    now_str = utc_iso(datetime(2026, 12, 16, 16, 40, 0, tzinfo=timezone.utc))
    digest = "sha256:" + ("a" * 64)
    bundle = ContextBundle(
        incident_id="inc-phase-d-rag-ollama",
        app_id="seat-reservation",
        operation="POST /reservations",
        window_start_utc=now_str,
        window_end_utc=now_str,
        analysis_cutoff_utc=now_str,
        observed_at_utc=now_str,
        trigger_symptom="DB pool saturation (p95=1950ms, pool_acquire_wait_z=7.55) on reservation-service",
        workload_context=WorkloadContext(offered_rps=14.0, load_tier="med"),
        baseline_ref="base-v1",
        evidence=[
            EvidenceItem(
                evidence_id="ev-pool-1",
                group_id="grp-1",
                modality="metric",
                component_uid="reservation-service",
                measure="pool_acquire_wait_z",
                unit="zscore",
                value=7.55,
                event_utc=now_str,
                first_seen_utc=now_str,
                source_ref="prometheus",
            ),
            EvidenceItem(
                evidence_id="ev-db-1",
                group_id="grp-1",
                modality="db_stat",
                component_uid="reservation-service",
                measure="db_conn_headroom_ratio",
                unit="ratio",
                value=0.90,
                event_utc=now_str,
                first_seen_utc=now_str,
                source_ref="app_db",
            ),
        ],
        context_digest=digest,
    )
    diag = DiagnosisResult(
        decision="DIAGNOSED",
        causal_chain=CausalChain(
            symptom="high p95 latency",
            affected_component="booking-gateway",
            originating_component="reservation-service",
            failure_mechanism="DB-01",
            probable_underlying_cause="application pool exhaustion (reservation-service pool=4, acquire_wait_z=7.55)",
        ),
        symptom="high p95 latency",
        affected_component="booking-gateway",
        originating_component="reservation-service",
        failure_mechanism="DB-01",
        probable_underlying_cause="application pool exhaustion",
        ranked_candidates=[
            CandidateScore(
                rank=1,
                component="reservation-service",
                mechanism="DB-01",
                ranking_score=0.965,
                coverage=1.0,
                corroborating_modalities=2,
                contradiction_score=0.0,
                supporting_evidence_ids=["ev-pool-1", "ev-db-1"],
            )
        ],
        model_version="generalized_ml_v2_20261213",
        context_digest=digest,
    )
    retriever = HybridRetriever(knowledge_dir=ROOT / "knowledge")
    rag_res = retriever.local_fallback.retrieve("connection pool exhaustion acquisition wait", mechanism_filter=["DB-01"], top_k=3)
    graph = analyze_dependency_graph(bundle.components, bundle.edges, {})

    ram_before = round(psutil.virtual_memory().available / (1024**3), 3)
    offline_res = await BoundedInvestigationAgent(enabled=False, model_name="qwen3.5:4b").investigate(
        bundle=bundle, diagnosis=diag, graph_analysis=graph, retriever=retriever, rag_result=rag_res
    )
    unavail_res = await BoundedInvestigationAgent(enabled=True, ollama_url="http://127.0.0.1:59999", model_name="qwen3.5:4b", deadline_s=2.0).investigate(
        bundle=bundle, diagnosis=diag, graph_analysis=graph, retriever=retriever, rag_result=rag_res
    )
    live_res = await BoundedInvestigationAgent(
        enabled=True, ollama_url="http://127.0.0.1:11434", model_name="qwen3.5:4b", deadline_s=45.0, max_steps=4
    ).investigate(bundle=bundle, diagnosis=diag, graph_analysis=graph, retriever=retriever, rag_result=rag_res)
    ram_during = round(psutil.virtual_memory().available / (1024**3), 3)
    try:
        async with httpx.AsyncClient(timeout=5.0) as c:
            await c.post("http://127.0.0.1:11434/api/generate", json={"model": "qwen3.5:4b", "keep_alive": 0})
    except Exception:
        pass
    await asyncio.sleep(1.0)
    ram_after_unload = round(psutil.virtual_memory().available / (1024**3), 3)

    return {
        "deployed_pg_fts_pgvector_rag": pg_rag,
        "ram_gib": {"before": ram_before, "during_qwen": ram_during, "after_unload": ram_after_unload},
        "disabled_fallback": {"status": offline_res.agent_status, "summary": offline_res.operator_summary},
        "unreachable_fallback": {"status": unavail_res.agent_status, "reason": unavail_res.fallback_reason},
        "qwen35_live": {
            "status": live_res.agent_status,
            "model_name": live_res.model_name,
            "elapsed_ms": live_res.elapsed_ms,
            "citations_valid": live_res.citations_valid,
            "citation_audit": live_res.citation_audit,
            "cited_chunk_ids": live_res.cited_chunk_ids,
            "operator_summary": live_res.operator_summary,
            "hypotheses_json": live_res.hypotheses_json,
        },
    }


def verify_phase_e_cloud_infra() -> dict[str, Any]:
    """Verify Kubernetes resources, DNS discovery, NetPol, HPA, resource usage, worker restart recovery & backup/restore."""
    pods = json.loads(_kctl("get", "pods", "-A", "-o", "json").stdout)
    pod_summary = []
    for p in pods.get("items", []):
        ns = p["metadata"]["namespace"]
        if ns not in ("aiops-platform", "aiops-observability", "app-workload"):
            continue
        phase = p["status"].get("phase")
        pod_summary.append({"namespace": ns, "name": p["metadata"]["name"], "phase": phase})

    netpols = json.loads(_kctl("get", "networkpolicy", "-A", "-o", "json").stdout)
    hpas = json.loads(_kctl("get", "hpa", "-A", "-o", "json").stdout)
    top_pods = _kctl("top", "pods", "-A", check=False)

    # Cross-namespace DNS & HTTP service discovery from operations-api pod
    dns_probe = _kctl(
        "exec", "-n", "aiops-platform", "deploy/operations-api", "--",
        "python", "-c",
        "import socket; print(socket.gethostbyname('prometheus.aiops-observability.svc.cluster.local'), socket.gethostbyname('booking-gateway.app-workload.svc.cluster.local'))",
    )

    # Least-privilege K8s RBAC check for worker vs broker SA
    can_patch_worker = _kctl("auth", "can-i", "patch", "deployments", "-n", "app-workload", "--as=system:serviceaccount:aiops-platform:aiops-worker-sa", check=False)
    can_patch_broker = _kctl("auth", "can-i", "patch", "deployments", "-n", "app-workload", "--as=system:serviceaccount:aiops-platform:aiops-broker-sa", check=False)

    # Worker restart recovery verification
    t0 = time.perf_counter()
    _kctl("rollout", "restart", "deploy/intelligence-worker", "-n", "aiops-platform")
    _kctl("rollout", "status", "deploy/intelligence-worker", "-n", "aiops-platform", "--timeout=120s")
    worker_restart_s = round(time.perf_counter() - t0, 2)

    # Isolated disposable PostgreSQL backup & fresh-target restore verification
    pw = secrets.token_hex(12)
    cid = subprocess.check_output(
        [
            "docker", "run", "--rm", "--pull", "never", "-d",
            "-e", f"POSTGRES_PASSWORD={pw}", "-e", "POSTGRES_DB=ops_db",
            "-p", "127.0.0.1::5432", "pgvector/pgvector:pg16",
        ],
        cwd=ROOT, text=True,
    ).strip()
    backup_res: dict[str, Any] = {}
    try:
        port = subprocess.check_output(["docker", "port", cid, "5432/tcp"], text=True).strip().split(":")[-1]
        for _ in range(40):
            if subprocess.call(["docker", "exec", cid, "pg_isready", "-h", "127.0.0.1"], stdout=subprocess.DEVNULL) == 0:
                break
            time.sleep(0.5)
        env = dict(os.environ, PYTHONPATH=str(PLATFORM_DIR), AIOPS_EMBEDDER_OFFLINE="1")
        src_dsn = f"postgresql://postgres:{pw}@127.0.0.1:{port}/ops_db"
        subprocess.run([sys.executable, "-m", "api.migrations.migrate"], env=dict(env, OPS_DB_ADMIN_URL=src_dsn), check=True, stdout=subprocess.DEVNULL)
        bk_pw = secrets.token_hex(12)
        subprocess.run(["docker", "exec", "-i", cid, "psql", "-U", "postgres", "-d", "ops_db"], input=f"ALTER ROLE ops_backup PASSWORD '{bk_pw}'; CREATE DATABASE ops_restore;", text=True, check=True, stdout=subprocess.DEVNULL)
        with tempfile.TemporaryDirectory() as tmpd:
            td = Path(tmpd)
            art_dir = td / "bundles"
            art_dir.mkdir(parents=True, exist_ok=True)
            (art_dir / "sample_snapshot.json").write_text('{"snapshot_id":"snap-bk-1"}', encoding="utf-8")
            backup_res_empty = run_backup_restore_drill(
                container_name=cid,
                source_dsn=src_dsn,
                restore_db_name="ops_restore",
                restore_dsn=f"postgresql://postgres:{pw}@127.0.0.1:{port}/ops_restore",
                source_artifacts_dir=art_dir,
                backup_work_dir=td / "bk_work_empty",
                backup_user="ops_backup",
                backup_password=bk_pw,
            )
            # Now seed 1 historical incident & evidence snapshot and verify EVIDENCE_REPLAYABLE after fresh restore
            from shared.models import sha256_hex as _sha256_hex

            ev_ts = "2026-12-16T17:14:55+00:00"
            ev_sig = _sha256_hex({"entity_uid": "app-postgres", "source": "prometheus", "measure": "db_lock_waiters", "value": 8.0, "event_time_utc": ev_ts})
            ev_json = json.dumps([{
                "evidence_id": "ev-bk-1",
                "entity_uid": "app-postgres",
                "source": "prometheus",
                "signal_type": "metric",
                "measure": "db_lock_waiters",
                "unit": "count",
                "value": 8.0,
                "event_time_utc": ev_ts,
                "observed_time_utc": ev_ts,
                "ingested_time_utc": ev_ts,
                "availability": "AVAILABLE",
                "freshness_lag_ms": 0.0,
                "payload_sha256": ev_sig,
                "redacted": True,
            }])
            subprocess.run(
                [
                    "docker", "exec", "-i", cid, "psql", "-U", "postgres", "-d", "ops_db", "-v", "ON_ERROR_STOP=1",
                ],
                input=(
                    "INSERT INTO incidents (incident_id, app_id, fingerprint, incident_type, operation, trigger_symptom, severity, status, v2_state, first_impact_utc, last_impact_utc) "
                    "VALUES ('11111111-1111-1111-1111-111111111111', 'seat-reservation', 'fp-bk-1', 'APPLICATION', 'POST /reservations', 'backup replay test', 'HIGH', 'RESOLVED_VERIFIED', 'CLOSED', '2026-12-16T17:14:00Z', '2026-12-16T17:15:00Z'); "
                    "INSERT INTO evidence_snapshots (snapshot_id, incident_id, analysis_cutoff_utc, window_start_utc, window_end_utc, manifest_sha256, replay_class, materialization_status, source_health_json, evidence_items_json) "
                    f"VALUES ('snap-bk-replay-1', '11111111-1111-1111-1111-111111111111', '2026-12-16T17:15:00Z', '2026-12-16T17:14:00Z', '2026-12-16T17:15:00Z', repeat('a', 64), 'EVIDENCE_REPLAYABLE', 'DEGRADED_LOCAL_ONLY', '{{\"metrics\":\"AVAILABLE\"}}'::jsonb, '{ev_json}'::jsonb);"
                ),
                text=True, check=True, stdout=subprocess.DEVNULL,
            )
            subprocess.run(["docker", "exec", "-i", cid, "psql", "-U", "postgres", "-d", "postgres"], input="DROP DATABASE IF EXISTS ops_restore2; CREATE DATABASE ops_restore2;", text=True, check=True, stdout=subprocess.DEVNULL)
            backup_res_replay = run_backup_restore_drill(
                container_name=cid,
                source_dsn=src_dsn,
                restore_db_name="ops_restore2",
                restore_dsn=f"postgresql://postgres:{pw}@127.0.0.1:{port}/ops_restore2",
                source_artifacts_dir=art_dir,
                backup_work_dir=td / "bk_work_replay",
                backup_user="ops_backup",
                backup_password=bk_pw,
            )
            backup_res = {"empty_history_fail_closed": backup_res_empty, "historical_replay": backup_res_replay}
    finally:
        subprocess.run(["docker", "stop", "-t", "2", cid], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    return {
        "pods_active": pod_summary,
        "network_policies": [f"{n['metadata']['namespace']}/{n['metadata']['name']}" for n in netpols.get("items", [])],
        "hpas": [
            {
                "name": h["metadata"]["name"],
                "min": h["spec"].get("minReplicas"),
                "max": h["spec"].get("maxReplicas"),
                "current": h.get("status", {}).get("currentReplicas"),
                "desired": h.get("status", {}).get("desiredReplicas"),
            }
            for h in hpas.get("items", [])
        ],
        "kubectl_top_pods": top_pods.stdout.strip().splitlines()[:22],
        "cross_ns_dns_ips": dns_probe.stdout.strip(),
        "rbac": {
            "worker_can_patch_app_deployments": can_patch_worker.stdout.strip(),
            "broker_can_patch_app_deployments": can_patch_broker.stdout.strip(),
        },
        "worker_restart_recovery_s": worker_restart_s,
        "backup_restore_drill": backup_res,
    }


def verify_phase_f_recovery_and_policy() -> dict[str, Any]:
    """Run existing independent recovery, policy, safety, RBAC & security gates."""
    pytest_res = subprocess.run(
        [
            sys.executable, "-m", "pytest",
            "tests/unit/test_w9_w11_safety_and_recovery.py",
            "tests/unit/test_independent_windows.py",
            "tests/security/test_w2_w10_broker_webhook.py",
            "tests/post_audit/test_carbon_backlog_phase1.py",
            "-q", "--tb=short",
        ],
        cwd=ROOT,
        env=dict(os.environ, PYTHONPATH=f"{ROOT}{os.pathsep}{PLATFORM_DIR}"),
        text=True,
        capture_output=True,
    )
    # Also inspect real recovery_attributions & audit_events counts in live ops_db
    q = """
    SELECT json_build_object(
        'audit_events_count', (SELECT COUNT(*) FROM audit_events),
        'attributions', COALESCE((
            SELECT json_agg(json_build_object(
                'incident_id', incident_id::text,
                'attribution_class', attribution_class,
                'verdict', supporting_records_json->>'verdict',
                'safe_to_close', supporting_records_json->'safe_to_close',
                'checks', supporting_records_json->'checks'
            ) ORDER BY created_at_utc DESC)
            FROM recovery_attributions
        ), '[]'::json)
    )::text;
    """
    db_res = _kctl("exec", "-n", "aiops-platform", "ops-postgres-0", "--", "psql", "-U", "ops_runtime", "-d", "ops_db", "-t", "-A", "-c", q)
    return {
        "safety_and_recovery_pytest_exit": pytest_res.returncode,
        "safety_and_recovery_pytest_summary": pytest_res.stdout.strip().splitlines()[-3:],
        "live_db_recovery_records": json.loads(db_res.stdout.strip()),
    }


def main() -> int:
    OUT_PATH.parent.mkdir(parents=True, exist_ok=True)
    phase_c = verify_phase_c_live_incidents()
    phase_d = asyncio.run(verify_phase_d_rag_and_ollama())
    phase_e = verify_phase_e_cloud_infra()
    phase_f = verify_phase_f_recovery_and_policy()
    result = {
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "phase_c_automated_investigation": phase_c,
        "phase_d_rag_and_ollama": phase_d,
        "phase_e_cloud_infrastructure": phase_e,
        "phase_f_recovery_and_policy": phase_f,
    }
    OUT_PATH.write_text(json.dumps(result, indent=2, default=str), encoding="utf-8")
    print(json.dumps({"status": "OK", "out": str(OUT_PATH)}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
