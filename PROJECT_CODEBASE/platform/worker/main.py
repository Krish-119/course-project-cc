"""Intelligence Worker runner: polls `ops_db.analysis_jobs` via SKIP LOCKED and executes the 8-layer pipeline."""

from __future__ import annotations

import asyncio
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import inspect
import json
import os
import signal
import socket
import sys
import threading
import time
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

# Ensure `platform/` is on sys.path when invoked via `PYTHONPATH=platform` or direct script
_PLATFORM_DIR = str(Path(__file__).resolve().parents[1])
if _PLATFORM_DIR not in sys.path:
    sys.path.insert(0, _PLATFORM_DIR)

if __package__ and __package__.startswith("platform."):
    from platform.context.builder import ContextBuilder
    from platform.context.generalized_observer import build_evidence_snapshot_v2
    from platform.context.models import ComponentSnapshot, ContextBundle, EvidenceItem, ObservedEdge, WorkloadContext, parse_utc, utc_iso
    from platform.context.store import BundleStore
    from platform.policy.lab_gate import is_lab_repair_enabled
    from platform.policy.policy_v2 import PolicyEvaluationContext, evaluate_policy_v2
    from platform.ranking.features import compute_local_anomaly_z
    from platform.ranking.generalized_engine import diagnose_generalized_incident
    from platform.ranking.generalized_ml import load_generalized_artifact
    from platform.ranking.models import load_model_artifact
    from platform.ranking.ranker import rank_incident_mechanisms
    from platform.ranking.rules import ExpertRuleRanker
    from platform.ranking.schema import AbstentionPolicy, CandidateScore, CausalChain, DiagnosisResult
    from platform.shared.contracts_v2 import EvidenceSnapshotV2
    from platform.shared.heartbeat import FunctionalHeartbeat
    from platform.shared.models import sha256_hex
    from platform.shared.notifications import dispatch_pending_deliveries, enqueue_incident_notification
    from platform.shared.outbox import claim_next_durable_job, enqueue_durable_job, finish_durable_job, finish_durable_job_in_tx
    from platform.shared.registry import get_action_contract
    from platform.shared.security import redact_dict
    from platform.worker.detection.generalized_detector import evaluate_generalized_sli_window
    from platform.worker.observer_loop import _collect_app_signals_from_sources, observe_registered_applications_once
    from platform.worker.graph.dependency import analyze_dependency_graph
    from platform.worker.investigation.agent import AgentInvestigationResult, BoundedInvestigationAgent
    from platform.worker.retrieval.retriever import HybridRetriever
else:
    from context.builder import ContextBuilder
    from context.generalized_observer import build_evidence_snapshot_v2
    from context.models import ComponentSnapshot, ContextBundle, EvidenceItem, ObservedEdge, WorkloadContext, parse_utc, utc_iso
    from context.store import BundleStore
    from policy.lab_gate import is_lab_repair_enabled
    from policy.policy_v2 import PolicyEvaluationContext, evaluate_policy_v2
    from ranking.features import compute_local_anomaly_z
    from ranking.generalized_engine import diagnose_generalized_incident
    from ranking.generalized_ml import load_generalized_artifact
    from ranking.models import load_model_artifact
    from ranking.ranker import rank_incident_mechanisms
    from ranking.rules import ExpertRuleRanker
    from ranking.schema import AbstentionPolicy, CandidateScore, CausalChain, DiagnosisResult
    from shared.contracts_v2 import EvidenceSnapshotV2
    from shared.heartbeat import FunctionalHeartbeat
    from shared.models import sha256_hex
    from shared.notifications import dispatch_pending_deliveries, enqueue_incident_notification
    from shared.outbox import claim_next_durable_job, enqueue_durable_job, finish_durable_job, finish_durable_job_in_tx
    from shared.registry import get_action_contract
    from shared.security import redact_dict
    from worker.detection.generalized_detector import evaluate_generalized_sli_window
    from worker.observer_loop import _collect_app_signals_from_sources, observe_registered_applications_once
    from worker.graph.dependency import analyze_dependency_graph
    from worker.investigation.agent import AgentInvestigationResult, BoundedInvestigationAgent
    from worker.retrieval.retriever import HybridRetriever

# Pre-claim sweep: terminalize expired RUNNING jobs that exhausted max_attempts (BR-10 / A05)
SWEEP_EXPIRED_EXHAUSTED_JOBS_SQL = """
WITH exhausted AS (
    SELECT job_id, incident_id
    FROM analysis_jobs
    WHERE state = 'RUNNING'
      AND lease_until_utc < NOW()
      AND attempts >= max_attempts
    FOR UPDATE SKIP LOCKED
)
UPDATE analysis_jobs j
SET state = 'DEAD_LETTER',
    lease_owner = NULL,
    lease_until_utc = NULL,
    error_code = COALESCE(j.error_code, 'LEASE_EXPIRED_MAX_ATTEMPTS'),
    updated_at_utc = NOW()
FROM exhausted
WHERE j.job_id = exhausted.job_id
RETURNING j.job_id, j.incident_id;
"""

# Exact durable job claim query from docs/10 §10.4 (excludes jobs already committed in analysis_runs)
CLAIM_NEXT_JOB_SQL = """
WITH next_job AS (
    SELECT j0.job_id
    FROM analysis_jobs j0
    WHERE (
            (j0.state = 'QUEUED')
         OR (j0.state = 'RUNNING' AND j0.lease_until_utc < NOW() AND j0.attempts < j0.max_attempts)
          )
      AND NOT EXISTS (SELECT 1 FROM analysis_runs ar WHERE ar.job_id = j0.job_id)
    ORDER BY j0.created_at_utc ASC
    FOR UPDATE SKIP LOCKED
    LIMIT 1
)
UPDATE analysis_jobs j
SET state = 'RUNNING',
    attempts = j.attempts + 1,
    lease_owner = $1,
    lease_until_utc = NOW() + INTERVAL '60 seconds',
    updated_at_utc = NOW()
FROM next_job
WHERE j.job_id = next_job.job_id
RETURNING j.*;
"""


class LeaseLostError(RuntimeError):
    """Raised when a worker's `(job_id, lease_owner, attempts)` fence fails before commit."""


def is_retryable_job_error(exc: BaseException) -> bool:
    """Classify transient network/timeout/DB/HTTP-5xx-429 failures as retryable (BR-10 / A05)."""
    if isinstance(exc, (TimeoutError, asyncio.TimeoutError, ConnectionError, OSError)):
        return True
    try:
        import httpx

        if isinstance(exc, (httpx.TimeoutException, httpx.TransportError)):
            return True
        if isinstance(exc, httpx.HTTPStatusError) and (
            exc.response.status_code == 429 or exc.response.status_code >= 500
        ):
            return True
    except ImportError:
        pass
    try:
        import asyncpg

        if isinstance(
            exc,
            (
                asyncpg.PostgresConnectionError,
                asyncpg.TooManyConnectionsError,
                asyncpg.DeadlockDetectedError,
                asyncpg.SerializationError,
                asyncpg.CannotConnectNowError,
            ),
        ):
            return True
    except ImportError:
        pass
    return False


def summarize_bundle_coverage(bundle: ContextBundle) -> dict[str, str]:
    """Aggregate per-modality worst/best status into a flat `{modality: status}` summary for ops_db."""
    rank_order = {"AVAILABLE": 3, "PARTIAL": 2, "STALE": 1, "UNAVAILABLE": 0}
    best: dict[str, str] = {}
    for cov in bundle.coverage:
        prev = best.get(cov.modality)
        if prev is None or rank_order.get(cov.status, 0) > rank_order.get(prev, 0):
            best[cov.modality] = cov.status
    return best


_MECHANISM_DEFAULT_ACTION: dict[str, str] = {
    "APP-01": "A6-NAT-001",
    "APP-02": "A6-ACT-001",
    "APP-04": "A6-ACT-002",
    "APP-05": "A6-ACT-002",
    "RES-01": "A6-ACT-004",
    "RES-02": "A6-ACT-004",
    "RES-03": "A6-ACT-004",
    "RES-04": "A6-ACT-004",
    "RES-05": "A6-NAT-002",
    "STO-02": "A6-ACT-019",
    "STO-03": "A6-ACT-019",
    "NET-04": "A6-ACT-012",
    "K8S-01": "A6-NAT-001",
    "K8S-02": "A6-ACT-001",
    "K8S-03": "A6-ACT-013",
    "K8S-04": "A6-ACT-004",
    "K8S-05": "A6-NAT-002",
    "K8S-06": "A6-ACT-001",
    "K8S-07": "A6-ACT-019",
    "TRF-01": "A6-NAT-003",
    "TRF-02": "A6-ACT-004",
    "TRF-03": "A6-ACT-007",
    "TRF-04": "A6-ACT-006",
    "DEP-01": "A6-ACT-019",
    "DEP-02": "A6-ACT-019",
    "DB-01": "A6-ACT-009",
    "DB-02": "A6-ACT-019",
    "DB-03": "A6-ACT-019",
    "EXT-01": "A6-ACT-019",
    "OBS-01": "A6-ACT-016",
    "OBS-02": "A6-ACT-016",
    "OBS-03": "A6-ACT-019",
    "PLT-01": "A6-ACT-016",
    "PLT-02": "A6-ACT-015",
    "SEC-01": "A6-ACT-019",
    "SEC-02": "A6-ACT-019",
    "SEC-03": "A6-ACT-019",
    "UNK-01": "A6-ACT-019",
}


def select_action_for_hypothesis(catalogue_id: str, submechanism: str = "") -> str:
    """Deterministically map a generalized failure mechanism & submechanism to an A6 action contract."""
    sub = submechanism.lower()
    if catalogue_id == "NET-03":
        if "service/discovery" in sub:
            return "A6-ACT-014"
        if "policy" in sub:
            return "A6-ACT-018"
        return "A6-ACT-019"
    if catalogue_id in ("NET-01", "NET-02"):
        if "policy" in sub:
            return "A6-ACT-018"
        if "endpoint" in sub:
            return "A6-ACT-014"
        return "A6-ACT-008"
    if catalogue_id == "APP-03":
        if "db" in sub:
            return "A6-ACT-009"
        if "queue" in sub:
            return "A6-ACT-007"
        return "A6-ACT-004"
    if catalogue_id == "STO-01":
        return "A6-ACT-010" if "volume byte" in sub else "A6-ACT-011"
    return _MECHANISM_DEFAULT_ACTION.get(catalogue_id, "A6-ACT-019")


def _normalize_context_digest(raw_digest: str) -> str:
    d = raw_digest.strip()
    if d.startswith("sha256:") and len(d) == 71:
        return d
    hex_part = d[7:] if d.startswith("sha256:") else d
    hex_part = (hex_part + ("0" * 64))[:64]
    return f"sha256:{hex_part}"


def _map_evidence_modality(signal_type: str) -> str:
    if signal_type in ("metric", "log", "trace", "k8s_event", "db_stat"):
        return signal_type
    if signal_type == "k8s_change":
        return "k8s_event"
    return "metric"


def _map_policy_decision_label(pol_decision: str, *, is_non_executable: bool) -> str:
    if pol_decision == "OBSERVE_ONLY":
        return "OBSERVE_ONLY"
    if pol_decision.startswith("BLOCKED"):
        return "BLOCKED"
    if pol_decision == "RECOMMENDED":
        return "RECOMMENDED"
    if pol_decision == "AWAITING_APPROVAL":
        return "BLOCKED" if is_non_executable else "ESCALATED"
    # Operational dispatch is disabled in Phase A; never mark worker-evaluated proposals ELIGIBLE
    return "OBSERVE_ONLY"


class IntelligenceWorker:
    """Executes ContextBuilder -> MechanismRanker -> HybridRAG -> OptionalOllamaAgent -> PolicyPlanner."""

    def __init__(
        self,
        *,
        ops_db_dsn: str | None = None,
        context_builder: ContextBuilder | None = None,
        bundle_store: BundleStore | None = None,
        retriever: HybridRetriever | None = None,
        agent: BoundedInvestigationAgent | None = None,
        model_path: str | None = None,
        generalized_artifact_dir: str | Path | None = None,
        worker_id: str | None = None,
        knowledge_dir: str | Path = "knowledge",
        hgb_shadow_enabled: bool | None = None,
    ) -> None:
        self.ops_db_dsn = ops_db_dsn or os.getenv("OPS_DB_DSN") or os.getenv("OPS_DB_URL")
        self.context_builder = context_builder or ContextBuilder()
        self.bundle_store = bundle_store or BundleStore()
        self.retriever = retriever or HybridRetriever(knowledge_dir=knowledge_dir)
        self.agent = agent or BoundedInvestigationAgent()
        self.policy = AbstentionPolicy()
        self.worker_id = worker_id or f"worker-{socket.gethostname()}-{os.getpid()}"
        artifact = model_path or os.getenv("RANKER_MODEL_PATH")
        self.model = load_model_artifact(artifact) if artifact and Path(artifact).exists() else ExpertRuleRanker()
        gen_dir = Path(
            generalized_artifact_dir
            or os.getenv("GENERALIZED_MODEL_DIR")
            or Path(__file__).resolve().parents[1] / "ranking" / "artifacts" / "generalized_v2"
        )
        self.generalized_model = load_generalized_artifact(gen_dir) if (gen_dir / "model.joblib").exists() else None
        self.hgb_shadow_enabled = hgb_shadow_enabled
        self.heartbeat = FunctionalHeartbeat("intelligence-worker", stall_threshold_seconds=90.0)
        self._db_pool: Any | None = None
        self._bg_tasks: set[asyncio.Task[Any]] = set()
        self._investigation_sem: asyncio.Semaphore | None = None

    async def process_one_generalized_job(self, conn: Any) -> dict[str, Any] | None:
        """AUD-04 / Phase A: Claim one `DIAGNOSE_GENERALIZED_V2` job -> persist analysis, evidence-linked recommendation, observe-only policy decision & VERIFY_RECOVERY_V2 observation job."""
        t0 = time.monotonic()
        job = await claim_next_durable_job(
            conn, worker_id=self.worker_id, job_type="DIAGNOSE_GENERALIZED_V2", lease_seconds=60
        )
        if not job:
            return None
        payload = job["payload_json"]
        while isinstance(payload, str):
            payload = json.loads(payload)
        inc_id = str(payload.get("incident_id") or job["aggregate_id"])
        signals = payload.get("signals_by_entity") or {}
        edges = [tuple(e) for e in (payload.get("dependency_edges") or []) if len(e) == 2]
        raw_items = payload.get("raw_items") or []
        now = parse_utc(payload.get("analysis_cutoff_utc")) if payload.get("analysis_cutoff_utc") else datetime.now(timezone.utc)
        win_start = parse_utc(payload.get("window_start_utc")) if payload.get("window_start_utc") else (now - timedelta(seconds=60))
        win_end = parse_utc(payload.get("window_end_utc")) if payload.get("window_end_utc") else now
        for ri in raw_items:
            for tk in ("event_time_utc", "observed_time_utc", "ingested_time_utc"):
                if isinstance(ri.get(tk), str):
                    ri[tk] = parse_utc(ri[tk])
        try:
            inc = await conn.fetchrow(
                """
                SELECT i.*, COALESCE(m.namespace, 'app-workload') AS app_namespace,
                       COALESCE(m.cluster_name, 'cls-local-01') AS app_cluster_id
                FROM incidents i
                LEFT JOIN monitored_apps m ON m.app_id = i.app_id
                WHERE i.incident_id = $1::uuid
                """,
                inc_id,
            )
            if inc is None:
                raise RuntimeError(f"Incident {inc_id} not found for durable job {job['job_id']}")
            inc_dict = dict(inc)

            app_id = str(payload.get("app_id") or inc_dict["app_id"])
            cluster_id = str(payload.get("cluster_id") or inc_dict.get("app_cluster_id") or "cls-local-01")
            namespace = str(payload.get("namespace") or inc_dict.get("app_namespace") or "app-workload")
            if not edges:
                edge_rows = await conn.fetch(
                    "SELECT source_service, target_service FROM topology_edges WHERE app_id = $1 ORDER BY source_service, target_service",
                    app_id,
                )
                edges = [(str(r["source_service"]), str(r["target_service"])) for r in edge_rows]

            snapshot_id = str(payload.get("snapshot_id") or payload.get("fallback_snapshot_id") or f"snap-w-{job['job_id']}")
            source_health = (
                payload.get("source_health")
                or payload.get("fallback_source_health")
                or {"metrics": "AVAILABLE" if (signals or raw_items) else "UNAVAILABLE"}
            )

            if payload.get("refresh_live_telemetry") and not raw_items and not signals:
                svc_rows = await conn.fetch(
                    "SELECT service_id, logical_name, component_type, k8s_uid, replicas_ready FROM services WHERE app_id = $1 ORDER BY logical_name",
                    app_id,
                )
                prom_url = os.getenv("PROMETHEUS_URL")
                if prom_url or os.getenv("LOKI_URL") or os.getenv("TEMPO_URL"):
                    live_sigs, live_items, live_sh, _, _ = await _collect_app_signals_from_sources(
                        app_id=app_id,
                        namespace=namespace,
                        services=[dict(r) for r in svc_rows],
                        prometheus_url=prom_url,
                        loki_url=os.getenv("LOKI_URL"),
                        tempo_url=os.getenv("TEMPO_URL"),
                        now_utc=win_end,
                        app_db_ro_dsn=os.getenv("APP_DB_RO_DSN") or os.getenv("APP_DB_URL"),
                        db_cutoff_utc=now,
                    )
                    has_active_live_degradation = any(
                        float(v.get("sli_degraded", 0.0)) >= 0.5
                        or float(v.get("queue_depth", 0.0)) > 0.0
                        or float(v.get("dns_fault", 0.0)) >= 0.5
                        or float(v.get("error_rate", 0.0)) > 0.05
                        or float(v.get("db_lock_waiters", 0.0)) > 0.0
                        or float(v.get("p95_latency_ms", 0.0)) > 500.0
                        or float(v.get("cpu_util", 0.0)) > 0.8
                        for v in live_sigs.values()
                    )
                    has_fallback = bool(payload.get("fallback_snapshot_id") or payload.get("fallback_signals_by_entity"))
                    if live_items and (has_active_live_degradation or not has_fallback) and any(bool(v) for v in live_sigs.values()):
                        signals = live_sigs
                        raw_items = live_items
                        source_health = live_sh
                        snapshot_id = f"snap-reanalyze-{job['job_id']}"
                if not raw_items and isinstance(payload.get("fallback_signals_by_entity"), dict):
                    signals = payload["fallback_signals_by_entity"]

            snap: EvidenceSnapshotV2 | None = None
            if raw_items:
                snap = build_evidence_snapshot_v2(
                    snapshot_id=snapshot_id,
                    incident_id=inc_id,
                    application_id=app_id,
                    cluster_id=cluster_id,
                    window_start_utc=win_start,
                    window_end_utc=win_end,
                    analysis_cutoff_utc=now,
                    source_health=source_health,
                    raw_items=raw_items,
                )
            elif snapshot_id:
                snap_row = await conn.fetchrow(
                    """
                    SELECT snapshot_id, analysis_cutoff_utc, window_start_utc, window_end_utc,
                           source_health_json, evidence_items_json
                    FROM evidence_snapshots
                    WHERE snapshot_id = $1
                    """,
                    snapshot_id,
                )
                if snap_row is not None:
                    raw_snap_items = snap_row["evidence_items_json"]
                    while isinstance(raw_snap_items, str):
                        raw_snap_items = json.loads(raw_snap_items)
                    raw_sh = snap_row["source_health_json"]
                    while isinstance(raw_sh, str):
                        raw_sh = json.loads(raw_sh)
                    if isinstance(raw_sh, dict) and raw_sh:
                        source_health = raw_sh
                    if raw_snap_items:
                        for ri in raw_snap_items:
                            for tk in ("event_time_utc", "observed_time_utc", "ingested_time_utc"):
                                if isinstance(ri.get(tk), str):
                                    ri[tk] = parse_utc(ri[tk])
                        snap = build_evidence_snapshot_v2(
                            snapshot_id=snapshot_id,
                            incident_id=inc_id,
                            application_id=app_id,
                            cluster_id=cluster_id,
                            window_start_utc=parse_utc(snap_row["window_start_utc"]),
                            window_end_utc=parse_utc(snap_row["window_end_utc"]),
                            analysis_cutoff_utc=parse_utc(snap_row["analysis_cutoff_utc"]),
                            source_health=source_health,
                            raw_items=raw_snap_items,
                        )
                        if not signals:
                            for it in snap.evidence_items:
                                if it.availability not in ("UNAVAILABLE", "UNSUPPORTED", "STALE") and isinstance(
                                    it.value, (int, float, bool)
                                ):
                                    signals.setdefault(it.entity_uid, {})[it.measure] = it.value

            max_cpu = max((float(v.get("cpu_util", 0.2)) for v in signals.values()), default=0.2)
            tele_avail = source_health.get("metrics") in ("AVAILABLE", "PARTIAL")
            sli_eval = evaluate_generalized_sli_window(
                sli_degraded=any(float(v.get("sli_degraded", 0.0)) >= 0.5 for v in signals.values()),
                consecutive_breach_windows=2 if signals else 0,
                offered_rps=float(payload.get("offered_rps", 20.0)),
                baseline_rps=float(payload.get("baseline_rps", 20.0)),
                cpu_util=max_cpu,
                saturation_headroom=max(0.0, 1.0 - max_cpu),
                telemetry_available=tele_avail,
                active_incident_open=True,
            )
            diag = self.diagnose_generalized(
                incident_id=inc_id,
                snapshot=snap,
                signals_by_entity=signals or None,
                dependency_edges=edges or None,
                analysis_cutoff_utc=now,
            )
            duration_ms = int((time.monotonic() - t0) * 1000)
            analysis_id: str | None = None
            rec_id: str | None = None
            rec_action_id: str | None = None
            policy_decision_id: str | None = None
            policy_decision_label: str | None = None
            verify_job_id: str | None = None

            async with conn.transaction():
                fenced_ok = await finish_durable_job_in_tx(
                    conn,
                    job_id=str(job["job_id"]),
                    lease_owner=self.worker_id,
                    lease_generation=int(job["lease_generation"]),
                    success=True,
                )
                if not fenced_ok:
                    return {
                        "job_id": str(job["job_id"]),
                        "incident_id": inc_id,
                        "status": "LEASE_LOST",
                        "abstained": True,
                        "fenced_out": True,
                    }
                already = await conn.fetchval(
                    """
                    SELECT EXISTS(
                        SELECT 1 FROM incident_timeline
                        WHERE incident_id = $1::uuid
                          AND event_type = 'WORKER_DIAGNOSED_V2'
                          AND payload_json->>'job_id' = $2
                    )
                    """,
                    inc_id,
                    str(job["job_id"]),
                )
                existing_ana = await conn.fetchval(
                    "SELECT analysis_id FROM analysis_runs WHERE durable_job_id = $1::uuid",
                    str(job["job_id"]),
                )
                if not already and existing_ana is None:
                    if snap is not None:
                        await conn.execute(
                            """
                            INSERT INTO evidence_snapshots (
                                snapshot_id, incident_id, analysis_cutoff_utc, window_start_utc, window_end_utc,
                                manifest_sha256, replay_class, materialization_status, source_health_json, evidence_items_json
                            )
                            VALUES ($1, $2::uuid, $3, $4, $5, $6, $7, 'DEGRADED_LOCAL_ONLY', $8::jsonb, $9::jsonb)
                            ON CONFLICT (snapshot_id) DO NOTHING
                            """,
                            snap.snapshot_id,
                            inc_id,
                            snap.analysis_cutoff_utc,
                            snap.window_start_utc,
                            snap.window_end_utc,
                            snap.manifest_sha256,
                            snap.replay_class,
                            json.dumps(snap.source_health),
                            json.dumps([it.model_dump(mode="json") for it in snap.evidence_items], default=str),
                        )

                    primary_hyp = next(
                        (h for h in diag.hypotheses if h.catalogue_id != "CON-01"),
                        diag.hypotheses[0] if diag.hypotheses else None,
                    )
                    analysis_id = str(uuid.uuid4())
                    await self._ensure_model_version_row(
                        conn,
                        model_id=diag.model_version_id,
                        algorithm=str(diag.provenance.get("ranker_backend") or "generalized_subcase_engine_v2"),
                        feature_schema=str(diag.provenance.get("feature_schema") or "generalized_v2"),
                    )
                    aff_comp = (primary_hyp.entity_id if primary_hyp else app_id)[:64]
                    orig_comp = None if diag.abstained else (primary_hyp.entity_id[:64] if primary_hyp else None)
                    fail_mech = (primary_hyp.catalogue_id if primary_hyp else "UNK-01")[:64]
                    prob_cause = (
                        f"{fail_mech}: {primary_hyp.submechanism}"
                        if primary_hyp
                        else (diag.abstention_reason or "INSUFFICIENT_EVIDENCE")
                    )
                    ctx_digest = _normalize_context_digest(str(diag.provenance.get("context_digest") or ("0" * 64)))
                    await conn.execute(
                        """
                        INSERT INTO analysis_runs (
                            analysis_id, incident_id, job_id, durable_job_id, model_version_id, decision,
                            affected_component, originating_component, failure_mechanism, probable_cause,
                            abstention_reasons, context_digest, bundle_s3_uri, bundle_export_state,
                            coverage_summary, contradictions_json, analysis_cutoff_utc, duration_ms,
                            if_backend, embedding_backend
                        )
                        VALUES (
                            $1::uuid, $2::uuid, NULL, $3::uuid, $4, $5,
                            $6, $7, $8, $9,
                            $10, $11, $12, $13,
                            $14::jsonb, $15::jsonb, $16, $17,
                            $18, $19
                        )
                        """,
                        analysis_id,
                        inc_id,
                        str(job["job_id"]),
                        diag.model_version_id,
                        "INSUFFICIENT_EVIDENCE" if diag.abstained else "DIAGNOSED",
                        aff_comp,
                        orig_comp,
                        fail_mech,
                        prob_cause,
                        [diag.abstention_reason] if diag.abstention_reason else [],
                        ctx_digest,
                        f"pg://evidence_snapshots/{snap.snapshot_id}" if snap is not None else "pg://evidence_snapshots/none",
                        "EXPORTED" if snap is not None else "PENDING",
                        json.dumps(source_health),
                        json.dumps([c.model_dump(mode="json") for c in snap.evidence_conflicts]) if snap is not None else "[]",
                        diag.analysis_cutoff_utc,
                        duration_ms,
                        "heuristic_proxy" if tele_avail else "unavailable",
                        self.retriever.embedder.backend,
                    )

                    if snap is not None:
                        seen_eids: set[str] = set()
                        for it in snap.evidence_items:
                            if it.evidence_id in seen_eids:
                                continue
                            seen_eids.add(it.evidence_id)
                            await conn.execute(
                                """
                                INSERT INTO evidence_items (
                                    analysis_id, evidence_id, group_id, modality, component_uid,
                                    measure, unit, value_text, event_utc, first_seen_utc, source_ref, trace_id
                                )
                                VALUES (
                                    $1::uuid, $2, $3, $4, $5,
                                    $6, $7, $8, $9, $10, $11, $12
                                )
                                ON CONFLICT (analysis_id, evidence_id) DO NOTHING
                                """,
                                analysis_id,
                                it.evidence_id[:64],
                                f"grp_{it.entity_uid}_{it.measure}"[:64],
                                _map_evidence_modality(it.signal_type),
                                it.entity_uid[:64],
                                it.measure[:64],
                                (it.unit or "ratio")[:32],
                                None if it.value is None else str(it.value),
                                parse_utc(it.event_time_utc),
                                parse_utc(it.observed_time_utc),
                                it.source,
                                None,
                            )

                    entity_cache: dict[str, Any] = {}
                    primary_hyp_id: str | None = None
                    seen_cands: set[tuple[str, str]] = set()
                    for hyp in diag.hypotheses:
                        if hyp.entity_id not in entity_cache:
                            entity_cache[hyp.entity_id] = await conn.fetchval(
                                """
                                SELECT entity_id FROM entities
                                WHERE cluster_id = $1 AND namespace = $2 AND name = $3
                                ORDER BY last_seen_utc DESC LIMIT 1
                                """,
                                cluster_id,
                                namespace,
                                hyp.entity_id,
                            )
                        ent_uuid = entity_cache[hyp.entity_id]
                        hyp_uuid = str(uuid.uuid4())
                        if primary_hyp is not None and hyp is primary_hyp:
                            primary_hyp_id = hyp_uuid
                        await conn.execute(
                            """
                            INSERT INTO hypotheses (
                                hypothesis_id, analysis_id, entity_id, entity_name, catalogue_id,
                                submechanism, rank, ranking_score, calibrated_probability,
                                support_state, unsupported_reason, supporting_evidence_ids,
                                counter_evidence_ids, missing_evidence, conflict_ids
                            )
                            VALUES (
                                $1::uuid, $2::uuid, $3, $4, $5,
                                $6, $7, $8, $9,
                                $10, $11, $12,
                                $13, $14, $15
                            )
                            """,
                            hyp_uuid,
                            analysis_id,
                            ent_uuid,
                            hyp.entity_id[:128],
                            hyp.catalogue_id,
                            hyp.submechanism[:96],
                            int(hyp.rank),
                            round(float(hyp.ranking_score), 4),
                            round(float(hyp.calibrated_probability), 4) if hyp.calibrated_probability is not None else None,
                            hyp.support_state,
                            hyp.unsupported_reason,
                            list(hyp.supporting_evidence_ids or []),
                            list(hyp.counter_evidence_ids or []),
                            list(hyp.missing_evidence or []),
                            list(hyp.conflict_ids or []),
                        )
                        cand_key = (hyp.entity_id[:64], hyp.catalogue_id[:64])
                        if cand_key not in seen_cands:
                            seen_cands.add(cand_key)
                            await conn.execute(
                                """
                                INSERT INTO candidate_rankings (
                                    analysis_id, component_uid, mechanism_id, rank_pos, ranking_score,
                                    rule_score, coverage, corroborating_modalities, contradiction_score,
                                    feature_attributions, supporting_evidence_ids, contradicting_evidence_ids
                                )
                                VALUES (
                                    $1::uuid, $2, $3, $4, $5,
                                    $6, $7, $8, $9,
                                    $10::jsonb, $11, $12
                                )
                                ON CONFLICT (analysis_id, component_uid, mechanism_id) DO NOTHING
                                """,
                                analysis_id,
                                cand_key[0],
                                cand_key[1],
                                int(hyp.rank),
                                round(float(hyp.ranking_score), 4),
                                round(float(hyp.ranking_score), 4),
                                1.0 if hyp.supporting_evidence_ids else 0.0,
                                1,
                                1.0 if hyp.conflict_ids else 0.0,
                                json.dumps({"submechanism": hyp.submechanism, "support_state": hyp.support_state}),
                                list(hyp.supporting_evidence_ids or []),
                                list(hyp.counter_evidence_ids or []),
                            )

                    lab_enabled = is_lab_repair_enabled()
                    dispatch_mode_label = "TEST_ONLY" if lab_enabled else "DISABLED"
                    if not diag.abstained and primary_hyp is not None:
                        rec_action_id = select_action_for_hypothesis(primary_hyp.catalogue_id, primary_hyp.submechanism)
                        contract_row = await conn.fetchrow(
                            """
                            SELECT contract_id, version, schema_hash, disposition, executable
                            FROM action_contract_versions
                            WHERE contract_id = $1 AND version = 'v2.0'
                            LIMIT 1
                            """,
                            rec_action_id,
                        )
                        act_meta = get_action_contract(rec_action_id) or {}
                        supp_eids = list(primary_hyp.supporting_evidence_ids or [])
                        if not supp_eids and snap is not None:
                            supp_eids = sorted(
                                it.evidence_id for it in snap.evidence_items if it.entity_uid == primary_hyp.entity_id
                            )
                        disposition = (
                            str(contract_row["disposition"])
                            if contract_row is not None
                            else str(act_meta.get("disposition", "RECOMMEND_ESCALATE_ONLY"))
                        )
                        executable = (
                            bool(contract_row["executable"])
                            if contract_row is not None
                            else bool(act_meta.get("executable_contract_supported", False))
                        )
                        action_dispatch_label = dispatch_mode_label if (lab_enabled and executable) else "DISABLED"
                        proposed_diff = {
                            "target_entity": primary_hyp.entity_id,
                            "catalogue_id": primary_hyp.catalogue_id,
                            "submechanism": primary_hyp.submechanism,
                            "evidence_snapshot_id": snap.snapshot_id if snap is not None else None,
                            "supporting_evidence_ids": supp_eids,
                            "action_disposition": disposition,
                            "operational_dispatch": action_dispatch_label,
                            "rationale": f"{primary_hyp.catalogue_id} ({primary_hyp.submechanism}) on {primary_hyp.entity_id}",
                        }

                        pol_global = await conn.fetchrow(
                            "SELECT generation, mode, kill_switch FROM policy_generations WHERE scope_type = 'GLOBAL' AND scope_id = 'global' LIMIT 1"
                        )
                        pol_app = await conn.fetchrow(
                            "SELECT generation, mode, kill_switch FROM policy_generations WHERE scope_type = 'APPLICATION' AND scope_id = $1 LIMIT 1",
                            app_id,
                        )
                        sys_ctrl = await conn.fetchrow(
                            "SELECT automation_paused FROM system_controls WHERE control_key = 'global' LIMIT 1"
                        )
                        g_mode = str(pol_global["mode"]) if pol_global else "OBSERVE_ONLY"
                        a_mode = str(pol_app["mode"]) if pol_app else "OBSERVE_ONLY"
                        g_gen = int(pol_global["generation"]) if pol_global else 1
                        a_gen = int(pol_app["generation"]) if pol_app else 1
                        kill_global = (bool(pol_global["kill_switch"]) if pol_global else False) or (
                            bool(sys_ctrl["automation_paused"]) if sys_ctrl else False
                        )
                        kill_app = bool(pol_app["kill_switch"]) if pol_app else False
                        effective_gen = max(g_gen, a_gen)

                        pol_decision = evaluate_policy_v2(
                            PolicyEvaluationContext(
                                action_id=rec_action_id,
                                application_id=app_id,
                                tenant_id=str(inc_dict.get("tenant_id") or "tenant-default"),
                                target_entities=(primary_hyp.entity_id,),
                                proposed_diff=proposed_diff,
                                evidence_observed_utc=win_end,
                                now_utc=now,
                                global_mode="HUMAN_APPROVAL" if g_mode == "APPROVAL" else g_mode,
                                app_mode="HUMAN_APPROVAL" if a_mode == "APPROVAL" else a_mode,
                                kill_switch_global=kill_global,
                                kill_switch_app=kill_app,
                                policy_generation=effective_gen,
                                expected_policy_generation=effective_gen,
                                operational_dispatch=lab_enabled,
                                is_isolated_test_env=lab_enabled,
                            )
                        )
                        is_non_executable = (
                            not executable
                            or disposition in ("NATIVE_OBSERVE_ONLY", "BLOCKED_GENERICALLY", "RECOMMEND_ESCALATE_ONLY")
                        )
                        policy_decision_label = _map_policy_decision_label(
                            pol_decision.decision, is_non_executable=is_non_executable
                        )
                        rec_status = (
                            "BLOCKED"
                            if (is_non_executable or pol_decision.decision.startswith("BLOCKED"))
                            else "POLICY_PENDING"
                        )
                        rec_id = str(uuid.uuid4())
                        contract_hash = (
                            str(contract_row["schema_hash"])
                            if contract_row is not None
                            else sha256_hex(act_meta or {"action_id": rec_action_id})
                        )
                        await conn.execute(
                            """
                            INSERT INTO recommendations (
                                recommendation_id, incident_id, analysis_id, hypothesis_id,
                                action_id, contract_version, target_entity_id, proposed_diff_json,
                                risks, status, evidence_snapshot_id, supporting_evidence_ids
                            )
                            VALUES (
                                $1::uuid, $2::uuid, $3::uuid, $4::uuid,
                                $5, 'v2.0', $6, $7::jsonb,
                                $8, $9, $10, $11
                            )
                            """,
                            rec_id,
                            inc_id,
                            analysis_id,
                            primary_hyp_id,
                            rec_action_id,
                            entity_cache.get(primary_hyp.entity_id),
                            json.dumps(proposed_diff),
                            (
                                f"Isolated lab policy recommendation ({disposition}); dispatch={action_dispatch_label}."
                                if lab_enabled and executable
                                else f"Observe-only policy recommendation ({disposition}); operational dispatch disabled."
                            ),
                            rec_status,
                            snap.snapshot_id if snap is not None else None,
                            supp_eids,
                        )
                        policy_decision_id = str(uuid.uuid4())
                        await conn.execute(
                            """
                            INSERT INTO policy_decisions (
                                decision_id, recommendation_id, contract_hash, policy_generation,
                                decision, reasons
                            )
                            VALUES ($1::uuid, $2::uuid, $3, $4, $5, $6)
                            """,
                            policy_decision_id,
                            rec_id,
                            contract_hash,
                            effective_gen,
                            policy_decision_label,
                            list(pol_decision.reasons)
                            + (["OPERATIONAL_DISPATCH_TEST_ONLY"] if (lab_enabled and executable) else ["OPERATIONAL_DISPATCH_DISABLED"]),
                        )

                    verify_job_id, _ = await enqueue_durable_job(
                        conn,
                        dedupe_key=f"verify-obs-v2:{inc_id}:{job['job_id']}",
                        job_type="VERIFY_RECOVERY_V2",
                        aggregate_type="Incident",
                        aggregate_id=inc_id,
                        payload={
                            "incident_id": inc_id,
                            "app_id": app_id,
                            "analysis_id": analysis_id,
                            "recommendation_id": rec_id,
                            "action_id": rec_action_id,
                            "observation_only": not lab_enabled,
                            "operational_dispatch": dispatch_mode_label,
                            "scheduled_by": "intelligence-worker",
                            "source_job_id": str(job["job_id"]),
                        },
                        priority=80,
                        max_attempts=3,
                    )

                    await conn.execute(
                        """
                        INSERT INTO incident_timeline (incident_id, event_type, actor_identity, payload_json)
                        VALUES ($1::uuid, 'WORKER_DIAGNOSED_V2', 'intelligence-worker', $2::jsonb)
                        """,
                        inc_id,
                        json.dumps(
                            {
                                "job_id": str(job["job_id"]),
                                "analysis_id": analysis_id,
                                "recommendation_id": rec_id,
                                "policy_decision_id": policy_decision_id,
                                "policy_decision": policy_decision_label,
                                "verification_job_id": verify_job_id,
                                "operational_dispatch": dispatch_mode_label,
                                "diagnosis": diag.model_dump(mode="json"),
                                "sli_detection": sli_eval.__dict__,
                            },
                            default=str,
                        ),
                    )
                    next_v2_state = "CAUSE_UNKNOWN" if diag.abstained else "CAUSE_PROBABLE"
                    next_status = "ESCALATED" if diag.abstained else "ACTION_PENDING"
                    updated_inc = await conn.fetchrow(
                        """
                        UPDATE incidents
                        SET v2_state = $2::varchar,
                            status = $3::varchar,
                            state_version = state_version + 1
                        WHERE incident_id = $1::uuid
                          AND status IN ('OPEN', 'INVESTIGATING')
                        RETURNING incident_id
                        """,
                        inc_id,
                        next_v2_state,
                        next_status,
                    )
                    if updated_inc is not None:
                        await conn.execute(
                            """
                            INSERT INTO state_transitions (
                                aggregate, aggregate_id, previous_state, next_state, event,
                                actor_identity, guard_name, guard_decision, transaction_owner,
                                evidence_snapshot_id, metadata_json
                            )
                            VALUES (
                                'Incident', $1, $2, $3, $4,
                                'intelligence-worker', $5, TRUE, 'ops_worker',
                                $6, $7::jsonb
                            )
                            """,
                            inc_id,
                            str(inc_dict.get("v2_state") or "INVESTIGATING"),
                            next_v2_state,
                            "DIAGNOSIS_ABSTAINED" if diag.abstained else "DIAGNOSIS_COMPLETED",
                            "abstention_reason_recorded" if diag.abstained else "hypothesis_supported_and_not_abstained",
                            snap.snapshot_id if snap is not None else None,
                            json.dumps({"analysis_id": analysis_id, "recommendation_id": rec_id, "verification_job_id": verify_job_id}),
                        )
                    await enqueue_incident_notification(
                        conn,
                        incident_id=inc_id,
                        app_id=app_id,
                        event_type="INCIDENT_DIAGNOSED",
                        payload={
                            "incident_id": inc_id,
                            "app_id": app_id,
                            "analysis_id": analysis_id,
                            "failure_mechanism": fail_mech,
                            "abstained": diag.abstained,
                            "recommendation_id": rec_id,
                            "policy_decision": policy_decision_label,
                        },
                        dedupe_key=f"inc-diag:{inc_id}:{analysis_id}",
                    )
            if analysis_id is not None:
                try:
                    if __package__ and __package__.startswith("platform."):
                        from platform.worker.policy_hook import maybe_plan_generalized_remediation
                    else:
                        from worker.policy_hook import maybe_plan_generalized_remediation
                except ImportError:
                    maybe_plan_generalized_remediation = None
                if maybe_plan_generalized_remediation is not None:
                    try:
                        await maybe_plan_generalized_remediation(
                            conn=conn,
                            incident_id=inc_id,
                            app_id=app_id,
                            analysis_id=analysis_id,
                            recommendation_id=rec_id,
                            job_id=str(job["job_id"]),
                            diag=diag,
                            signals=signals,
                            snap=snap,
                            now=now,
                        )
                    except Exception as hook_exc:
                        print(
                            json.dumps(
                                {
                                    "ts_utc": utc_iso(datetime.now(timezone.utc)),
                                    "service": "intelligence-worker",
                                    "level": "ERROR",
                                    "event": "POLICY_HOOK_FAILED",
                                    "incident_id": inc_id,
                                    "error": str(hook_exc),
                                }
                            ),
                            flush=True,
                        )
            agent_status: str | None = None
            if analysis_id is not None:
                agent_status = await self._trigger_generalized_explanation(
                    conn=conn,
                    analysis_id=analysis_id,
                    inc_id=inc_id,
                    app_id=app_id,
                    inc_dict=inc_dict,
                    snap=snap,
                    diag=diag,
                    signals=signals,
                    edges=edges,
                    win_start=win_start,
                    win_end=win_end,
                    now=now,
                    offered_rps=float(payload.get("offered_rps", 20.0)),
                )
            self.heartbeat.mark_progress("DIAGNOSED_V2", job_id=str(job["job_id"]), db_ok=True)
            return {
                "job_id": str(job["job_id"]),
                "incident_id": inc_id,
                "analysis_id": analysis_id,
                "recommendation_id": rec_id,
                "policy_decision_id": policy_decision_id,
                "policy_decision": policy_decision_label,
                "verification_job_id": verify_job_id,
                "agent_status": agent_status,
                "operational_dispatch": dispatch_mode_label,
                "status": diag.status,
                "abstained": diag.abstained,
            }
        except Exception as exc:
            await finish_durable_job(
                conn,
                job_id=str(job["job_id"]),
                lease_owner=self.worker_id,
                lease_generation=int(job["lease_generation"]),
                success=False,
                error_class="TRANSIENT" if is_retryable_job_error(exc) else "PERMANENT",
                error_message=str(exc),
            )
            raise

    @staticmethod
    def _build_generalized_investigation_inputs(
        *,
        inc_id: str,
        app_id: str,
        inc_dict: dict[str, Any],
        snap: EvidenceSnapshotV2 | None,
        diag: Any,
        signals: dict[str, dict[str, Any]],
        edges: list[tuple[str, str]],
        win_start: datetime,
        win_end: datetime,
        now: datetime,
        offered_rps: float,
    ) -> tuple[ContextBundle, DiagnosisResult, Any]:
        """Adapt generalized DiagnosisV2 + EvidenceSnapshotV2 into bounded investigation inputs."""
        primary_hyp = next(
            (h for h in diag.hypotheses if h.catalogue_id != "CON-01"),
            diag.hypotheses[0] if diag.hypotheses else None,
        )
        aff_comp = (primary_hyp.entity_id if primary_hyp else app_id)[:64]
        orig_comp = None if diag.abstained else (primary_hyp.entity_id[:64] if primary_hyp else None)
        fail_mech = (primary_hyp.catalogue_id if primary_hyp else "UNK-01")[:64]
        prob_cause = (
            f"{fail_mech}: {primary_hyp.submechanism}"
            if primary_hyp
            else (diag.abstention_reason or "INSUFFICIENT_EVIDENCE")
        )
        ctx_digest = _normalize_context_digest(str(diag.provenance.get("context_digest") or ("0" * 64)))
        symptom = str(redact_dict(inc_dict.get("trigger_symptom") or prob_cause))[:300]

        ev_items: list[EvidenceItem] = []
        comp_names: set[str] = set(signals.keys())
        for s, t in edges:
            comp_names.add(s)
            comp_names.add(t)
        if snap is not None:
            for it in snap.evidence_items:
                comp_names.add(it.entity_uid)
                val = redact_dict(it.value) if isinstance(it.value, (str, dict, list)) else it.value
                ev_items.append(
                    EvidenceItem(
                        evidence_id=it.evidence_id[:64],
                        group_id=f"grp_{it.entity_uid}_{it.measure}"[:64],
                        modality=_map_evidence_modality(it.signal_type),
                        component_uid=it.entity_uid[:64],
                        measure=it.measure[:64],
                        unit=(it.unit or "ratio")[:32],
                        value=val,
                        event_utc=utc_iso(parse_utc(it.event_time_utc)),
                        first_seen_utc=utc_iso(parse_utc(it.observed_time_utc)),
                        source_ref=it.source,
                    )
                )

        components = [
            ComponentSnapshot(
                component_uid=name[:64],
                component_type="database" if "postgres" in name else "service",
            )
            for name in sorted(comp_names)
            if name
        ]
        topo_edges = [
            ObservedEdge(
                caller=s[:64],
                callee=t[:64],
                sample_count=1,
                error_count=0,
                mean_wait_ratio=0.0,
                missing_server_span_rate=0.0,
                relation_type="SQL" if "postgres" in t else "HTTP",
            )
            for s, t in edges
        ]
        bundle = ContextBundle(
            incident_id=inc_id,
            app_id=app_id,
            operation=str(inc_dict.get("operation") or "continuous-observer"),
            window_start_utc=utc_iso(win_start),
            window_end_utc=utc_iso(win_end),
            analysis_cutoff_utc=utc_iso(now),
            observed_at_utc=utc_iso(win_end),
            trigger_symptom=symptom,
            workload_context=WorkloadContext(offered_rps=offered_rps, load_tier="med"),
            baseline_ref="generalized_v2",
            components=components,
            edges=topo_edges,
            evidence=ev_items,
            context_digest=ctx_digest,
        )
        ranked_cands = [
            CandidateScore(
                rank=int(h.rank),
                component=h.entity_id[:64],
                mechanism=h.catalogue_id[:64],
                ranking_score=float(h.ranking_score),
                coverage=1.0 if h.supporting_evidence_ids else 0.0,
                corroborating_modalities=1,
                contradiction_score=1.0 if h.conflict_ids else 0.0,
                supporting_evidence_ids=list(h.supporting_evidence_ids),
                contradicting_evidence_ids=list(h.counter_evidence_ids),
            )
            for h in diag.hypotheses
        ]
        diag_result = DiagnosisResult(
            decision="INSUFFICIENT_EVIDENCE" if diag.abstained else "DIAGNOSED",
            causal_chain=CausalChain(
                symptom=symptom,
                affected_component=aff_comp,
                originating_component=orig_comp,
                failure_mechanism=fail_mech,
                probable_underlying_cause=prob_cause,
            ),
            symptom=symptom,
            affected_component=aff_comp,
            originating_component=orig_comp,
            failure_mechanism=fail_mech,
            probable_underlying_cause=prob_cause,
            ranked_candidates=ranked_cands,
            abstention_reasons=[diag.abstention_reason] if diag.abstention_reason else [],
            model_version=diag.model_version_id,
            context_digest=ctx_digest,
        )
        local_z = compute_local_anomaly_z(bundle)
        graph_analysis = analyze_dependency_graph(bundle.components, bundle.edges, local_z)
        return bundle, diag_result, graph_analysis

    @staticmethod
    async def _upsert_agent_investigation(
        conn: Any,
        *,
        analysis_id: str,
        agent_res: AgentInvestigationResult,
    ) -> None:
        await conn.execute(
            """
            INSERT INTO agent_investigations (
                analysis_id, agent_status, model_name, hypotheses_json,
                cited_chunk_ids, operator_summary, citations_valid, tool_calls_used, elapsed_ms
            )
            VALUES ($1::uuid, $2, $3, $4::jsonb, $5, $6, $7, $8, $9)
            ON CONFLICT (analysis_id) DO UPDATE SET
                agent_status = EXCLUDED.agent_status,
                model_name = EXCLUDED.model_name,
                hypotheses_json = EXCLUDED.hypotheses_json,
                cited_chunk_ids = EXCLUDED.cited_chunk_ids,
                operator_summary = EXCLUDED.operator_summary,
                citations_valid = EXCLUDED.citations_valid,
                tool_calls_used = EXCLUDED.tool_calls_used,
                elapsed_ms = EXCLUDED.elapsed_ms
            """,
            analysis_id,
            agent_res.agent_status,
            agent_res.model_name,
            json.dumps(agent_res.hypotheses_json),
            agent_res.cited_chunk_ids,
            agent_res.operator_summary,
            agent_res.citations_valid,
            agent_res.tool_calls_used,
            agent_res.elapsed_ms,
        )

    def _build_no_tools_explanation_agent(self) -> BoundedInvestigationAgent:
        return BoundedInvestigationAgent(
            enabled=self.agent.enabled,
            ollama_url=self.agent.ollama_url,
            model_name=self.agent.model_name,
            auth_token=self.agent.auth_token,
            allow_tools=False,
            max_steps=1,
            max_tool_calls=0,
            max_output_tokens=256,
            deadline_s=self.agent.deadline_s,
        )

    async def _trigger_generalized_explanation(
        self,
        *,
        conn: Any,
        analysis_id: str,
        inc_id: str,
        app_id: str,
        inc_dict: dict[str, Any],
        snap: EvidenceSnapshotV2 | None,
        diag: Any,
        signals: dict[str, dict[str, Any]],
        edges: list[tuple[str, str]],
        win_start: datetime,
        win_end: datetime,
        now: datetime,
        offered_rps: float,
    ) -> str:
        """Run approved RAG retrieval + non-blocking async 4B explanation with deterministic fallback."""
        try:
            bundle, diag_result, graph_analysis = self._build_generalized_investigation_inputs(
                inc_id=inc_id,
                app_id=app_id,
                inc_dict=inc_dict,
                snap=snap,
                diag=diag,
                signals=signals,
                edges=edges,
                win_start=win_start,
                win_end=win_end,
                now=now,
                offered_rps=offered_rps,
            )
            is_blind = bool(inc_dict.get("is_blind_eval"))
            top_mechs = [c.mechanism for c in diag_result.ranked_candidates[:2]]
            comp_filter = [
                c for c in dict.fromkeys([diag_result.originating_component, diag_result.affected_component]) if c
            ]
            query_text = f"{diag_result.failure_mechanism} {diag_result.originating_component or ''} {bundle.trigger_symptom}"
            rag_result = await self.retriever.retrieve_from_db(
                conn,
                query_text,
                doc_types=["APPROVED_RUNBOOK"],
                mechanism_filter=top_mechs or None,
                component_filter=comp_filter or None,
                top_k=5,
                is_blind_eval=is_blind,
            )
            if not rag_result.chunks and top_mechs:
                rag_result = await self.retriever.retrieve_from_db(
                    conn,
                    query_text,
                    doc_types=["INFRA_POLICY_DOC"],
                    component_filter=comp_filter or None,
                    top_k=2,
                    is_blind_eval=is_blind,
                )
            exp_agent = self._build_no_tools_explanation_agent()

            if not exp_agent.enabled or self._db_pool is None:
                agent_res = await exp_agent.investigate(
                    bundle=bundle,
                    diagnosis=diag_result,
                    graph_analysis=graph_analysis,
                    retriever=self.retriever,
                    rag_result=rag_result,
                    db_conn=conn,
                    is_blind_eval=is_blind,
                )
                await self._upsert_agent_investigation(conn, analysis_id=analysis_id, agent_res=agent_res)
                return agent_res.agent_status

            pre_chunk_ids = [c.chunk_id for c in rag_result.chunks]
            fallback_res = AgentInvestigationResult(
                agent_status="UNAVAILABLE_FALLBACK",
                model_name=exp_agent.model_name,
                hypotheses_json=[],
                cited_chunk_ids=pre_chunk_ids,
                operator_summary=diag_result.probable_underlying_cause,
                citations_valid=False,
                citation_audit="ASYNC_PENDING",
                tool_calls_used=0,
                elapsed_ms=0,
            )
            await self._upsert_agent_investigation(conn, analysis_id=analysis_id, agent_res=fallback_res)

            sem = self._investigation_sem
            pool = self._db_pool

            async def _bg_explain() -> None:
                try:
                    if sem is not None:
                        async with sem:
                            res = await exp_agent.investigate(
                                bundle=bundle,
                                diagnosis=diag_result,
                                graph_analysis=graph_analysis,
                                retriever=self.retriever,
                                rag_result=rag_result,
                                db_conn=None,
                                is_blind_eval=is_blind,
                            )
                    else:
                        res = await exp_agent.investigate(
                            bundle=bundle,
                            diagnosis=diag_result,
                            graph_analysis=graph_analysis,
                            retriever=self.retriever,
                            rag_result=rag_result,
                            db_conn=None,
                            is_blind_eval=is_blind,
                        )
                    async with pool.acquire() as bg_conn:
                        await self._upsert_agent_investigation(bg_conn, analysis_id=analysis_id, agent_res=res)
                except Exception:
                    pass

            task = asyncio.create_task(_bg_explain())
            self._bg_tasks.add(task)
            task.add_done_callback(self._bg_tasks.discard)
            return "ASYNC_STARTED"
        except Exception:
            return "UNAVAILABLE_FALLBACK"

    def diagnose_generalized(
        self,
        *,
        incident_id: str,
        snapshot: Any = None,
        signals_by_entity: dict[str, dict[str, Any]] | None = None,
        dependency_edges: list[tuple[str, str]] | None = None,
        analysis_cutoff_utc: datetime | None = None,
        hgb_shadow_enabled: bool | None = None,
    ) -> Any:
        """Run generalized W6/W7 diagnosis fused with the SHA-256 verified ML artifact."""
        shadow_flag = self.hgb_shadow_enabled if hgb_shadow_enabled is None else hgb_shadow_enabled
        return diagnose_generalized_incident(
            incident_id=incident_id,
            snapshot=snapshot,
            signals_by_entity=signals_by_entity,
            dependency_edges=dependency_edges,
            analysis_cutoff_utc=analysis_cutoff_utc,
            ml_bundle=self.generalized_model,
            hgb_shadow_enabled=shadow_flag,
        )

    async def execute_pipeline(
        self,
        *,
        bundle: ContextBundle,
        is_blind_eval: bool = False,
        db_conn: Any | None = None,
    ) -> tuple[DiagnosisResult, AgentInvestigationResult, list[dict[str, Any]]]:
        """Run Layers 4-7 over a frozen ContextBundle (purely read-only)."""
        diagnosis = rank_incident_mechanisms(bundle=bundle, model=self.model, policy=self.policy)
        local_z = compute_local_anomaly_z(bundle)
        graph_analysis = analyze_dependency_graph(bundle.components, bundle.edges, local_z)

        top_mechs = [c.mechanism for c in diagnosis.ranked_candidates[:2]]
        comp_filter = [
            c for c in dict.fromkeys([diagnosis.originating_component, diagnosis.affected_component]) if c
        ]
        query_text = f"{diagnosis.failure_mechanism} {diagnosis.originating_component or ''} {bundle.trigger_symptom}"
        rag_result = await self.retriever.retrieve_from_db(
            db_conn,
            query_text,
            mechanism_filter=top_mechs or None,
            component_filter=comp_filter or None,
            top_k=5,
            is_blind_eval=is_blind_eval,
        )
        agent_result = await self.agent.investigate(
            bundle=bundle,
            diagnosis=diagnosis,
            graph_analysis=graph_analysis,
            retriever=self.retriever,
            rag_result=rag_result,
            db_conn=db_conn,
            is_blind_eval=is_blind_eval,
        )
        return diagnosis, agent_result, [c.to_dict() for c in rag_result.chunks]

    async def _ensure_model_version_row(
        self,
        conn: Any,
        *,
        model_id: str | None = None,
        algorithm: str | None = None,
        feature_schema: str = "feature_schema_v1",
    ) -> None:
        """Ensure the active ranker `model_version_id` exists in `ops_db.model_versions` with real artifact digests."""
        import hashlib

        m_id = model_id or self.model.version_id
        algo = algorithm or getattr(self.model, "algorithm", type(self.model).__name__)
        ranking_dir = Path(__file__).resolve().parents[1] / "ranking"
        if self.generalized_model is not None and m_id == self.generalized_model.version_id:
            model_path = ranking_dir / "artifacts" / "generalized_v2" / "model.joblib"
            manifest_uri = "local://platform/ranking/artifacts/generalized_v2/metadata.json"
            artifact_uri = "local://platform/ranking/artifacts/generalized_v2/model.joblib"
            digest = str(self.generalized_model.metadata.get("model_sha256") or "")
            if not digest:
                digest = hashlib.sha256(model_path.read_bytes()).hexdigest() if model_path.exists() else ("0" * 64)
        elif m_id == "generalized_rules_v2":
            eng_path = ranking_dir / "generalized_engine.py"
            manifest_uri = "local://contracts/registries/failure_catalogue_v2.json"
            artifact_uri = "local://platform/ranking/generalized_engine.py"
            digest = hashlib.sha256(eng_path.read_bytes()).hexdigest() if eng_path.exists() else ("0" * 64)
        else:
            rules_path = ranking_dir / "rules.py"
            manifest_uri = "local://platform/ranking/rules.py"
            artifact_uri = "local://platform/ranking/rules.py"
            digest = hashlib.sha256(rules_path.read_bytes()).hexdigest() if rules_path.exists() else ("0" * 64)
        await conn.execute(
            """
            INSERT INTO model_versions
                (model_version_id, algorithm, feature_schema, training_manifest_uri,
                 artifact_uri, artifact_sha256, hyperparams_json, val_metrics_json, is_active)
            VALUES ($1, $2, $3, $4, $5, $6, '{}'::jsonb, '{}'::jsonb, TRUE)
            ON CONFLICT (model_version_id) DO NOTHING
            """,
            m_id,
            algo,
            feature_schema,
            manifest_uri,
            artifact_uri,
            digest,
        )

    async def _invoke_policy_planner(
        self,
        conn: Any,
        *,
        incident_row: dict[str, Any],
        analysis_id: str,
        diagnosis: DiagnosisResult,
        bundle: ContextBundle,
    ) -> dict[str, Any] | None:
        """Invoke `platform/policy.evaluate_remediation` and persist typed `remediation_actions` if proposed."""
        try:
            from policy import (
                DiagnosisInput,
                KnownGoodRevision,
                MechanismId,
                PolicyMode,
                PolicyRecord,
                PoolClientBudget,
                PoolProfileSpec,
                TargetState,
                evaluate_remediation,
            )
        except ImportError:
            return None

        app_id = incident_row["app_id"]
        policy_row = await conn.fetchrow(
            "SELECT * FROM remediation_policies WHERE app_id = $1 AND is_active = TRUE LIMIT 1",
            app_id,
        )
        if policy_row is None:
            return None

        ctrl_row = await conn.fetchrow(
            "SELECT automation_paused FROM system_controls WHERE control_key = 'global'"
        )
        automation_paused = bool(ctrl_row["automation_paused"]) if ctrl_row else False

        existing_actions = await conn.fetchval(
            "SELECT COUNT(*) FROM remediation_actions WHERE incident_id = $1",
            incident_row["incident_id"],
        )
        # A08: Keep pg_blocked_sessions explicitly None when db_stat is absent/excluded (never default 0!)
        pg_blocked: int | None = None
        pg_max_conns: int | None = None
        for ev in bundle.evidence:
            if (
                ev.component_uid == "app-postgres"
                and ev.measure == "pg_blocked_sessions"
                and isinstance(ev.value, (int, float))
            ):
                pg_blocked = int(ev.value)
            elif (
                ev.component_uid == "app-postgres"
                and ev.measure == "pg_max_connections"
                and isinstance(ev.value, (int, float))
            ):
                pg_max_conns = int(ev.value)

        diag_input = DiagnosisInput(
            incident_id=str(incident_row["incident_id"]),
            analysis_id=str(analysis_id),
            decision=diagnosis.decision,
            component_uid=diagnosis.originating_component,
            failure_mechanism=MechanismId(diagnosis.failure_mechanism),
            pg_blocked_sessions=pg_blocked,
            existing_actions_for_incident=int(existing_actions or 0),
            incident_reopen_count=int(incident_row.get("reopen_count", 0)),
            incident_status=str(incident_row.get("status", "INVESTIGATING")),
            abstention_reasons=list(diagnosis.abstention_reasons),
        )
        policy_rec = PolicyRecord(
            policy_id=str(policy_row["policy_id"]),
            app_id=app_id,
            version=int(policy_row["version"]),
            mode=PolicyMode(policy_row["mode"]),
            allowed_targets=list(policy_row["allowed_targets"]),
            allowed_actions=list(policy_row["allowed_actions"]),
            max_actions_per_incident=int(policy_row["max_actions_per_incident"]),
            cooldown_seconds=int(policy_row["cooldown_seconds"]),
            expires_at_utc=policy_row["expires_at_utc"],
            is_active=bool(policy_row["is_active"]),
        )

        target_state = None
        approved_pool = None
        known_good_rev = None
        pool_clients: list[PoolClientBudget] = []
        has_unknown_clients = False

        # A08: Enumerate ALL DB-client services of the app using peak HPA maxReplicas & maxSurge
        all_services = await conn.fetch("SELECT * FROM services WHERE app_id = $1", app_id)
        approved_profiles_rows = await conn.fetch(
            """
            SELECT DISTINCT ON (p.service_id) p.*
            FROM pool_profiles p
            JOIN services s ON s.service_id = p.service_id
            WHERE s.app_id = $1 AND p.is_approved = TRUE
            ORDER BY p.service_id, p.created_at_utc DESC
            """,
            app_id,
        )
        approved_prof_by_svc_id = {r["service_id"]: r for r in approved_profiles_rows}
        any_prof_svc_ids = {
            r["service_id"]
            for r in await conn.fetch(
                "SELECT DISTINCT p.service_id FROM pool_profiles p JOIN services s ON s.service_id = p.service_id WHERE s.app_id = $1",
                app_id,
            )
        }
        bundle_comp_by_uid = {c.component_uid: c for c in bundle.components}

        for s_row in all_services:
            s_dict = dict(s_row)
            if s_dict.get("component_type") != "service":
                continue
            lname = str(s_dict["logical_name"])
            uses_db = bool(s_dict.get("uses_app_db")) or (
                "uses_app_db" not in s_dict
                and (
                    lname in ("reservation-service", "availability-service")
                    or s_dict.get("current_pool_profile") is not None
                    or s_dict["service_id"] in any_prof_svc_ids
                )
            )
            if not uses_db and lname in ("reservation-service", "availability-service"):
                uses_db = True
            if not uses_db:
                continue

            prof = approved_prof_by_svc_id.get(s_dict["service_id"])
            if prof is None:
                has_unknown_clients = True
                continue

            live_comp = bundle_comp_by_uid.get(lname)
            desired = int(
                (live_comp.replicas_desired if live_comp and live_comp.replicas_desired is not None else None)
                or s_dict.get("replicas_desired")
                or 1
            )
            db_hpa_max = s_dict.get("hpa_max_replicas")
            live_hpa_max = live_comp.hpa_max_replicas if live_comp else None
            peak_replicas = max(
                1,
                desired,
                int(db_hpa_max) if db_hpa_max is not None else desired,
                int(live_hpa_max) if live_hpa_max is not None else desired,
            )
            db_surge = s_dict.get("max_surge")
            live_surge = live_comp.max_surge if live_comp else None
            surge = (
                int(live_surge)
                if live_surge is not None
                else (int(db_surge) if db_surge is not None else 1)
            )
            pool_clients.append(
                PoolClientBudget(
                    service_name=lname,
                    max_replicas=peak_replicas,
                    max_surge=max(0, surge),
                    pool_size=int(prof["pool_size"]),
                    max_overflow=int(prof["max_overflow"]),
                )
            )

        if diagnosis.originating_component:
            svc_row = await conn.fetchrow(
                "SELECT * FROM services WHERE app_id = $1 AND logical_name = $2 LIMIT 1",
                app_id,
                diagnosis.originating_component,
            )
            if svc_row is not None:
                svc_dict = dict(svc_row)
                lname = str(svc_dict["logical_name"])
                live_comp = bundle_comp_by_uid.get(lname)
                active_act_cnt = await conn.fetchval(
                    """
                    SELECT COUNT(*) FROM remediation_actions
                    WHERE target_namespace = $1 AND target_workload = $2
                      AND state IN ('AUTHORIZED', 'CLAIMED', 'SUBMITTED', 'OBSERVED')
                    """,
                    svc_dict["namespace"],
                    lname,
                )
                # A07: NEVER synthesize fake `local-uid-*` or hardcoded `resource_version = "1"`!
                raw_uid = (live_comp.k8s_uid if live_comp and live_comp.k8s_uid else None) or svc_dict.get("k8s_uid")
                real_k8s_uid = (
                    str(raw_uid).strip()
                    if raw_uid and not str(raw_uid).strip().startswith("local-uid-")
                    else None
                )
                raw_rv = (
                    live_comp.resource_version if live_comp and live_comp.resource_version else None
                ) or svc_dict.get("current_resource_version")
                real_rv = str(raw_rv).strip() if raw_rv and str(raw_rv).strip() else None

                target_state = TargetState(
                    namespace=svc_dict["namespace"],
                    workload_name=lname,
                    k8s_uid=real_k8s_uid,
                    resource_version=real_rv,
                    current_image_digest=str(
                        (live_comp.image_digest if live_comp and live_comp.image_digest else None)
                        or svc_dict.get("current_image_digest")
                        or ""
                    ),
                    current_pool_profile=svc_dict.get("current_pool_profile"),
                    has_active_rollout=bool(live_comp.rollout_in_progress) if live_comp else False,
                    replicas_desired=int(
                        (live_comp.replicas_desired if live_comp and live_comp.replicas_desired is not None else None)
                        or svc_dict.get("replicas_desired")
                        or 1
                    ),
                    replicas_ready=int(
                        (live_comp.replicas_ready if live_comp and live_comp.replicas_ready is not None else None)
                        or svc_dict.get("replicas_ready")
                        or 0
                    ),
                    has_active_action=bool(active_act_cnt and active_act_cnt > 0),
                )
                prof_row = approved_prof_by_svc_id.get(svc_dict["service_id"])
                if prof_row is not None:
                    approved_pool = PoolProfileSpec(
                        profile_id=prof_row["profile_id"],
                        configmap_name=prof_row["configmap_name"],
                        pool_size=int(prof_row["pool_size"]),
                        max_overflow=int(prof_row["max_overflow"]),
                        pool_timeout_s=float(prof_row["pool_timeout_s"]),
                        is_approved=bool(prof_row["is_approved"]),
                    )
                    approved_cap = approved_pool.pool_size + approved_pool.max_overflow
                    for ev in bundle.evidence:
                        if (
                            ev.component_uid == lname
                            and ev.measure == "pool_size_configured"
                            and isinstance(ev.value, (int, float))
                            and int(ev.value) != approved_cap
                        ):
                            target_state = target_state.model_copy(
                                update={"current_pool_profile": f"observed-pool-cap-{int(ev.value)}"}
                            )
                            break
                rev_row = await conn.fetchrow(
                    """
                    SELECT * FROM service_revisions
                    WHERE service_id = $1 AND is_known_good = TRUE
                      AND image_digest <> COALESCE($2, '')
                    ORDER BY verified_at_utc DESC NULLS LAST LIMIT 1
                    """,
                    svc_dict["service_id"],
                    svc_dict.get("current_image_digest"),
                )
                if rev_row is not None:
                    known_good_rev = KnownGoodRevision(
                        image_digest=rev_row["image_digest"],
                        schema_compat=rev_row["schema_compat"],
                        is_known_good=True,
                        verified_at_utc=rev_row["verified_at_utc"],
                    )

        eval_res = evaluate_remediation(
            diagnosis=diag_input,
            policy=policy_rec,
            target=target_state,
            automation_paused=automation_paused,
            approved_pool_profile=approved_pool,
            pg_max_connections=pg_max_conns,
            pool_clients=pool_clients,
            has_unknown_clients=has_unknown_clients,
            known_good_revision=known_good_rev,
        )

        if eval_res.proposal is not None and eval_res.outcome in ("AUTHORIZED", "AWAITING_APPROVAL"):
            prop = eval_res.proposal
            a6_map = {
                "RESTORE_POOL_PROFILE": "A6-ACT-009",
                "ROLLBACK_IMAGE_DIGEST": "A6-ACT-001",
                "CONTROLLED_ROLLING_RESTART": "A6-ACT-002",
                "COMPENSATING_REVERT": "A6-ACT-009",
                "ESCALATE": "A6-ACT-019",
            }
            a6_id = a6_map.get(prop.action_type.value, "A6-ACT-009")
            existing_rec_id = await conn.fetchval(
                "SELECT recommendation_id FROM recommendations WHERE incident_id = $1 ORDER BY created_at_utc DESC LIMIT 1",
                prop.incident_id,
            )
            if existing_rec_id is None:
                has_contract = await conn.fetchval(
                    "SELECT 1 FROM action_contract_versions WHERE contract_id = $1 AND version = 'v2.0' LIMIT 1",
                    a6_id,
                )
                if has_contract:
                    await conn.execute(
                        """
                        INSERT INTO recommendations (
                            recommendation_id, incident_id, analysis_id, action_id,
                            contract_version, proposed_diff_json, risks, status
                        )
                        VALUES ($1::uuid, $2::uuid, $3::uuid, $4, 'v2.0', $5::jsonb, $6, 'POLICY_PENDING')
                        ON CONFLICT DO NOTHING
                        """,
                        str(uuid.uuid4()),
                        prop.incident_id,
                        prop.analysis_id,
                        a6_id,
                        json.dumps(prop.proposed_change_json, default=str),
                        f"Policy proposal for {prop.action_type.value} on {prop.target_workload}",
                    )
            await conn.execute(
                """
                INSERT INTO remediation_actions (
                    incident_id, analysis_id, policy_id, idempotency_key, action_type,
                    target_namespace, target_workload, expected_k8s_uid, expected_resource_version,
                    pre_image_json, proposed_change_json, pool_budget_json, action_digest,
                    state, expires_at_utc
                )
                VALUES (
                    $1::uuid, $2::uuid, $3::uuid, $4, $5,
                    $6, $7, $8, $9,
                    $10::jsonb, $11::jsonb, $12::jsonb, $13,
                    $14, $15
                )
                ON CONFLICT (idempotency_key) DO NOTHING
                """,
                prop.incident_id,
                prop.analysis_id,
                prop.policy_id,
                prop.idempotency_key,
                prop.action_type.value,
                prop.target_namespace,
                prop.target_workload,
                prop.expected_k8s_uid,
                prop.expected_resource_version,
                json.dumps(prop.pre_image_json),
                json.dumps(prop.proposed_change_json),
                json.dumps(prop.pool_budget_json) if prop.pool_budget_json is not None else None,
                prop.action_digest,
                prop.state.value,
                prop.expires_at_utc,
            )
            await conn.execute(
                "UPDATE incidents SET status = 'ACTION_PENDING', state_version = state_version + 1 WHERE incident_id = $1",
                incident_row["incident_id"],
            )
        elif eval_res.outcome in ("ESCALATE", "ABSTAIN") or diagnosis.decision == "INSUFFICIENT_EVIDENCE":
            await conn.execute(
                "UPDATE incidents SET status = 'ESCALATED', state_version = state_version + 1 WHERE incident_id = $1",
                incident_row["incident_id"],
            )
        return eval_res.model_dump(mode="json")

    async def _sweep_expired_exhausted_jobs(self, conn: Any) -> int:
        """
        Sweep expired RUNNING jobs that have reached max_attempts into DEAD_LETTER and escalate
        their parent incidents so no incident ever strands in INVESTIGATING (BR-10 / A05).
        """
        async with conn.transaction():
            rows = await conn.fetch(SWEEP_EXPIRED_EXHAUSTED_JOBS_SQL)
            for r in rows:
                await conn.execute(
                    """
                    UPDATE incidents i
                    SET status = 'ESCALATED',
                        state_version = i.state_version + 1
                    WHERE i.incident_id = $1
                      AND i.status IN ('OPEN', 'INVESTIGATING')
                      AND NOT EXISTS (
                          SELECT 1 FROM analysis_runs ar WHERE ar.incident_id = i.incident_id
                      )
                    """,
                    r["incident_id"],
                )
            return len(rows)

    async def process_one_job(self, conn: Any) -> dict[str, Any] | None:
        """
        Claim one job via SKIP LOCKED, commit immutable Core ML diagnosis first (fenced on
        `job_id, lease_owner, attempts`), then run non-blocking optional Ollama investigation.
        """
        t0 = time.monotonic()
        await self._sweep_expired_exhausted_jobs(conn)

        claim_owner = f"{self.worker_id}:{uuid.uuid4().hex[:8]}"
        job = await conn.fetchrow(CLAIM_NEXT_JOB_SQL, claim_owner)
        if job is None:
            return None

        job_id = job["job_id"]
        incident_id = job["incident_id"]
        attempts = int(job["attempts"])
        max_attempts = int(job["max_attempts"])

        try:
            existing_run = await conn.fetchval(
                "SELECT analysis_id FROM analysis_runs WHERE job_id = $1",
                job_id,
            )
            if existing_run is not None:
                await conn.execute(
                    """
                    UPDATE analysis_jobs
                    SET state = 'SUCCEEDED', lease_owner = NULL, lease_until_utc = NULL, updated_at_utc = NOW()
                    WHERE job_id = $1 AND lease_owner = $2 AND attempts = $3
                    """,
                    job_id,
                    claim_owner,
                    attempts,
                )
                return {
                    "job_id": str(job_id),
                    "analysis_id": str(existing_run),
                    "state": "SUCCEEDED",
                    "decision": "ALREADY_COMMITTED",
                    "failure_mechanism": None,
                    "agent_status": None,
                    "policy_outcome": None,
                    "duration_ms": 0,
                }

            inc = await conn.fetchrow(
                """
                SELECT i.*, a.namespace
                FROM incidents i
                JOIN monitored_apps a ON a.app_id = i.app_id
                WHERE i.incident_id = $1
                """,
                incident_id,
            )
            if inc is None:
                raise RuntimeError(f"Incident {incident_id} not found for job {job_id}")

            await conn.execute(
                "UPDATE incidents SET status = 'INVESTIGATING', state_version = state_version + 1 "
                "WHERE incident_id = $1 AND status = 'OPEN'",
                incident_id,
            )

            bundle = await self.context_builder.build(
                incident_id=str(incident_id),
                app_id=str(inc["app_id"]),
                namespace=str(inc["namespace"]),
                operation=str(inc["operation"]),
                window_start_utc=parse_utc(job["window_start_utc"]),
                window_end_utc=parse_utc(job["window_end_utc"]),
                analysis_cutoff_utc=parse_utc(job["analysis_cutoff_utc"]),
                trigger_symptom=str(inc["trigger_symptom"]),
            )
            bundle_uri, export_state = self.bundle_store.save(bundle)

            # Layer 4-5: Pure CPU NetworkX graph + 18-d Mechanism Ranker (runs & commits BEFORE Ollama!)
            diagnosis = rank_incident_mechanisms(bundle=bundle, model=self.model, policy=self.policy)
            duration_ms = int((time.monotonic() - t0) * 1000)
            analysis_id = str(uuid.uuid4())
            cov_summary = summarize_bundle_coverage(bundle)
            cov_summary["if_backend"] = diagnosis.if_backend

            # Transaction 1: Fenced Core Diagnosis + Policy Commit (independent of optional LLM latency)
            async with conn.transaction():
                fenced = await conn.fetchval(
                    """
                    UPDATE analysis_jobs
                    SET state = 'SUCCEEDED',
                        lease_owner = NULL,
                        lease_until_utc = NULL,
                        error_code = NULL,
                        updated_at_utc = NOW()
                    WHERE job_id = $1
                      AND lease_owner = $2
                      AND attempts = $3
                      AND state = 'RUNNING'
                    RETURNING job_id
                    """,
                    job_id,
                    claim_owner,
                    attempts,
                )
                if fenced is None:
                    raise LeaseLostError(f"Lease lost on job {job_id} (attempt {attempts}) before core commit")

                await self._ensure_model_version_row(conn)
                await conn.execute(
                    """
                    INSERT INTO analysis_runs (
                        analysis_id, incident_id, job_id, model_version_id, decision,
                        affected_component, originating_component, failure_mechanism, probable_cause,
                        abstention_reasons, context_digest, bundle_s3_uri, bundle_export_state,
                        coverage_summary, contradictions_json, analysis_cutoff_utc, duration_ms,
                        if_backend, embedding_backend
                    )
                    VALUES (
                        $1::uuid, $2::uuid, $3::uuid, $4, $5,
                        $6, $7, $8, $9,
                        $10, $11, $12, $13,
                        $14::jsonb, $15::jsonb, $16, $17,
                        $18, $19
                    )
                    """,
                    analysis_id,
                    str(incident_id),
                    str(job_id),
                    diagnosis.model_version,
                    diagnosis.decision,
                    diagnosis.affected_component,
                    diagnosis.originating_component,
                    diagnosis.failure_mechanism,
                    diagnosis.probable_underlying_cause,
                    diagnosis.abstention_reasons,
                    diagnosis.context_digest,
                    bundle_uri,
                    export_state,
                    json.dumps(cov_summary),
                    json.dumps([c.model_dump(mode="json") for c in bundle.contradictions]),
                    job["analysis_cutoff_utc"],
                    duration_ms,
                    diagnosis.if_backend,
                    self.retriever.embedder.backend,
                )

                for cand in diagnosis.ranked_candidates:
                    await conn.execute(
                        """
                        INSERT INTO candidate_rankings (
                            analysis_id, component_uid, mechanism_id, rank_pos, ranking_score,
                            rule_score, coverage, corroborating_modalities, contradiction_score,
                            feature_attributions, supporting_evidence_ids, contradicting_evidence_ids
                        )
                        VALUES (
                            $1::uuid, $2, $3, $4, $5,
                            $6, $7, $8, $9,
                            $10::jsonb, $11, $12
                        )
                        """,
                        analysis_id,
                        cand.component,
                        cand.mechanism,
                        cand.rank,
                        cand.ranking_score,
                        cand.rule_score,
                        cand.coverage,
                        cand.corroborating_modalities,
                        cand.contradiction_score,
                        json.dumps(cand.feature_attributions),
                        cand.supporting_evidence_ids,
                        cand.contradicting_evidence_ids,
                    )

                for ev in bundle.evidence:
                    await conn.execute(
                        """
                        INSERT INTO evidence_items (
                            analysis_id, evidence_id, group_id, modality, component_uid,
                            measure, unit, value_text, event_utc, first_seen_utc, source_ref, trace_id
                        )
                        VALUES (
                            $1::uuid, $2, $3, $4, $5,
                            $6, $7, $8, $9, $10, $11, $12
                        )
                        """,
                        analysis_id,
                        ev.evidence_id,
                        ev.group_id,
                        ev.modality,
                        ev.component_uid,
                        ev.measure,
                        ev.unit,
                        None if ev.value is None else str(ev.value),
                        parse_utc(ev.event_utc),
                        parse_utc(ev.first_seen_utc),
                        ev.source_ref,
                        ev.trace_id,
                    )

                policy_out = await self._invoke_policy_planner(
                    conn,
                    incident_row=dict(inc),
                    analysis_id=analysis_id,
                    diagnosis=diagnosis,
                    bundle=bundle,
                )

            # Step 2 (Post-Core Commit): Non-blocking Hybrid RAG + Optional Bounded Ollama Agent
            agent_status = "UNAVAILABLE_FALLBACK"
            try:
                local_z = compute_local_anomaly_z(bundle)
                graph_analysis = analyze_dependency_graph(bundle.components, bundle.edges, local_z)
                top_mechs = [c.mechanism for c in diagnosis.ranked_candidates[:2]]
                comp_filter = [
                    c for c in dict.fromkeys([diagnosis.originating_component, diagnosis.affected_component]) if c
                ]
                query_text = (
                    f"{diagnosis.failure_mechanism} {diagnosis.originating_component or ''} {bundle.trigger_symptom}"
                )
                rag_result = await self.retriever.retrieve_from_db(
                    conn,
                    query_text,
                    mechanism_filter=top_mechs or None,
                    component_filter=comp_filter or None,
                    top_k=5,
                    is_blind_eval=bool(inc["is_blind_eval"]),
                )
                agent_res = await self.agent.investigate(
                    bundle=bundle,
                    diagnosis=diagnosis,
                    graph_analysis=graph_analysis,
                    retriever=self.retriever,
                    rag_result=rag_result,
                    db_conn=conn,
                    is_blind_eval=bool(inc["is_blind_eval"]),
                )
                agent_status = agent_res.agent_status
                await conn.execute(
                    """
                    INSERT INTO agent_investigations (
                        analysis_id, agent_status, model_name, hypotheses_json,
                        cited_chunk_ids, operator_summary, citations_valid, tool_calls_used, elapsed_ms
                    )
                    VALUES (
                        $1::uuid, $2, $3, $4::jsonb,
                        $5, $6, $7, $8, $9
                    )
                    """,
                    analysis_id,
                    agent_res.agent_status,
                    agent_res.model_name,
                    json.dumps(agent_res.hypotheses_json),
                    agent_res.cited_chunk_ids,
                    agent_res.operator_summary,
                    agent_res.citations_valid,
                    agent_res.tool_calls_used,
                    agent_res.elapsed_ms,
                )
            except Exception:
                # Never roll back or fail an already-committed core diagnosis on optional enrichment failure
                pass

            return {
                "job_id": str(job_id),
                "analysis_id": analysis_id,
                "state": "SUCCEEDED",
                "decision": diagnosis.decision,
                "failure_mechanism": diagnosis.failure_mechanism,
                "if_backend": diagnosis.if_backend,
                "embedding_backend": self.retriever.embedder.backend,
                "agent_status": agent_status,
                "policy_outcome": policy_out.get("outcome") if isinstance(policy_out, dict) else None,
                "duration_ms": duration_ms,
            }
        except LeaseLostError:
            return {
                "job_id": str(job_id),
                "state": "LEASE_LOST",
                "attempts": attempts,
                "error_code": "LEASE_LOST",
            }
        except Exception as exc:
            err_code = type(exc).__name__[:64]
            retryable = is_retryable_job_error(exc)
            if retryable and attempts < max_attempts:
                await conn.execute(
                    """
                    UPDATE analysis_jobs
                    SET state = 'QUEUED',
                        lease_owner = NULL,
                        lease_until_utc = NULL,
                        error_code = $4,
                        updated_at_utc = NOW()
                    WHERE job_id = $1
                      AND lease_owner = $2
                      AND attempts = $3
                      AND state = 'RUNNING'
                    """,
                    job_id,
                    claim_owner,
                    attempts,
                    err_code,
                )
                return {
                    "job_id": str(job_id),
                    "state": "QUEUED",
                    "attempts": attempts,
                    "error_code": err_code,
                    "retryable": True,
                }

            terminal_state = "DEAD_LETTER" if attempts >= max_attempts else "FAILED"
            async with conn.transaction():
                fenced_fail = await conn.fetchval(
                    """
                    UPDATE analysis_jobs
                    SET state = $4,
                        lease_owner = NULL,
                        lease_until_utc = NULL,
                        error_code = $5,
                        updated_at_utc = NOW()
                    WHERE job_id = $1
                      AND lease_owner = $2
                      AND attempts = $3
                      AND state = 'RUNNING'
                    RETURNING job_id
                    """,
                    job_id,
                    claim_owner,
                    attempts,
                    terminal_state,
                    err_code,
                )
                if fenced_fail is not None:
                    await conn.execute(
                        """
                        UPDATE incidents i
                        SET status = 'ESCALATED',
                            state_version = i.state_version + 1
                        WHERE i.incident_id = $1
                          AND i.status IN ('OPEN', 'INVESTIGATING')
                          AND NOT EXISTS (
                              SELECT 1 FROM analysis_runs ar WHERE ar.incident_id = i.incident_id
                          )
                        """,
                        incident_id,
                    )
            return {
                "job_id": str(job_id),
                "state": terminal_state,
                "attempts": attempts,
                "error_code": err_code,
                "retryable": False,
            }

    def start_internal_http_server(
        self,
        *,
        host: str = "0.0.0.0",
        port: int | None = None,
        loop: asyncio.AbstractEventLoop | None = None,
    ) -> ThreadingHTTPServer:
        """Start lightweight internal HTTP server for health & Ask AI relay on WORKER_INTERNAL_PORT (default 8090)."""
        listen_port = int(os.getenv("WORKER_INTERNAL_PORT", "8090")) if port is None else int(port)
        worker = self

        class _ReusableHTTPServer(ThreadingHTTPServer):
            allow_reuse_address = True
            daemon_threads = True

        class _InternalHandler(BaseHTTPRequestHandler):
            def _send_json(self, status: int, payload: dict[str, Any]) -> None:
                body = json.dumps(payload, default=str).encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                try:
                    self.wfile.write(body)
                except (BrokenPipeError, ConnectionResetError):
                    pass

            def do_GET(self) -> None:
                path = self.path.split("?", 1)[0]
                if path == "/health":
                    self._send_json(200, {"status": "ok", "service": "intelligence-worker"})
                    return
                if path == "/internal/ai-host":
                    headers_dict = {k: v for k, v in self.headers.items()}
                    try:
                        if __package__ and __package__.startswith("platform."):
                            from platform.worker.internal_ask import handle_ai_host_request
                        else:
                            from worker.internal_ask import handle_ai_host_request
                    except ImportError:
                        self._send_json(503, {"error": "ASK_AI_NOT_INSTALLED"})
                        return
                    try:
                        res = handle_ai_host_request(headers_dict, agent=worker.agent)
                        if inspect.isawaitable(res):
                            if loop is not None and loop.is_running():
                                fut = asyncio.run_coroutine_threadsafe(res, loop)
                                status_code, payload = fut.result(timeout=10.0)
                            else:
                                status_code, payload = asyncio.run(res)
                        else:
                            status_code, payload = res
                        self._send_json(int(status_code), dict(payload))
                    except Exception:
                        self._send_json(500, {"error": "INTERNAL_AI_HOST_ERROR"})
                    return
                self._send_json(404, {"error": "NOT_FOUND"})

            def do_POST(self) -> None:
                if self.path.split("?", 1)[0] != "/internal/ask":
                    self._send_json(404, {"error": "NOT_FOUND"})
                    return
                try:
                    length = int(self.headers.get("Content-Length", "0"))
                except ValueError:
                    self._send_json(400, {"error": "INVALID_CONTENT_LENGTH"})
                    return
                if length < 0 or length > 65536:
                    self._send_json(413, {"error": "PAYLOAD_TOO_LARGE"})
                    return
                raw_body = self.rfile.read(length) if length > 0 else b"{}"
                headers_dict = {k: v for k, v in self.headers.items()}
                try:
                    if __package__ and __package__.startswith("platform."):
                        from platform.worker.internal_ask import handle_ask_request
                    else:
                        from worker.internal_ask import handle_ask_request
                except ImportError:
                    self._send_json(503, {"error": "ASK_AI_NOT_INSTALLED"})
                    return

                try:
                    sig = inspect.signature(handle_ask_request)
                    call_kwargs: dict[str, Any] = {
                        "agent": worker.agent,
                        "retriever": worker.retriever,
                    }
                    app_ro_dsn = os.getenv("APP_DB_RO_DSN") or os.getenv("APP_DB_URL")
                    if "ops_dsn" in sig.parameters:
                        call_kwargs["ops_dsn"] = worker.ops_db_dsn
                        if "app_ro_dsn" in sig.parameters:
                            call_kwargs["app_ro_dsn"] = app_ro_dsn
                    elif "dsn" in sig.parameters:
                        call_kwargs["dsn"] = worker.ops_db_dsn
                    res = handle_ask_request(headers_dict, raw_body, **call_kwargs)
                    if inspect.isawaitable(res):
                        if loop is not None and loop.is_running():
                            fut = asyncio.run_coroutine_threadsafe(res, loop)
                            status_code, payload = fut.result(timeout=max(worker.agent.deadline_s + 10.0, 65.0))
                        else:
                            status_code, payload = asyncio.run(res)
                    else:
                        status_code, payload = res
                    self._send_json(int(status_code), dict(payload))
                except Exception:
                    self._send_json(500, {"error": "INTERNAL_ASK_ERROR"})

            def log_message(self, format: str, *args: object) -> None:
                return

        server = _ReusableHTTPServer((host, listen_port), _InternalHandler)
        thread = threading.Thread(target=server.serve_forever, name="worker-internal-http", daemon=True)
        thread.start()
        return server

    async def run_forever(self, poll_interval_s: float = 2.0, ingest_knowledge_on_start: bool = True) -> None:
        """Poll `ops_db.analysis_jobs` continuously until SIGINT/SIGTERM."""
        if not self.ops_db_dsn:
            raise RuntimeError("OPS_DB_DSN must be configured to run IntelligenceWorker")

        import asyncpg

        stop_event = asyncio.Event()

        def _handle_stop() -> None:
            stop_event.set()

        loop = asyncio.get_running_loop()
        for sig in (signal.SIGINT, signal.SIGTERM):
            try:
                loop.add_signal_handler(sig, _handle_stop)
            except NotImplementedError:
                pass  # Windows event loop fallback

        pool = await asyncpg.create_pool(self.ops_db_dsn, min_size=1, max_size=4)
        self._db_pool = pool
        self._investigation_sem = asyncio.Semaphore(1)
        internal_server: ThreadingHTTPServer | None = None
        try:
            internal_server = self.start_internal_http_server(loop=loop)
        except Exception as srv_exc:
            print(
                json.dumps(
                    {
                        "ts_utc": utc_iso(datetime.now(timezone.utc)),
                        "service": "intelligence-worker",
                        "level": "WARNING",
                        "event": "INTERNAL_HTTP_START_FAILED",
                        "error": str(srv_exc),
                    }
                ),
                flush=True,
            )
        try:
            if ingest_knowledge_on_start:
                async with pool.acquire() as conn:
                    await self.retriever.ingest_directory_to_db(conn)

            last_obs_ts = 0.0
            obs_interval_s = float(os.getenv("OBSERVER_INTERVAL_S", "15.0"))
            while not stop_event.is_set():
                processed = None
                try:
                    async with pool.acquire() as conn:
                        now_m = time.monotonic()
                        if (now_m - last_obs_ts) >= obs_interval_s:
                            await observe_registered_applications_once(conn)
                            last_obs_ts = now_m
                        processed = await self.process_one_generalized_job(conn)
                        if processed is None:
                            processed = await self.process_one_job(conn)
                        await dispatch_pending_deliveries(conn, respect_backoff=True)
                        self.heartbeat.mark_progress("IDLE", db_ok=True)
                        await self.heartbeat.persist(conn)
                except Exception as exc:
                    self.heartbeat.set_dependency_state("ops_db", "UNAVAILABLE")
                    self.heartbeat.write_probe_file()
                    print(
                        json.dumps(
                            {
                                "ts_utc": utc_iso(datetime.now(timezone.utc)),
                                "service": "intelligence-worker",
                                "level": "ERROR",
                                "message": f"Job execution failed: {exc}",
                            }
                        ),
                        flush=True,
                    )
                if processed is not None:
                    print(
                        json.dumps(
                            {
                                "ts_utc": utc_iso(datetime.now(timezone.utc)),
                                "service": "intelligence-worker",
                                "level": "INFO",
                                "event": "ANALYSIS_COMPLETED",
                                **processed,
                            }
                        ),
                        flush=True,
                    )
                else:
                    try:
                        await asyncio.wait_for(stop_event.wait(), timeout=poll_interval_s)
                    except asyncio.TimeoutError:
                        pass
        finally:
            if internal_server is not None:
                try:
                    internal_server.shutdown()
                    internal_server.server_close()
                except Exception:
                    pass
            for t in list(self._bg_tasks):
                t.cancel()
            if self._bg_tasks:
                await asyncio.gather(*self._bg_tasks, return_exceptions=True)
            self._db_pool = None
            await pool.close()


def main() -> int:
    worker = IntelligenceWorker()
    asyncio.run(worker.run_forever())
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
