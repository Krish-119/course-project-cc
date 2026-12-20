"""Deterministic Context Builder assembling immutable SHA-256 Context Bundles."""

from __future__ import annotations

import asyncio
import hashlib
import os
from datetime import datetime, timezone
from typing import Any

from .adapters import (
    AdapterResult,
    AppDbWaitsAdapter,
    K8sMetadataAdapter,
    LokiAdapter,
    PrometheusAdapter,
    TempoAdapter,
)
from .canonical import compute_context_digest
from .contradictions import detect_contradictions
from .log_processor import LogRecord, deduplicate_logs
from .models import (
    ComponentSnapshot,
    ContextBundle,
    EvidenceItem,
    ModalityCoverage,
    ObservedEdge,
    QueryFailure,
    WorkloadContext,
    parse_utc,
    utc_iso,
)
from .span_math import SpanRecord, analyze_traces, stratified_sample_traces


def classify_load_tier(offered_rps: float) -> str:
    if offered_rps < 5.0:
        return "low"
    if offered_rps <= 15.0:
        return "med"
    if offered_rps <= 60.0:
        return "high"
    return "out_of_distribution"


def _make_evidence_id(prefix: str, *parts: Any) -> str:
    key = "|".join(str(p) for p in parts)
    return f"ev_{prefix}_{hashlib.sha256(key.encode('utf-8')).hexdigest()[:10]}"


class ContextBuilder:
    """Orchestrates parallel bounded adapters and builds an immutable ContextBundleV1."""

    def __init__(
        self,
        prometheus_url: str | None = None,
        loki_url: str | None = None,
        tempo_url: str | None = None,
        app_db_ro_dsn: str | None = None,
        timeout_s: float = 4.0,
    ) -> None:
        self.prom = PrometheusAdapter(prometheus_url or os.getenv("PROMETHEUS_URL", "http://localhost:9090"), timeout_s)
        self.loki = LokiAdapter(loki_url or os.getenv("LOKI_URL", "http://localhost:3100"), timeout_s)
        self.tempo = TempoAdapter(tempo_url or os.getenv("TEMPO_URL", "http://localhost:3200"), timeout_s)
        self.k8s = K8sMetadataAdapter(timeout_s)
        self.app_db = AppDbWaitsAdapter(app_db_ro_dsn or os.getenv("APP_DB_RO_DSN"), timeout_s)

    async def build(
        self,
        *,
        incident_id: str,
        app_id: str,
        namespace: str,
        operation: str,
        window_start_utc: datetime,
        window_end_utc: datetime,
        analysis_cutoff_utc: datetime,
        trigger_symptom: str,
        baseline_ref: str = "baseline_v1",
        event_onset_estimate_utc: datetime | None = None,
        entry_component: str = "booking-gateway",
    ) -> ContextBundle:
        """Fetch all 5 sources in parallel (4s bound/source) and assemble immutable bundle."""
        prom_res, loki_res, tempo_res, k8s_res, db_res = await asyncio.gather(
            self.prom.fetch(namespace, window_start_utc, window_end_utc, analysis_cutoff_utc),
            self.loki.fetch(namespace, window_start_utc, window_end_utc, analysis_cutoff_utc),
            self.tempo.fetch(namespace, window_start_utc, window_end_utc, analysis_cutoff_utc),
            self.k8s.fetch(namespace),
            self.app_db.fetch(analysis_cutoff_utc),
        )
        return self.assemble_from_results(
            incident_id=incident_id,
            app_id=app_id,
            operation=operation,
            window_start_utc=window_start_utc,
            window_end_utc=window_end_utc,
            analysis_cutoff_utc=analysis_cutoff_utc,
            trigger_symptom=trigger_symptom,
            baseline_ref=baseline_ref,
            event_onset_estimate_utc=event_onset_estimate_utc,
            entry_component=entry_component,
            prom_res=prom_res,
            loki_res=loki_res,
            tempo_res=tempo_res,
            k8s_res=k8s_res,
            db_res=db_res,
        )

    def assemble_from_results(
        self,
        *,
        incident_id: str,
        app_id: str,
        operation: str,
        window_start_utc: datetime,
        window_end_utc: datetime,
        analysis_cutoff_utc: datetime,
        trigger_symptom: str,
        baseline_ref: str,
        prom_res: AdapterResult,
        loki_res: AdapterResult,
        tempo_res: AdapterResult,
        k8s_res: AdapterResult,
        db_res: AdapterResult,
        event_onset_estimate_utc: datetime | None = None,
        entry_component: str = "booking-gateway",
        observed_at_utc: datetime | None = None,
    ) -> ContextBundle:
        """Pure deterministic assembly from adapter results (also ideal for offline unit tests)."""
        obs_dt = observed_at_utc or min(datetime.now(timezone.utc), analysis_cutoff_utc)
        obs_iso = utc_iso(obs_dt)
        cutoff_iso = utc_iso(analysis_cutoff_utc)
        cutoff_ms = analysis_cutoff_utc.timestamp() * 1000.0

        query_failures: list[QueryFailure] = []
        for res in (prom_res, loki_res, tempo_res, k8s_res, db_res):
            query_failures.extend(res.failures)

        k8s_data = k8s_res.data or {}
        components: list[ComponentSnapshot] = list(k8s_data.get("components") or [])

        # 1. Metrics normalization (strictly <= analysis_cutoff_utc)
        raw_metrics: dict[str, Any] = prom_res.data if isinstance(prom_res.data, dict) else {}
        metrics_by_svc: dict[str, dict[str, float]] = {}
        metric_event_utc_by_svc: dict[str, str] = {}
        for svc, measures in sorted(raw_metrics.items()):
            if not isinstance(measures, dict):
                continue
            raw_m_ts = measures.get("observed_at_utc") or measures.get("event_utc")
            if raw_m_ts is not None:
                try:
                    m_dt = parse_utc(raw_m_ts)
                except Exception:
                    continue
                if m_dt > analysis_cutoff_utc:
                    continue
                m_iso = utc_iso(m_dt)
            else:
                m_iso = cutoff_iso
            numeric_measures = {
                k: float(v)
                for k, v in measures.items()
                if k not in ("observed_at_utc", "event_utc") and isinstance(v, (int, float))
            }
            if numeric_measures:
                metrics_by_svc[svc] = numeric_measures
                metric_event_utc_by_svc[svc] = m_iso

        offered_rps = float(metrics_by_svc.get(entry_component, {}).get("rps", 0.0))
        window_sec = max((min(window_end_utc, analysis_cutoff_utc) - window_start_utc).total_seconds(), 1.0)
        req_counts = {
            svc: max(float(m.get("rps", 0.0)) * window_sec, 1.0) for svc, m in metrics_by_svc.items()
        }

        evidence: list[EvidenceItem] = []
        for svc, measures in sorted(metrics_by_svc.items()):
            m_event_iso = metric_event_utc_by_svc.get(svc, cutoff_iso)
            checked_out = measures.get("pool_checked_out")
            pool_cfg = measures.get("pool_size_configured")
            if checked_out is not None and pool_cfg is not None and pool_cfg > 0:
                measures = dict(measures)
                measures["pool_saturation_ratio"] = round(min(1.0, checked_out / pool_cfg), 4)
            for m_name, val in sorted(measures.items()):
                unit = "ms" if m_name.endswith("_ms") else ("ratio" if "ratio" in m_name or "rate" in m_name else "count")
                ev_id = _make_evidence_id("metric", svc, m_name, m_event_iso)
                evidence.append(
                    EvidenceItem(
                        evidence_id=ev_id,
                        group_id=f"grp_metric_{svc}_{m_name}",
                        modality="metric",
                        component_uid=svc,
                        measure=m_name,
                        unit=unit,
                        value=round(float(val), 6),
                        event_utc=m_event_iso,
                        first_seen_utc=obs_iso,
                        source_ref=f"prometheus:{svc}:{m_name}",
                        trace_id=None,
                    )
                )

        # 2. Traces normalization (strict cutoff + stratified 200-trace sample + clipped union)
        raw_traces: dict[str, list[SpanRecord]] = tempo_res.data if isinstance(tempo_res.data, dict) else {}
        sampled_traces, _ = stratified_sample_traces(raw_traces)
        trace_summaries, edge_summaries = analyze_traces(sampled_traces, cutoff_ms=cutoff_ms)

        edges: list[ObservedEdge] = [
            ObservedEdge(
                caller=e.caller,
                callee=e.callee,
                sample_count=e.sample_count,
                error_count=e.error_count,
                mean_wait_ratio=e.mean_wait_ratio,
                missing_server_span_rate=e.missing_server_span_rate,
                relation_type="SQL" if e.relation_type == "SQL" else "HTTP",
                server_state="UNKNOWN_SERVER_STATE" if e.server_state == "UNKNOWN_SERVER_STATE" else "OBSERVED",
            )
            for e in edge_summaries
        ]

        for svc, ts in sorted(trace_summaries.items()):
            trace_measures: list[tuple[str, float | None, str]] = [
                ("self_time_p95_ms", ts.self_time_p95_ms, "ms"),
                ("child_wait_ratio", ts.child_wait_ratio_median, "ratio"),
                ("pool_acquire_p95_ms", ts.pool_acquire_p95_ms, "ms"),
                ("sql_execute_p95_ms", ts.sql_execute_p95_ms, "ms"),
                ("pool_vs_sql_ratio", ts.pool_vs_sql_ratio, "ratio"),
                ("local_error_origin_rate", ts.local_error_origin_rate, "ratio"),
                ("missing_server_span_rate", ts.missing_server_span_rate, "ratio"),
            ]
            top_tid = ts.sample_traces[0]["trace_id"] if ts.sample_traces else None
            for m_name, m_val, unit in trace_measures:
                if m_val is None:
                    continue
                ev_id = _make_evidence_id("trace", svc, m_name, top_tid or cutoff_iso)
                evidence.append(
                    EvidenceItem(
                        evidence_id=ev_id,
                        group_id=f"grp_trace_{svc}_{m_name}",
                        modality="trace",
                        component_uid=svc,
                        measure=m_name,
                        unit=unit,
                        value=m_val,
                        event_utc=cutoff_iso,
                        first_seen_utc=obs_iso,
                        source_ref=f"tempo:{svc}:{m_name}",
                        trace_id=top_tid,
                    )
                )
            for sample in ts.sample_traces[:5]:
                ev_id = _make_evidence_id("span", svc, sample["trace_id"])
                evidence.append(
                    EvidenceItem(
                        evidence_id=ev_id,
                        group_id=f"grp_trace_sample_{sample['trace_id'][:12]}",
                        modality="trace",
                        component_uid=svc,
                        measure="trace_sample",
                        unit="ms",
                        value=sample["total_ms"],
                        event_utc=cutoff_iso,
                        first_seen_utc=obs_iso,
                        source_ref=(
                            f"tempo:trace:{sample['trace_id']}"
                            f"|self={sample['self_ms']}|pool={sample['pool_acq_ms']}"
                            f"|sql={sample['sql_ms']}|cwr={sample['child_wait_ratio']}"
                            f"|missing_srv={sample['missing_server_span']}"
                        ),
                        trace_id=sample["trace_id"],
                    )
                )

        # 3. Logs normalization (strict cutoff + deduplication by (trace_id, service, error_category))
        raw_logs: list[LogRecord] = loki_res.data if isinstance(loki_res.data, list) else []
        valid_log_counts_by_svc: dict[str, int] = {}
        for rec in raw_logs:
            try:
                rec_dt = parse_utc(rec.ts_utc)
            except Exception:
                continue
            if rec_dt <= analysis_cutoff_utc:
                valid_log_counts_by_svc[rec.service] = valid_log_counts_by_svc.get(rec.service, 0) + 1

        log_summaries = deduplicate_logs(raw_logs, analysis_cutoff_utc, req_counts)
        for svc, ls in sorted(log_summaries.items()):
            for cat, rate in sorted(ls.category_rates.items()):
                ev_id = _make_evidence_id("lograte", svc, cat, cutoff_iso)
                evidence.append(
                    EvidenceItem(
                        evidence_id=ev_id,
                        group_id=f"grp_log_{svc}_{cat}",
                        modality="log",
                        component_uid=svc,
                        measure=f"log_rate_{cat}",
                        unit="events_per_req",
                        value=rate,
                        event_utc=cutoff_iso,
                        first_seen_utc=obs_iso,
                        source_ref=f"loki:{svc}:{cat}",
                        trace_id=None,
                    )
                )
            for grp in ls.dedup_groups[:10]:
                ev_id = _make_evidence_id("loggrp", grp.group_id)
                evidence.append(
                    EvidenceItem(
                        evidence_id=ev_id,
                        group_id=grp.group_id,
                        modality="log",
                        component_uid=svc,
                        measure=f"log_event_{grp.error_category}",
                        unit="count",
                        value=grp.sample_message,
                        event_utc=grp.first_ts_utc,
                        first_seen_utc=obs_iso,
                        source_ref=f"loki:group:{grp.group_id}:raw_count={grp.raw_count}",
                        trace_id=grp.trace_id,
                    )
                )

        # 4. DB Wait Snapshot normalization (`app_db.vw_db_waits`) — strict <= analysis_cutoff_utc (A01)
        db_data: dict[str, Any] | None = db_res.data if isinstance(db_res.data, dict) else None
        effective_db_status = db_res.status
        effective_db_received = 1 if (db_res.status == "AVAILABLE" and db_data is not None) else 0
        if db_data is not None:
            raw_db_obs = db_data.get("observed_at_utc") or db_data.get("ts_utc")
            db_dt: datetime | None = None
            if raw_db_obs is not None:
                try:
                    db_dt = parse_utc(raw_db_obs)
                except Exception:
                    db_dt = None
            if db_dt is None or db_dt > analysis_cutoff_utc:
                # Reject post-cutoff or timestamp-less live DB snapshot before creating evidence or coverage!
                db_data = None
                effective_db_status = "UNAVAILABLE"
                effective_db_received = 0
                query_failures.append(
                    QueryFailure(
                        source="app_db",
                        modality="db_stat",
                        error_code="POST_CUTOFF_OR_MISSING_TS",
                        message="Excluded db_stat snapshot lacking parseable timestamp <= analysis_cutoff_utc",
                        occurred_at_utc=obs_iso,
                    )
                )
            else:
                db_obs = utc_iso(db_dt)
                db_items = [
                    ("pg_blocked_sessions", db_data.get("blocked_sessions"), "sessions"),
                    ("pg_lock_waiting_sessions", db_data.get("lock_waiting_sessions"), "sessions"),
                    ("pg_max_lock_wait_ms", db_data.get("max_lock_wait_ms"), "ms"),
                    ("pg_active_connections", db_data.get("active_connections"), "connections"),
                    ("pg_busy_connections", db_data.get("busy_connections"), "connections"),
                    ("pg_max_connections", db_data.get("max_connections"), "connections"),
                    ("db_conn_headroom_ratio", db_data.get("headroom_ratio"), "ratio"),
                ]
                for m_name, m_val, unit in db_items:
                    if m_val is None:
                        continue
                    ev_id = _make_evidence_id("dbstat", "app-postgres", m_name, db_obs)
                    evidence.append(
                        EvidenceItem(
                            evidence_id=ev_id,
                            group_id=f"grp_db_{m_name}",
                            modality="db_stat",
                            component_uid="app-postgres",
                            measure=m_name,
                            unit=unit,
                            value=m_val,
                            event_utc=db_obs,
                            first_seen_utc=obs_iso,
                            source_ref=f"app_db:vw_db_waits:{m_name}",
                            trace_id=None,
                        )
                    )

        # If cluster discovery was unavailable/empty, derive only actually-observed telemetry components
        # with unknown/null cluster metadata (never fabricate fresh K8s replicas/digests!).
        if not components:
            observed_uids = sorted(
                set(metrics_by_svc.keys())
                | set(trace_summaries.keys())
                | set(valid_log_counts_by_svc.keys())
                | {e.caller for e in edges}
                | {e.callee for e in edges}
                | ({"app-postgres"} if db_data is not None else set())
            )
            components = [
                ComponentSnapshot(
                    component_uid=uid,
                    component_type="database" if "postgres" in uid else "service",
                    image_digest=None,
                    pool_profile_id=None,
                    revision_age_seconds=None,
                    replicas_desired=None,
                    replicas_ready=None,
                )
                for uid in observed_uids
            ]

        # 5. Per-component, per-modality coverage (strict modality isolation & exact sample counts: A03)
        coverage: list[ModalityCoverage] = []
        coverage_uids = [c.component_uid for c in components] or [
            "booking-gateway",
            "availability-service",
            "reservation-service",
            "app-postgres",
        ]
        for uid in coverage_uids:
            # Metric coverage (isolated strictly to Prometheus metrics — never flipped by db_stat!)
            m_received = len(metrics_by_svc.get(uid, {}))
            has_metric = m_received > 0
            m_status = (
                prom_res.status
                if has_metric
                else ("UNAVAILABLE" if prom_res.status == "UNAVAILABLE" else "PARTIAL")
            )
            coverage.append(
                ModalityCoverage(
                    component_uid=uid,
                    modality="metric",
                    expected_samples=prom_res.expected_samples,
                    received_samples=m_received,
                    lag_ms=prom_res.lag_ms,
                    status=m_status,  # type: ignore[arg-type]
                )
            )
            # Log coverage (exact count of cutoff-valid logs for uid; 0 when query returned 0 events!)
            l_status = loki_res.status
            l_received = valid_log_counts_by_svc.get(uid, 0)
            coverage.append(
                ModalityCoverage(
                    component_uid=uid,
                    modality="log",
                    expected_samples=1,
                    received_samples=l_received,
                    lag_ms=loki_res.lag_ms,
                    status=l_status,  # type: ignore[arg-type]
                )
            )
            # Trace coverage
            t_cnt = trace_summaries[uid].trace_count if uid in trace_summaries else 0
            if raw_traces and not trace_summaries:
                # All returned traces were post-cutoff -> 0 usable trace samples
                t_status = "UNAVAILABLE"
            else:
                t_status = (
                    tempo_res.status
                    if t_cnt > 0
                    else ("UNAVAILABLE" if tempo_res.status == "UNAVAILABLE" else "PARTIAL")
                )
            coverage.append(
                ModalityCoverage(
                    component_uid=uid,
                    modality="trace",
                    expected_samples=max(tempo_res.expected_samples, 1),
                    received_samples=t_cnt,
                    lag_ms=tempo_res.lag_ms,
                    status=t_status,  # type: ignore[arg-type]
                )
            )
            # DB stat coverage (reflects post-cutoff exclusion)
            coverage.append(
                ModalityCoverage(
                    component_uid=uid,
                    modality="db_stat",
                    expected_samples=1,
                    received_samples=effective_db_received,
                    lag_ms=db_res.lag_ms if effective_db_received > 0 else None,
                    status=effective_db_status,  # type: ignore[arg-type]
                )
            )

        # 6. Contradiction detection
        contradictions = detect_contradictions(components, edges, evidence)

        workload_ctx = WorkloadContext(
            offered_rps=round(offered_rps, 4),
            load_tier=classify_load_tier(offered_rps),  # type: ignore[arg-type]
            replicas_by_service={
                c.component_uid: int(c.replicas_ready)
                for c in components
                if c.replicas_ready is not None
            },
            recent_hpa_events=list(k8s_data.get("hpa_events") or []),
        )

        # Ensure deterministic ordering of lists before canonical hashing
        evidence.sort(key=lambda e: (e.modality, e.component_uid, e.measure, e.evidence_id))
        edges.sort(key=lambda e: (e.caller, e.callee, e.relation_type))
        components.sort(key=lambda c: c.component_uid)
        coverage.sort(key=lambda c: (c.component_uid, c.modality))

        # Final anti-future verification sweep on every evidence item
        for ev in evidence:
            if parse_utc(ev.event_utc) > analysis_cutoff_utc:
                raise ValueError(f"Anti-future violation: evidence {ev.evidence_id} has event_utc > analysis_cutoff_utc")

        draft: dict[str, Any] = {
            "schema_version": "1.0",
            "incident_id": incident_id,
            "app_id": app_id,
            "operation": operation,
            "event_onset_estimate_utc": utc_iso(event_onset_estimate_utc) if event_onset_estimate_utc else None,
            "window_start_utc": utc_iso(window_start_utc),
            "window_end_utc": utc_iso(min(window_end_utc, analysis_cutoff_utc)),
            "analysis_cutoff_utc": cutoff_iso,
            "observed_at_utc": obs_iso,
            "clock_skew_ms": 0.0,
            "trigger_symptom": trigger_symptom,
            "entry_component": entry_component,
            "workload_context": workload_ctx.model_dump(mode="json"),
            "baseline_ref": baseline_ref,
            "components": [c.model_dump(mode="json") for c in components],
            "edges": [e.model_dump(mode="json") for e in edges],
            "evidence": [e.model_dump(mode="json") for e in evidence],
            "coverage": [c.model_dump(mode="json") for c in coverage],
            "contradictions": [c.model_dump(mode="json") for c in contradictions],
            "query_failures": [q.model_dump(mode="json") for q in query_failures],
        }
        draft["context_digest"] = compute_context_digest(draft)
        return ContextBundle.model_validate(draft)
