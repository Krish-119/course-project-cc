"""7 Typed Read-Only Investigation Tools scoped strictly to frozen ContextBundle & RAG (docs/07 §7.4)."""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any

from .validator import sanitize_untrusted_text

if __package__ and __package__.startswith("platform."):
    from platform.context.models import ContextBundle
    from platform.worker.graph.dependency import DependencyGraphAnalysis
    from platform.worker.retrieval.retriever import HybridRetriever
else:
    _platform_dir = str(Path(__file__).resolve().parents[1])
    if _platform_dir not in sys.path:
        sys.path.insert(0, _platform_dir)
    from context.models import ContextBundle
    from worker.graph.dependency import DependencyGraphAnalysis
    from worker.retrieval.retriever import HybridRetriever

# Strictly allowlisted read-only tool names (ZERO shell, ZERO K8s-write, ZERO DB-write!)
ALLOWED_TOOL_NAMES: frozenset[str] = frozenset(
    {
        "get_metrics_summary",
        "search_correlated_logs",
        "get_trace_breakdown",
        "get_dependency_graph",
        "get_deployment_history",
        "get_db_wait_snapshot",
        "search_knowledge_base",
    }
)


class ReadOnlyToolRegistry:
    """Executes the 7 read-only tools strictly over a frozen ContextBundle + approved RAG chunks."""

    def __init__(
        self,
        bundle: ContextBundle,
        graph_analysis: DependencyGraphAnalysis,
        retriever: HybridRetriever,
        *,
        db_conn: Any | None = None,
        is_blind_eval: bool = False,
        max_tool_calls: int = 6,
    ) -> None:
        self.bundle = bundle
        self.graph_analysis = graph_analysis
        self.retriever = retriever
        self.db_conn = db_conn
        self.is_blind_eval = is_blind_eval
        self.max_tool_calls = max_tool_calls
        self.tool_calls_used: int = 0
        self.retrieved_chunk_ids: set[str] = set()
        self.call_log: list[dict[str, Any]] = []

    async def call(self, tool_name: str, args: dict[str, Any] | None = None) -> dict[str, Any]:
        """Dispatch an allowlisted read-only tool call within budget."""
        if tool_name not in ALLOWED_TOOL_NAMES:
            raise PermissionError(f"Tool '{tool_name}' is not in the read-only tool allowlist")
        if self.tool_calls_used >= self.max_tool_calls:
            return {"status": "BUDGET_EXCEEDED", "max_tool_calls": self.max_tool_calls}

        params = args or {}
        self.tool_calls_used += 1

        if tool_name == "get_metrics_summary":
            result = self.get_metrics_summary(
                component_uid=str(params.get("component_uid", "")),
                metric_names=list(params.get("metric_names") or []),
            )
        elif tool_name == "search_correlated_logs":
            result = self.search_correlated_logs(
                component_uid=str(params.get("component_uid", "")),
                error_category=params.get("error_category"),
                limit=int(params.get("limit", 10)),
            )
        elif tool_name == "get_trace_breakdown":
            result = self.get_trace_breakdown(
                component_uid=str(params.get("component_uid", "")),
                filter_mode=str(params.get("filter", "slowest")),
                limit=int(params.get("limit", 5)),
            )
        elif tool_name == "get_dependency_graph":
            result = self.get_dependency_graph(component_uid=str(params.get("component_uid", "")))
        elif tool_name == "get_deployment_history":
            result = self.get_deployment_history(
                component_uid=str(params.get("component_uid", "")),
                lookback_minutes=int(params.get("lookback_minutes", 60)),
            )
        elif tool_name == "get_db_wait_snapshot":
            result = self.get_db_wait_snapshot()
        elif tool_name == "search_knowledge_base":
            result = await self.search_knowledge_base(
                query_text=str(params.get("query_text", "")),
                doc_types=params.get("doc_types"),
                mechanism_filter=params.get("mechanism_filter"),
                component_filter=params.get("component_filter"),
                top_k=int(params.get("top_k", 5)),
            )
        else:
            raise PermissionError(f"Tool '{tool_name}' blocked")

        self.call_log.append({"tool": tool_name, "args": params, "status": result.get("status", "OK")})
        return result

    def get_metrics_summary(self, component_uid: str, metric_names: list[str] | None = None) -> dict[str, Any]:
        names_cap = set((metric_names or [])[:8])
        measures = []
        for ev in self.bundle.evidence:
            if ev.modality == "metric" and ev.component_uid == component_uid:
                if names_cap and ev.measure not in names_cap:
                    continue
                measures.append(
                    {
                        "name": ev.measure,
                        "current": ev.value,
                        "unit": ev.unit,
                        "evidence_id": ev.evidence_id,
                    }
                )
        if not measures:
            return {"status": "UNAVAILABLE", "reason": f"No metric evidence for {component_uid}", "measures": []}
        return {"status": "OK", "component_uid": component_uid, "measures": measures[:8]}

    def search_correlated_logs(
        self,
        component_uid: str,
        error_category: str | None = None,
        limit: int = 10,
    ) -> dict[str, Any]:
        cap = max(1, min(limit, 10))
        groups = []
        for ev in self.bundle.evidence:
            if ev.modality == "log" and ev.component_uid == component_uid and ev.measure.startswith("log_event_"):
                cat = ev.measure.removeprefix("log_event_")
                if error_category and cat != error_category.upper():
                    continue
                groups.append(
                    {
                        "group_id": ev.group_id,
                        "category": cat,
                        "sample_msg": sanitize_untrusted_text(str(ev.value or ""))[0],
                        "trace_id": ev.trace_id,
                        "evidence_id": ev.evidence_id,
                    }
                )
        if not groups:
            return {"status": "UNAVAILABLE", "groups": []}
        return {"status": "OK", "component_uid": component_uid, "event_groups": groups[:cap]}

    def get_trace_breakdown(
        self,
        component_uid: str,
        filter_mode: str = "slowest",
        limit: int = 5,
    ) -> dict[str, Any]:
        cap = max(1, min(limit, 5))
        traces = []
        for ev in self.bundle.evidence:
            if ev.modality == "trace" and ev.component_uid == component_uid and ev.measure == "trace_sample":
                # Parse encoded metadata from source_ref
                parts = dict(
                    seg.split("=", 1) for seg in ev.source_ref.split("|")[1:] if "=" in seg
                )
                traces.append(
                    {
                        "trace_id": ev.trace_id,
                        "total_ms": ev.value,
                        "self_ms": float(parts.get("self", 0.0)),
                        "pool_acq_ms": float(parts.get("pool", 0.0)),
                        "sql_ms": float(parts.get("sql", 0.0)),
                        "child_wait_ratio": float(parts.get("cwr", 0.0)),
                        "missing_server_span": parts.get("missing_srv", "False") == "True",
                        "evidence_id": ev.evidence_id,
                    }
                )
        if filter_mode == "errored":
            traces.sort(key=lambda t: (not t["missing_server_span"], -float(t["total_ms"] or 0.0)))
        else:
            traces.sort(key=lambda t: -float(t["total_ms"] or 0.0))
        if not traces:
            # Also include aggregate trace evidence items if sample breakdown is absent
            agg = [
                {"measure": ev.measure, "value": ev.value, "evidence_id": ev.evidence_id}
                for ev in self.bundle.evidence
                if ev.modality == "trace" and ev.component_uid == component_uid
            ]
            if not agg:
                return {"status": "UNAVAILABLE", "traces": []}
            return {"status": "OK", "component_uid": component_uid, "aggregate_trace_measures": agg[:cap], "traces": []}
        return {"status": "OK", "component_uid": component_uid, "traces": traces[:cap]}

    def get_dependency_graph(self, component_uid: str) -> dict[str, Any]:
        snap = self.graph_analysis.component_neighborhood(component_uid)
        snap["status"] = "OK"
        return snap

    def get_deployment_history(self, component_uid: str, lookback_minutes: int = 60) -> dict[str, Any]:
        lookback_s = max(60, min(lookback_minutes, 60) * 60)
        for comp in self.bundle.components:
            if comp.component_uid == component_uid:
                recent_deploy = comp.revision_age_seconds is not None and comp.revision_age_seconds <= lookback_s
                return {
                    "status": "OK",
                    "component_uid": component_uid,
                    "current_digest": comp.image_digest,
                    "revision_age_s": comp.revision_age_seconds,
                    "deployed_within_lookback": recent_deploy,
                    "pool_profile_id": comp.pool_profile_id,
                    "replicas_desired": comp.replicas_desired,
                    "replicas_ready": comp.replicas_ready,
                    "pod_restarts_window": comp.pod_restarts_window,
                }
        return {"status": "PARTIAL", "component_uid": component_uid, "reason": "Component not in K8s snapshot"}

    def get_db_wait_snapshot(self) -> dict[str, Any]:
        db_evs = {
            ev.measure: ev for ev in self.bundle.evidence if ev.modality == "db_stat" and ev.component_uid == "app-postgres"
        }
        if not db_evs:
            return {"status": "UNAVAILABLE", "reason": "No app_db vw_db_waits evidence in frozen bundle"}
        primary_ev = db_evs.get("pg_blocked_sessions") or next(iter(db_evs.values()))
        return {
            "status": "OK",
            "blocked_sessions": db_evs["pg_blocked_sessions"].value if "pg_blocked_sessions" in db_evs else None,
            "lock_waiting_sessions": db_evs["pg_lock_waiting_sessions"].value if "pg_lock_waiting_sessions" in db_evs else None,
            "max_lock_wait_ms": db_evs["pg_max_lock_wait_ms"].value if "pg_max_lock_wait_ms" in db_evs else None,
            "active_conns": db_evs["pg_active_connections"].value if "pg_active_connections" in db_evs else None,
            "max_conns": db_evs["pg_max_connections"].value if "pg_max_connections" in db_evs else None,
            "headroom_ratio": db_evs["db_conn_headroom_ratio"].value if "db_conn_headroom_ratio" in db_evs else None,
            "evidence_id": primary_ev.evidence_id,
            "all_evidence_ids": [ev.evidence_id for ev in db_evs.values()],
        }

    async def search_knowledge_base(
        self,
        query_text: str,
        doc_types: list[str] | None = None,
        mechanism_filter: list[str] | None = None,
        component_filter: list[str] | None = None,
        top_k: int = 5,
    ) -> dict[str, Any]:
        res = await self.retriever.retrieve_from_db(
            self.db_conn,
            query_text,
            doc_types=doc_types,
            mechanism_filter=mechanism_filter,
            component_filter=component_filter,
            top_k=max(1, min(top_k, 5)),
            is_blind_eval=self.is_blind_eval,
        )
        safe_chunks = []
        for chunk in res.chunks:
            self.retrieved_chunk_ids.add(chunk.chunk_id)
            cd = chunk.to_dict()
            cd["excerpt"] = sanitize_untrusted_text(str(cd.get("excerpt") or ""))[0]
            safe_chunks.append(cd)
        return {
            "status": "OK",
            "chunks": safe_chunks,
            "rag_conflicts": res.rag_conflicts,
        }
