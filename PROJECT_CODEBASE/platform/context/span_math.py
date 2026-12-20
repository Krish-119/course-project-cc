"""Distributed trace span math: clipped-union self-time, pool vs SQL spans, edge stats."""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field
from typing import Any

import numpy as np


@dataclass(frozen=True)
class SpanRecord:
    trace_id: str
    span_id: str
    parent_span_id: str | None
    service: str
    name: str
    kind: str  # SERVER, CLIENT, INTERNAL, PRODUCER, CONSUMER
    start_ms: float
    end_ms: float
    is_error: bool = False
    attributes: dict[str, Any] = field(default_factory=dict)

    @property
    def duration_ms(self) -> float:
        return max(0.0, self.end_ms - self.start_ms)


@dataclass
class ComponentTraceSummary:
    component_uid: str
    trace_count: int
    self_time_p50_ms: float | None
    self_time_p95_ms: float | None
    child_wait_ratio_median: float | None
    pool_acquire_p95_ms: float | None
    sql_execute_p95_ms: float | None
    pool_vs_sql_ratio: float | None
    local_error_origin_rate: float | None
    missing_server_span_rate: float
    sample_traces: list[dict[str, Any]] = field(default_factory=list)


@dataclass
class EdgeTraceSummary:
    caller: str
    callee: str
    relation_type: str  # HTTP or SQL
    sample_count: int
    error_count: int
    mean_wait_ratio: float
    missing_server_span_rate: float
    server_state: str  # OBSERVED or UNKNOWN_SERVER_STATE


def clipped_union_measure(parent_start: float, parent_end: float, children: list[tuple[float, float]]) -> float:
    """Compute Lebesgue measure |U_j [max(a_s, a_j), min(b_s, b_j)]| preventing double-subtraction."""
    if parent_end <= parent_start or not children:
        return 0.0
    clipped: list[tuple[float, float]] = []
    for c_start, c_end in children:
        lo = max(parent_start, c_start)
        hi = min(parent_end, c_end)
        if hi > lo:
            clipped.append((lo, hi))
    if not clipped:
        return 0.0
    clipped.sort(key=lambda iv: (iv[0], iv[1]))
    merged_lo, merged_hi = clipped[0]
    total = 0.0
    for lo, hi in clipped[1:]:
        if lo <= merged_hi:
            if hi > merged_hi:
                merged_hi = hi
        else:
            total += merged_hi - merged_lo
            merged_lo, merged_hi = lo, hi
    total += merged_hi - merged_lo
    return total


def compute_span_self_time(span: SpanRecord, direct_children: list[SpanRecord]) -> tuple[float, float]:
    """Return (self_time_ms, child_wait_ratio) for a span using clipped-union child intervals."""
    dur = span.duration_ms
    if dur <= 0.0:
        return 0.0, 0.0
    child_union = clipped_union_measure(
        span.start_ms,
        span.end_ms,
        [(c.start_ms, c.end_ms) for c in direct_children],
    )
    self_time = max(0.0, dur - child_union)
    ratio = min(1.0, max(0.0, child_union / max(dur, 1e-6)))
    return self_time, ratio


def _is_pool_acquire_span(span: SpanRecord) -> bool:
    name_l = span.name.lower()
    return (
        name_l == "db.pool.acquire"
        or "db.pool.acquire" in name_l
        or str(span.attributes.get("db.operation", "")).lower() == "pool.acquire"
    )


def _is_sql_execute_span(span: SpanRecord) -> bool:
    name_l = span.name.lower()
    db_sys = str(span.attributes.get("db.system", "")).lower()
    return (
        name_l == "db.sql.execute"
        or "db.sql.execute" in name_l
        or (db_sys == "postgresql" and not _is_pool_acquire_span(span))
    )


def _infer_callee_from_client_span(span: SpanRecord) -> str | None:
    for key in ("peer.service", "net.peer.name", "server.address", "http.host", "target.service"):
        val = span.attributes.get(key)
        if isinstance(val, str) and val.strip():
            host = val.split(":")[0].strip()
            if host:
                return host
    return None


def stratified_sample_traces(
    traces: dict[str, list[SpanRecord]],
    max_errored_or_slow: int = 100,
    max_normal: int = 100,
    slow_threshold_ms: float = 500.0,
) -> tuple[dict[str, list[SpanRecord]], float]:
    """Deterministic stratified sampling up to 200 traces (100 errored/slow + 100 normal)."""
    if not traces:
        return {}, 1.0
    errored_or_slow: list[str] = []
    normal: list[str] = []
    for trace_id in sorted(traces.keys()):
        spans = traces[trace_id]
        has_err = any(s.is_error for s in spans)
        max_dur = max((s.duration_ms for s in spans), default=0.0)
        if has_err or max_dur >= slow_threshold_ms:
            errored_or_slow.append(trace_id)
        else:
            normal.append(trace_id)

    def _even_pick(items: list[str], cap: int) -> list[str]:
        if len(items) <= cap:
            return items
        step = len(items) / cap
        return [items[int(i * step)] for i in range(cap)]

    picked = _even_pick(errored_or_slow, max_errored_or_slow) + _even_pick(normal, max_normal)
    sampled = {tid: traces[tid] for tid in picked}
    ratio = len(sampled) / max(len(traces), 1)
    return sampled, ratio


def analyze_traces(
    traces: dict[str, list[SpanRecord]],
    cutoff_ms: float | None = None,
) -> tuple[dict[str, ComponentTraceSummary], list[EdgeTraceSummary]]:
    """Compute per-component trace statistics and observed dependency edges."""
    self_times: dict[str, list[float]] = defaultdict(list)
    wait_ratios: dict[str, list[float]] = defaultdict(list)
    pool_waits: dict[str, list[float]] = defaultdict(list)
    sql_execs: dict[str, list[float]] = defaultdict(list)
    server_total: dict[str, int] = defaultdict(int)
    local_error_origins: dict[str, int] = defaultdict(int)
    comp_trace_ids: dict[str, set[str]] = defaultdict(set)
    comp_samples: dict[str, list[dict[str, Any]]] = defaultdict(list)

    edge_samples: dict[tuple[str, str, str], int] = defaultdict(int)
    edge_errors: dict[tuple[str, str, str], int] = defaultdict(int)
    edge_waits: dict[tuple[str, str, str], list[float]] = defaultdict(list)
    edge_client_err_total: dict[tuple[str, str, str], int] = defaultdict(int)
    edge_missing_server: dict[tuple[str, str, str], int] = defaultdict(int)

    for trace_id, raw_spans in sorted(traces.items()):
        spans = [
            s
            for s in raw_spans
            if cutoff_ms is None or (s.start_ms <= cutoff_ms and s.end_ms <= cutoff_ms)
        ]
        if not spans:
            continue
        by_id = {s.span_id: s for s in spans}
        children_by_parent: dict[str, list[SpanRecord]] = defaultdict(list)
        for s in spans:
            if s.parent_span_id and s.parent_span_id in by_id:
                children_by_parent[s.parent_span_id].append(s)

        trace_pool_by_svc: dict[str, float] = defaultdict(float)
        trace_sql_by_svc: dict[str, float] = defaultdict(float)
        trace_missing_by_svc: dict[str, bool] = defaultdict(bool)

        for s in spans:
            comp_trace_ids[s.service].add(trace_id)
            if _is_pool_acquire_span(s):
                pool_waits[s.service].append(s.duration_ms)
                trace_pool_by_svc[s.service] = max(trace_pool_by_svc[s.service], s.duration_ms)
            elif _is_sql_execute_span(s):
                sql_execs[s.service].append(s.duration_ms)
                sql_execs["app-postgres"].append(s.duration_ms)
                comp_trace_ids["app-postgres"].add(trace_id)
                trace_sql_by_svc[s.service] = max(trace_sql_by_svc[s.service], s.duration_ms)
                key = (s.service, "app-postgres", "SQL")
                edge_samples[key] += 1
                if s.is_error:
                    edge_errors[key] += 1
                parent = by_id.get(s.parent_span_id or "")
                parent_dur = parent.duration_ms if parent and parent.duration_ms > 0 else max(s.duration_ms, 1e-6)
                edge_waits[key].append(min(1.0, s.duration_ms / max(parent_dur, 1e-6)))

        for s in spans:
            direct_children = children_by_parent.get(s.span_id, [])
            if s.kind == "SERVER":
                self_ms, cwr = compute_span_self_time(s, direct_children)
                self_times[s.service].append(self_ms)
                wait_ratios[s.service].append(cwr)
                server_total[s.service] += 1
                # Local error origin: server span errored AND no direct child span errored
                if s.is_error and not any(c.is_error for c in direct_children):
                    local_error_origins[s.service] += 1

            # Cross-service parent->child edges
            for child in direct_children:
                if child.service != s.service:
                    key = (s.service, child.service, "HTTP")
                    edge_samples[key] += 1
                    if child.is_error or s.is_error:
                        edge_errors[key] += 1
                    clipped = clipped_union_measure(s.start_ms, s.end_ms, [(child.start_ms, child.end_ms)])
                    edge_waits[key].append(min(1.0, clipped / max(s.duration_ms, 1e-6)))

            # Missing server span detection on RPC CLIENT spans (non-DB)
            if s.kind == "CLIENT" and not _is_sql_execute_span(s) and not _is_pool_acquire_span(s):
                child_servers = [c for c in direct_children if c.kind == "SERVER" and c.service != s.service]
                callee = child_servers[0].service if child_servers else _infer_callee_from_client_span(s)
                if callee and callee != s.service:
                    key = (s.service, callee, "HTTP")
                    if not child_servers:
                        # Record edge even when server span never arrived!
                        edge_samples[key] += 1
                        if s.is_error:
                            edge_errors[key] += 1
                        parent = by_id.get(s.parent_span_id or "")
                        p_dur = parent.duration_ms if parent and parent.duration_ms > 0 else max(s.duration_ms, 1e-6)
                        edge_waits[key].append(min(1.0, s.duration_ms / max(p_dur, 1e-6)))
                    if s.is_error:
                        edge_client_err_total[key] += 1
                        if not child_servers:
                            edge_missing_server[key] += 1
                            trace_missing_by_svc[s.service] = True

        # Store compact per-trace breakdown (for agent get_trace_breakdown tool)
        for s in spans:
            if s.kind == "SERVER":
                direct_children = children_by_parent.get(s.span_id, [])
                self_ms, cwr = compute_span_self_time(s, direct_children)
                comp_samples[s.service].append(
                    {
                        "trace_id": trace_id,
                        "total_ms": round(s.duration_ms, 2),
                        "self_ms": round(self_ms, 2),
                        "pool_acq_ms": round(trace_pool_by_svc.get(s.service, 0.0), 2),
                        "sql_ms": round(trace_sql_by_svc.get(s.service, 0.0), 2),
                        "child_wait_ratio": round(cwr, 4),
                        "is_error": s.is_error,
                        "missing_server_span": trace_missing_by_svc.get(s.service, False),
                    }
                )

    edges: list[EdgeTraceSummary] = []
    comp_max_missing: dict[str, float] = defaultdict(float)
    for (caller, callee, rel_type), count in sorted(edge_samples.items()):
        err_total = edge_client_err_total[(caller, callee, rel_type)]
        missing = edge_missing_server[(caller, callee, rel_type)]
        missing_rate = (missing / err_total) if err_total > 0 else 0.0
        comp_max_missing[caller] = max(comp_max_missing[caller], missing_rate)
        comp_max_missing[callee] = max(comp_max_missing[callee], missing_rate)
        waits = edge_waits[(caller, callee, rel_type)]
        edges.append(
            EdgeTraceSummary(
                caller=caller,
                callee=callee,
                relation_type=rel_type,
                sample_count=count,
                error_count=edge_errors[(caller, callee, rel_type)],
                mean_wait_ratio=round(float(np.mean(waits)) if waits else 0.0, 4),
                missing_server_span_rate=round(missing_rate, 4),
                server_state="UNKNOWN_SERVER_STATE" if missing_rate > 0.0 else "OBSERVED",
            )
        )

    all_components = sorted(
        set(comp_trace_ids.keys())
        | set(self_times.keys())
        | set(pool_waits.keys())
        | set(sql_execs.keys())
    )
    summaries: dict[str, ComponentTraceSummary] = {}
    for comp in all_components:
        st = self_times.get(comp, [])
        wr = wait_ratios.get(comp, [])
        pw = pool_waits.get(comp, [])
        sq = sql_execs.get(comp, [])
        pool_p95 = float(np.percentile(pw, 95)) if pw else None
        sql_p95 = float(np.percentile(sq, 95)) if sq else None
        if pool_p95 is not None or sql_p95 is not None:
            p_val = pool_p95 or 0.0
            s_val = sql_p95 or 0.0
            pvs = p_val / max(p_val + s_val, 1.0)
        else:
            pvs = None
        srv_cnt = server_total.get(comp, 0)
        err_origin_rate = (local_error_origins.get(comp, 0) / srv_cnt) if srv_cnt > 0 else None
        samples_sorted = sorted(comp_samples.get(comp, []), key=lambda x: x["total_ms"], reverse=True)[:10]
        summaries[comp] = ComponentTraceSummary(
            component_uid=comp,
            trace_count=len(comp_trace_ids.get(comp, set())),
            self_time_p50_ms=round(float(np.percentile(st, 50)), 2) if st else None,
            self_time_p95_ms=round(float(np.percentile(st, 95)), 2) if st else None,
            child_wait_ratio_median=round(float(np.median(wr)), 4) if wr else None,
            pool_acquire_p95_ms=round(pool_p95, 2) if pool_p95 is not None else None,
            sql_execute_p95_ms=round(sql_p95, 2) if sql_p95 is not None else None,
            pool_vs_sql_ratio=round(pvs, 4) if pvs is not None else None,
            local_error_origin_rate=round(err_origin_rate, 4) if err_origin_rate is not None else None,
            missing_server_span_rate=round(comp_max_missing.get(comp, 0.0), 4),
            sample_traces=samples_sorted,
        )

    return summaries, edges


def parse_tempo_trace_json(trace_payload: dict[str, Any]) -> list[SpanRecord]:
    """Parse an OTLP/Tempo `/api/traces/{traceID}` JSON payload into SpanRecords."""
    spans: list[SpanRecord] = []
    batches = trace_payload.get("batches") or trace_payload.get("resourceSpans") or []
    kind_map = {
        1: "INTERNAL",
        2: "SERVER",
        3: "CLIENT",
        4: "PRODUCER",
        5: "CONSUMER",
        "SPAN_KIND_INTERNAL": "INTERNAL",
        "SPAN_KIND_SERVER": "SERVER",
        "SPAN_KIND_CLIENT": "CLIENT",
        "SPAN_KIND_PRODUCER": "PRODUCER",
        "SPAN_KIND_CONSUMER": "CONSUMER",
    }

    def _attrs_to_dict(attrs: list[dict[str, Any]] | None) -> dict[str, Any]:
        out: dict[str, Any] = {}
        for item in attrs or []:
            key = item.get("key")
            val = item.get("value", {})
            if not key or not isinstance(val, dict):
                continue
            for vkey in ("stringValue", "intValue", "doubleValue", "boolValue"):
                if vkey in val:
                    out[key] = val[vkey]
                    break
        return out

    for batch in batches:
        res_attrs = _attrs_to_dict(batch.get("resource", {}).get("attributes"))
        service = str(res_attrs.get("service.name", "unknown-service"))
        for scope in batch.get("scopeSpans") or batch.get("instrumentationLibrarySpans") or []:
            for sp in scope.get("spans") or []:
                attrs = _attrs_to_dict(sp.get("attributes"))
                start_ns = int(sp.get("startTimeUnixNano", 0))
                end_ns = int(sp.get("endTimeUnixNano", start_ns))
                status = sp.get("status", {})
                status_code = status.get("code")
                http_code = int(attrs.get("http.status_code", attrs.get("http.response.status_code", 0)) or 0)
                is_err = status_code in (2, "STATUS_CODE_ERROR", "ERROR") or http_code >= 500
                raw_kind = sp.get("kind", 1)
                spans.append(
                    SpanRecord(
                        trace_id=str(sp.get("traceId", "")),
                        span_id=str(sp.get("spanId", "")),
                        parent_span_id=sp.get("parentSpanId") or None,
                        service=service,
                        name=str(sp.get("name", "")),
                        kind=kind_map.get(raw_kind, str(raw_kind).upper()),
                        start_ms=start_ns / 1_000_000.0,
                        end_ms=end_ns / 1_000_000.0,
                        is_error=is_err,
                        attributes=attrs,
                    )
                )
    return spans
