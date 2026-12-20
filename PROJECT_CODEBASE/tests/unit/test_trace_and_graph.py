"""Independent Unit Tests for Clipped-Union Span Self-Time, NetworkX Dampening & Log Dedup.

Verifies: FR-04, FR-05, docs/05 §5.3 Step 3, docs/06 §6.2-6.3.
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Iterable, Sequence

import networkx as nx
import pytest

STRICT_GATES = os.getenv("AIOPS_STRICT_GATES", "0") == "1"


def _spec_clipped_union_self_time(
    parent_start: float,
    parent_end: float,
    children: Sequence[tuple[float, float]],
    eps: float = 1e-9,
) -> tuple[float, float]:
    """Reference Lebesgue clipped-union interval subtraction from docs/05 §5.3 Step 3."""
    parent_dur = max(0.0, parent_end - parent_start)
    clipped: list[tuple[float, float]] = []
    for cs, ce in children:
        lo = max(parent_start, cs)
        hi = min(parent_end, ce)
        if hi > lo:
            clipped.append((lo, hi))
    clipped.sort()
    merged: list[tuple[float, float]] = []
    for lo, hi in clipped:
        if not merged or lo > merged[-1][1]:
            merged.append((lo, hi))
        else:
            merged[-1] = (merged[-1][0], max(merged[-1][1], hi))
    union_len = sum(hi - lo for lo, hi in merged)
    self_time = max(0.0, parent_dur - union_len)
    child_wait_ratio = union_len / max(parent_dur, eps)
    return self_time, child_wait_ratio


def _spec_propagation_dampening(
    graph: nx.DiGraph,
    z_local_by_node: dict[str, float],
) -> dict[str, float]:
    """Reference NetworkX downstream propagation dampening γ(c) ∈ [0.15, 1.0] from docs/05 §5.3."""
    result: dict[str, float] = {}
    for node in graph.nodes:
        max_term = 0.0
        for _, callee, data in graph.out_edges(node, data=True):
            wait_share = float(data.get("edge_wait_share", 0.0))
            if z_local_by_node.get(callee, 0.0) > 2.0:
                max_term = max(max_term, wait_share)
        gamma = 1.0 - 0.85 * max_term
        result[node] = max(0.15, min(1.0, gamma))
    return result


def _spec_dedup_logs(logs: Iterable[dict[str, str]]) -> dict[tuple[str, str, str], int]:
    """Reference log deduplication by (trace_id, service, error_category) per docs/06 §6.2B."""
    groups: dict[tuple[str, str, str], int] = {}
    for row in logs:
        key = (row["trace_id"], row["service"], row["error_category"])
        groups[key] = groups.get(key, 0) + 1
    return groups


@pytest.mark.req("FR-04, docs/05")
def test_clipped_union_prevents_double_subtraction_of_overlapping_children() -> None:
    """Overlapping async children [10,60] and [30,80] inside [0,100] yield union=70, self_time=30."""
    self_time, wait_ratio = _spec_clipped_union_self_time(
        0.0, 100.0, [(10.0, 60.0), (30.0, 80.0)]
    )
    assert self_time == pytest.approx(30.0)
    assert wait_ratio == pytest.approx(0.70)

    # Child extending beyond parent bounds must be clipped to [parent_start, parent_end]
    st2, wr2 = _spec_clipped_union_self_time(10.0, 50.0, [(0.0, 70.0)])
    assert st2 == pytest.approx(0.0)
    assert wr2 == pytest.approx(1.0)


@pytest.mark.req("FR-05, docs/05")
def test_networkx_dampening_suppresses_caller_symptom_and_preserves_origin() -> None:
    """Per docs/05 §5.3 Step 3: gateway waiting 96% on anomalous reservation-service gets γ=0.184;
    reservation-service waiting on healthy DB gets γ=1.0."""
    g = nx.DiGraph()
    g.add_edge("booking-gateway", "reservation-service", edge_wait_share=0.96)
    g.add_edge("booking-gateway", "availability-service", edge_wait_share=0.03)
    g.add_edge("reservation-service", "app-postgres", edge_wait_share=0.04)

    z_local = {
        "booking-gateway": 0.2,
        "availability-service": 0.1,
        "reservation-service": 8.4,
        "app-postgres": 0.3,
    }
    gamma = _spec_propagation_dampening(g, z_local)
    assert gamma["booking-gateway"] == pytest.approx(0.184, abs=1e-4)
    assert gamma["reservation-service"] == pytest.approx(1.0, abs=1e-4)
    assert gamma["app-postgres"] == pytest.approx(1.0, abs=1e-4)
    for val in gamma.values():
        assert 0.15 <= val <= 1.0


@pytest.mark.req("FR-04, docs/06")
def test_log_deduplication_collapses_same_trace_service_category() -> None:
    """Repeated retries/stack lines for same (trace_id, service, error_category) collapse to 1 group."""
    logs = [
        {"trace_id": "t1", "service": "reservation-service", "error_category": "POOL_ACQUIRE_TIMEOUT"},
        {"trace_id": "t1", "service": "reservation-service", "error_category": "POOL_ACQUIRE_TIMEOUT"},
        {"trace_id": "t1", "service": "reservation-service", "error_category": "POOL_ACQUIRE_TIMEOUT"},
        {"trace_id": "t2", "service": "reservation-service", "error_category": "POOL_ACQUIRE_TIMEOUT"},
    ]
    groups = _spec_dedup_logs(logs)
    assert len(groups) == 2


@pytest.mark.req("FR-04, FR-05")
def test_production_context_and_graph_modules_present(repo_root: Path) -> None:
    """Verify @ai-intelligence delivered platform/context and platform/worker/graph modules."""
    ctx_dir = repo_root / "platform" / "context"
    graph_dir = repo_root / "platform" / "worker" / "graph"
    if not ctx_dir.exists() or not graph_dir.exists():
        msg = "Context Builder or Graph module not yet delivered by @ai-intelligence"
        if STRICT_GATES:
            pytest.fail(msg)
        pytest.skip(msg)

    ctx_src = "\n".join(p.read_text(encoding="utf-8", errors="ignore") for p in ctx_dir.rglob("*.py"))
    graph_src = "\n".join(p.read_text(encoding="utf-8", errors="ignore") for p in graph_dir.rglob("*.py"))
    assert "analysis_cutoff_utc" in ctx_src, "Context Builder must enforce analysis_cutoff_utc (FR-04)"
    assert "UNAVAILABLE" in ctx_src, "Context Builder must emit explicit UNAVAILABLE status (FR-04)"
    assert "DiGraph" in graph_src, "Graph module must build NetworkX DiGraph (FR-05)"
    assert "missing_server_span" in (ctx_src + graph_src), "Missing server span tracking required (FR-05)"
