"""Observed NetworkX DiGraph & downstream propagation dampening (docs/05 §5.3 Step 3)."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

import networkx as nx


@dataclass
class DependencyGraphAnalysis:
    graph: nx.DiGraph
    dampening_by_component: dict[str, float]
    missing_server_rate_by_component: dict[str, float]
    missing_edge_flags: list[dict[str, Any]] = field(default_factory=list)

    def component_neighborhood(self, component_uid: str) -> dict[str, Any]:
        """Structured snapshot returned to the agent's `get_dependency_graph` tool."""
        if component_uid not in self.graph:
            return {
                "component_uid": component_uid,
                "upstream": [],
                "downstream": [],
                "dampening_factor": 1.0,
                "missing_edges": [],
            }
        upstream = [
            {
                "caller": u,
                "sample_count": int(d.get("sample_count", 0)),
                "error_count": int(d.get("error_count", 0)),
                "mean_wait_ratio": float(d.get("mean_wait_ratio", 0.0)),
                "missing_server_span_rate": float(d.get("missing_server_span_rate", 0.0)),
            }
            for u, _, d in self.graph.in_edges(component_uid, data=True)
        ]
        downstream = [
            {
                "callee": v,
                "relation_type": d.get("relation_type", "HTTP"),
                "sample_count": int(d.get("sample_count", 0)),
                "error_count": int(d.get("error_count", 0)),
                "mean_wait_ratio": float(d.get("mean_wait_ratio", 0.0)),
                "missing_server_span_rate": float(d.get("missing_server_span_rate", 0.0)),
                "server_state": d.get("server_state", "OBSERVED"),
            }
            for _, v, d in self.graph.out_edges(component_uid, data=True)
        ]
        missing_edges = [
            f for f in self.missing_edge_flags if f["caller"] == component_uid or f["callee"] == component_uid
        ]
        return {
            "component_uid": component_uid,
            "upstream": upstream,
            "downstream": downstream,
            "dampening_factor": round(self.dampening_by_component.get(component_uid, 1.0), 4),
            "missing_edges": missing_edges,
        }


def build_observed_digraph(components: list[Any], edges: list[Any], min_edge_samples: int = 1) -> nx.DiGraph:
    """Build a directed call graph from observed spans + DB edges and K8s component inventory."""
    graph = nx.DiGraph()
    for comp in components:
        uid = comp.component_uid if hasattr(comp, "component_uid") else comp["component_uid"]
        ctype = comp.component_type if hasattr(comp, "component_type") else comp.get("component_type", "service")
        graph.add_node(uid, component_type=ctype)

    for edge in edges:
        caller = edge.caller if hasattr(edge, "caller") else edge["caller"]
        callee = edge.callee if hasattr(edge, "callee") else edge["callee"]
        samples = int(edge.sample_count if hasattr(edge, "sample_count") else edge.get("sample_count", 0))
        if samples < min_edge_samples:
            continue
        err_count = int(edge.error_count if hasattr(edge, "error_count") else edge.get("error_count", 0))
        wait_ratio = float(edge.mean_wait_ratio if hasattr(edge, "mean_wait_ratio") else edge.get("mean_wait_ratio", 0.0))
        missing_rate = float(
            edge.missing_server_span_rate
            if hasattr(edge, "missing_server_span_rate")
            else edge.get("missing_server_span_rate", 0.0)
        )
        rel_type = (
            edge.relation_type
            if hasattr(edge, "relation_type")
            else edge.get("relation_type", "SQL" if callee == "app-postgres" else "HTTP")
        )
        srv_state = (
            edge.server_state
            if hasattr(edge, "server_state")
            else edge.get("server_state", "UNKNOWN_SERVER_STATE" if missing_rate > 0.0 else "OBSERVED")
        )
        if caller not in graph:
            graph.add_node(caller, component_type="service")
        if callee not in graph:
            graph.add_node(callee, component_type="database" if "postgres" in callee else "service")
        graph.add_edge(
            caller,
            callee,
            sample_count=samples,
            error_count=err_count,
            mean_wait_ratio=min(1.0, max(0.0, wait_ratio)),
            missing_server_span_rate=min(1.0, max(0.0, missing_rate)),
            relation_type=rel_type,
            server_state=srv_state,
        )
    return graph


def compute_propagation_dampening(
    graph: nx.DiGraph,
    local_z_by_component: dict[str, float],
    downstream_z_threshold: float = 2.0,
) -> dict[str, float]:
    """
    Compute downstream propagation dampening gamma(c) in [0.15, 1.0]:
      gamma(c) = 1 - 0.85 * max_{d in Out(c)} (edge_wait_share(c -> d) * I[z_local(d) > 2.0])
    """
    dampening: dict[str, float] = {}
    for node in graph.nodes:
        max_wait_on_anomalous = 0.0
        for _, callee, edata in graph.out_edges(node, data=True):
            callee_z = float(local_z_by_component.get(callee, 0.0))
            if callee_z > downstream_z_threshold:
                wait_share = float(edata.get("mean_wait_ratio", 0.0))
                if wait_share > max_wait_on_anomalous:
                    max_wait_on_anomalous = wait_share
        gamma = 1.0 - 0.85 * min(1.0, max(0.0, max_wait_on_anomalous))
        dampening[node] = round(max(0.15, min(1.0, gamma)), 4)
    return dampening


def analyze_dependency_graph(
    components: list[Any],
    edges: list[Any],
    local_z_by_component: dict[str, float],
) -> DependencyGraphAnalysis:
    """Build observed DiGraph and compute dampening + missing-server-span diagnostics."""
    graph = build_observed_digraph(components, edges)
    dampening = compute_propagation_dampening(graph, local_z_by_component)

    missing_by_comp: dict[str, float] = {node: 0.0 for node in graph.nodes}
    missing_flags: list[dict[str, Any]] = []
    for u, v, edata in graph.edges(data=True):
        rate = float(edata.get("missing_server_span_rate", 0.0))
        missing_by_comp[u] = max(missing_by_comp.get(u, 0.0), rate)
        missing_by_comp[v] = max(missing_by_comp.get(v, 0.0), rate)
        if rate > 0.0 or edata.get("server_state") == "UNKNOWN_SERVER_STATE":
            missing_flags.append(
                {
                    "caller": u,
                    "callee": v,
                    "missing_server_span_rate": round(rate, 4),
                    "server_state": "UNKNOWN_SERVER_STATE",
                }
            )

    return DependencyGraphAnalysis(
        graph=graph,
        dampening_by_component=dampening,
        missing_server_rate_by_component=missing_by_comp,
        missing_edge_flags=missing_flags,
    )
