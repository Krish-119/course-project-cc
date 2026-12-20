"""Deterministic cross-modality contradiction detector (docs/06 §6.3 & §6.6)."""

from __future__ import annotations

from .models import ComponentSnapshot, Contradiction, EvidenceItem, ObservedEdge


def detect_contradictions(
    components: list[ComponentSnapshot],
    edges: list[ObservedEdge],
    evidence: list[EvidenceItem],
) -> list[Contradiction]:
    """
    Preserve cross-modality contradictions explicitly rather than overwriting signals.
    Each contradiction links supporting_ids and contradicting_ids and targets a
    specific `(component, mechanism)` pair where applicable.
    """
    contradictions: list[Contradiction] = []

    by_comp_measure: dict[tuple[str, str], EvidenceItem] = {}
    for ev in evidence:
        by_comp_measure[(ev.component_uid, ev.measure)] = ev

    db_blocked_ev = by_comp_measure.get(("app-postgres", "pg_blocked_sessions"))
    db_blocked = float(db_blocked_ev.value) if db_blocked_ev and isinstance(db_blocked_ev.value, (int, float)) else 0.0

    for comp in components:
        uid = comp.component_uid
        if comp.component_type != "service":
            continue

        pool_sat_ev = by_comp_measure.get((uid, "pool_saturation_ratio"))
        pool_sat = float(pool_sat_ev.value) if pool_sat_ev and isinstance(pool_sat_ev.value, (int, float)) else 0.0
        pvs_ev = by_comp_measure.get((uid, "pool_vs_sql_ratio"))
        pvs = float(pvs_ev.value) if pvs_ev and isinstance(pvs_ev.value, (int, float)) else None
        sql_ev = by_comp_measure.get((uid, "sql_execute_p95_ms"))

        # 1. CONTRADICTION_POOL_FULL_UNDER_DB_LOCK (docs/06 §6.6 critical F1 vs F3 guard)
        if pool_sat >= 0.85 and db_blocked >= 1.0:
            contra_ids = [ev.evidence_id for ev in (db_blocked_ev, sql_ev, pvs_ev) if ev is not None]
            supp_ids = [pool_sat_ev.evidence_id] if pool_sat_ev is not None else []
            severity = 1.0 if db_blocked >= 2.0 or (pvs is not None and pvs <= 0.45) else 0.75
            contradictions.append(
                Contradiction(
                    code="CONTRADICTION_POOL_FULL_UNDER_DB_LOCK",
                    description=(
                        f"{uid} connection pool is saturated ({pool_sat:.2f}), BUT app-postgres reports "
                        f"{int(db_blocked)} active blocked lock waiters — pool saturation may be a "
                        f"downstream symptom of DB lock contention."
                    ),
                    supporting_ids=supp_ids,
                    contradicting_ids=contra_ids,
                    target_component=uid,
                    target_mechanism="M1_CLIENT_POOL_EXHAUSTION",
                    severity=severity,
                )
            )

        # 2. Pool saturation high while pool_vs_sql_ratio is very low (SQL slow, pool acquire fast)
        elif pool_sat >= 0.85 and pvs is not None and pvs <= 0.35:
            contra_ids = [ev.evidence_id for ev in (pvs_ev, sql_ev) if ev is not None]
            supp_ids = [pool_sat_ev.evidence_id] if pool_sat_ev is not None else []
            contradictions.append(
                Contradiction(
                    code="CONTRADICTION_POOL_SATURATED_SQL_DOMINATED",
                    description=(
                        f"{uid} pool saturation is {pool_sat:.2f}, BUT trace breakdown shows "
                        f"pool_vs_sql_ratio={pvs:.2f} (SQL execution dominates over pool acquire wait)."
                    ),
                    supporting_ids=supp_ids,
                    contradicting_ids=contra_ids,
                    target_component=uid,
                    target_mechanism="M1_CLIENT_POOL_EXHAUSTION",
                    severity=0.80,
                )
            )

        # 3. Decoy release guard (C3): recent release on a service whose latency is downstream-wait dominated
        cwr_ev = by_comp_measure.get((uid, "child_wait_ratio"))
        cwr = float(cwr_ev.value) if cwr_ev and isinstance(cwr_ev.value, (int, float)) else 0.0
        if comp.revision_age_seconds is not None and comp.revision_age_seconds <= 1800 and cwr >= 0.70:
            contradictions.append(
                Contradiction(
                    code="CONTRADICTION_RECENT_RELEASE_WITH_DOWNSTREAM_WAIT",
                    description=(
                        f"{uid} was recently deployed ({comp.revision_age_seconds}s ago), BUT "
                        f"child_wait_ratio={cwr:.2f} shows latency is spent waiting on a downstream callee."
                    ),
                    supporting_ids=[],
                    contradicting_ids=[cwr_ev.evidence_id] if cwr_ev is not None else [],
                    target_component=uid,
                    target_mechanism="M2_RELEASE_REGRESSION",
                    severity=0.85,
                )
            )

    # 4. Missing server-side spans (F4 ambiguity guard)
    for edge in edges:
        if edge.missing_server_span_rate > 0.40:
            contradictions.append(
                Contradiction(
                    code="CONTRADICTION_MISSING_SERVER_SPANS",
                    description=(
                        f"Edge {edge.caller} -> {edge.callee} has missing_server_span_rate="
                        f"{edge.missing_server_span_rate:.2f} (>0.40); server-side state is UNKNOWN_SERVER_STATE."
                    ),
                    supporting_ids=[],
                    contradicting_ids=[],
                    target_component=edge.callee,
                    target_mechanism=None,
                    severity=0.90,
                )
            )

    return contradictions
