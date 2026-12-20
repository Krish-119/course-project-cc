"""Leak-free 18-dimensional feature extractor & contradiction/modality evaluator (docs/05 §5.3)."""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any

import numpy as np

from .schema import FEATURE_NAMES_V1, IfBackend, M1, M2, M3, M4

if __package__ and __package__.startswith("platform."):
    from platform.context.models import ContextBundle, EvidenceItem
    from platform.worker.detection.mad import WorkloadConditionedBaseline
else:
    _platform_dir = str(Path(__file__).resolve().parents[1])
    if _platform_dir not in sys.path:
        sys.path.insert(0, _platform_dir)
    from context.models import ContextBundle, EvidenceItem
    from worker.detection.mad import WorkloadConditionedBaseline


def _index_evidence(bundle: ContextBundle) -> dict[tuple[str, str], EvidenceItem]:
    """Return latest evidence item keyed by (component_uid, measure)."""
    idx: dict[tuple[str, str], EvidenceItem] = {}
    for ev in bundle.evidence:
        idx[(ev.component_uid, ev.measure)] = ev
    return idx


def _float_val(ev: EvidenceItem | None) -> float | None:
    if ev is None or ev.value is None:
        return None
    try:
        return float(ev.value)
    except (TypeError, ValueError):
        return None


def generate_legal_pairs(bundle: ContextBundle) -> list[tuple[str, str]]:
    """
    Generate all legal (component_uid, mechanism_id) pairs purely from structural
    component type and observed SQL/pool capabilities (never scenario names).
    """
    ev_idx = _index_evidence(bundle)
    sql_callers = {e.caller for e in bundle.edges if e.relation_type == "SQL"}
    pairs: list[tuple[str, str]] = []
    for comp in sorted(bundle.components, key=lambda c: c.component_uid):
        uid = comp.component_uid
        if comp.component_type == "database":
            pairs.append((uid, M4))
        else:
            has_db_pool = (
                comp.pool_profile_id is not None
                or uid in sql_callers
                or (uid, "pool_saturation_ratio") in ev_idx
                or (uid, "pool_acquire_p95_ms") in ev_idx
            )
            if has_db_pool:
                pairs.append((uid, M1))
            pairs.append((uid, M2))
            pairs.append((uid, M3))
    return pairs


def compute_local_anomaly_z(
    bundle: ContextBundle,
    baseline: WorkloadConditionedBaseline | None = None,
) -> dict[str, float]:
    """Compute raw local anomaly z-score per component (used by NetworkX dampening)."""
    base = baseline or WorkloadConditionedBaseline()
    tier = bundle.workload_context.load_tier
    if tier == "out_of_distribution":
        tier = "high"
    ev_idx = _index_evidence(bundle)
    out: dict[str, float] = {}
    for comp in bundle.components:
        uid = comp.component_uid
        zs: list[float] = []
        if comp.component_type == "database":
            blocked = _float_val(ev_idx.get((uid, "pg_blocked_sessions")))
            if blocked is not None:
                zs.append(base.z_score(uid, "db_lock_waiters", blocked, tier))
            sql_p95 = _float_val(ev_idx.get((uid, "sql_execute_p95_ms")))
            if sql_p95 is not None:
                zs.append(base.z_score(uid, "sql_execute_p95_ms", sql_p95, tier))
        else:
            for measure, metric_key in (
                ("self_time_p95_ms", "self_time_p95_ms"),
                ("pool_acquire_p95_ms", "pool_acquire_p95_ms"),
                ("local_error_origin_rate", "local_error_origin_rate"),
            ):
                val = _float_val(ev_idx.get((uid, measure)))
                if val is not None:
                    zs.append(base.z_score(uid, metric_key, val, tier))
        out[uid] = round(max(zs, default=0.0), 4)
    return out


def compute_required_coverage(component_uid: str, mechanism_id: str, bundle: ContextBundle) -> float:
    """Mean availability in [0, 1] across {metric, log, trace, db_stat} for component."""
    score_map = {"AVAILABLE": 1.0, "PARTIAL": 0.5, "STALE": 0.25, "UNAVAILABLE": 0.0}
    comp_cov = {c.modality: score_map.get(c.status, 0.0) for c in bundle.coverage if c.component_uid == component_uid}
    if not comp_cov:
        return 0.0
    required = ("metric", "log", "trace", "db_stat") if mechanism_id in (M1, M4) else ("metric", "log", "trace")
    vals = [comp_cov.get(m, 0.0) for m in required]
    return round(float(np.mean(vals)), 3)


def evaluate_contradictions(
    component_uid: str,
    mechanism_id: str,
    bundle: ContextBundle,
    *,
    db_lock_waiters_norm: float,
    pool_vs_sql_ratio: float | None,
    child_wait_ratio: float,
    recent_release_flag: float,
) -> tuple[float, list[str]]:
    """Return (contradiction_score in [0,1], contradicting_evidence_ids) for (component, mechanism)."""
    score = 0.0
    contra_ids: list[str] = []
    ev_idx = _index_evidence(bundle)

    # 1. Explicit Context Bundle contradictions targeting this (component, mechanism)
    for item in bundle.contradictions:
        comp_match = item.target_component in (None, component_uid)
        mech_match = item.target_mechanism in (None, mechanism_id)
        if comp_match and mech_match:
            score = max(score, float(item.severity))
            contra_ids.extend(item.contradicting_ids)

    # 2. Mechanism-specific deterministic contradiction checks
    db_blocked_ev = ev_idx.get(("app-postgres", "pg_blocked_sessions"))
    db_headroom_ev = ev_idx.get(("app-postgres", "db_conn_headroom_ratio"))
    sql_ev = ev_idx.get((component_uid, "sql_execute_p95_ms")) or ev_idx.get(("app-postgres", "sql_execute_p95_ms"))
    pvs_ev = ev_idx.get((component_uid, "pool_vs_sql_ratio"))
    cwr_ev = ev_idx.get((component_uid, "child_wait_ratio"))

    if mechanism_id == M1:
        if db_lock_waiters_norm >= 0.40:  # >= 2 blocked sessions
            score = max(score, min(1.0, 0.65 + 0.35 * db_lock_waiters_norm))
            for ev in (db_blocked_ev, sql_ev):
                if ev:
                    contra_ids.append(ev.evidence_id)
        elif db_lock_waiters_norm >= 0.20:  # >= 1 blocked session
            score = max(score, 0.72)
            if db_blocked_ev:
                contra_ids.append(db_blocked_ev.evidence_id)
        if pool_vs_sql_ratio is not None and pool_vs_sql_ratio <= 0.35:
            score = max(score, 0.80)
            for ev in (pvs_ev, sql_ev):
                if ev:
                    contra_ids.append(ev.evidence_id)

    elif mechanism_id == M2:
        if child_wait_ratio >= 0.70:
            score = max(score, 0.80)
            if cwr_ev:
                contra_ids.append(cwr_ev.evidence_id)
        if recent_release_flag < 0.5:
            score = max(score, 0.55)

    elif mechanism_id == M3:
        if child_wait_ratio >= 0.70:
            score = max(score, 0.75)
            if cwr_ev:
                contra_ids.append(cwr_ev.evidence_id)
        if db_lock_waiters_norm >= 0.20:
            score = max(score, 0.70)
            if db_blocked_ev:
                contra_ids.append(db_blocked_ev.evidence_id)
        if recent_release_flag >= 0.5:
            score = max(score, 0.45)

    elif mechanism_id == M4:
        # Pure M1 contradicts M4 when 0 blocked sessions AND SQL is fast
        if db_lock_waiters_norm == 0.0 and pool_vs_sql_ratio is not None and pool_vs_sql_ratio >= 0.70:
            score = max(score, 0.85)
            for ev in (db_headroom_ev, db_blocked_ev, sql_ev):
                if ev:
                    contra_ids.append(ev.evidence_id)

    # Deduplicate preserving deterministic order
    seen: set[str] = set()
    dedup_ids = []
    for eid in contra_ids:
        if eid not in seen:
            seen.add(eid)
            dedup_ids.append(eid)
    return round(min(1.0, max(0.0, score)), 3), dedup_ids


def count_corroborating_modalities(
    mechanism_id: str,
    feat_dict: dict[str, float],
    observed_modalities: set[str] | None = None,
) -> int:
    """
    Count distinct primary modalities (`metric`, `log`, `trace`, `db_stat`) with non-empty
    supporting observations — never two derived features of one modality (BR-11).
    """
    modalities: set[str] = set()
    if mechanism_id == M1:
        if feat_dict["pool_saturation_ratio"] >= 0.80 or feat_dict["if_multivariate_score"] >= 0.55:
            modalities.add("metric")
        if feat_dict["z_pool_acquire_p95"] >= 2.0 and feat_dict["pool_vs_sql_ratio"] >= 0.55:
            modalities.add("trace")
        if feat_dict["z_log_pool_timeout_rate"] >= 2.0:
            modalities.add("log")
        if feat_dict["db_lock_waiters_norm"] == 0.0 and feat_dict["db_conn_headroom_ratio"] >= 0.30:
            modalities.add("db_stat")
    elif mechanism_id == M2:
        if feat_dict["if_multivariate_score"] >= 0.50 or feat_dict["z_local_error_rate"] >= 2.0:
            modalities.add("metric")
        if feat_dict["z_local_self_time_p95"] >= 2.0 or (feat_dict["z_local_error_rate"] >= 2.0 and feat_dict["child_wait_ratio"] <= 0.50):
            modalities.add("trace")
        if feat_dict["z_log_handler_err_rate"] >= 2.0:
            modalities.add("log")
    elif mechanism_id == M3:
        if feat_dict["if_multivariate_score"] >= 0.55:
            modalities.add("metric")
        if feat_dict["z_local_self_time_p95"] >= 2.0 and feat_dict["child_wait_ratio"] <= 0.50:
            modalities.add("trace")
        if feat_dict["z_log_handler_err_rate"] >= 1.5:
            modalities.add("log")
    elif mechanism_id == M4:
        if feat_dict["db_lock_waiters_norm"] >= 0.20:
            modalities.add("db_stat")
        if feat_dict["z_sql_exec_p95"] >= 2.0:
            modalities.add("trace")
        if feat_dict["z_log_lock_timeout_rate"] >= 2.0:
            modalities.add("log")
        if feat_dict["if_multivariate_score"] >= 0.50:
            modalities.add("metric")
    if observed_modalities is not None:
        modalities &= observed_modalities
    return len(modalities)


def determine_if_backend(
    component_uid: str,
    bundle: ContextBundle,
    if_score_by_component: dict[str, float] | None = None,
) -> IfBackend:
    """Return explicit Isolation Forest provenance (`fitted_isolation_forest` | `heuristic_proxy` | `unavailable`, A13)."""
    if if_score_by_component is not None and component_uid in if_score_by_component:
        return "fitted_isolation_forest"
    ev_idx = _index_evidence(bundle)
    if _float_val(ev_idx.get((component_uid, "if_multivariate_score"))) is not None:
        return "fitted_isolation_forest"
    p95_val = _float_val(ev_idx.get((component_uid, "p95_ms")))
    err_val = _float_val(ev_idx.get((component_uid, "err_rate")))
    if p95_val is not None or err_val is not None:
        return "heuristic_proxy"
    return "unavailable"


def extract_18d_features(
    *,
    component_uid: str,
    mechanism_id: str,
    bundle: ContextBundle,
    dampening_factor: float,
    baseline: WorkloadConditionedBaseline | None = None,
    if_score_by_component: dict[str, float] | None = None,
) -> tuple[np.ndarray, dict[str, float], list[str], float, list[str], int]:
    """
    Extract exact 18-d leak-free feature vector for `(component_uid, mechanism_id)`.
    Returns:
      (vec_18d, feat_dict, supporting_evidence_ids, contradiction_score, contradicting_evidence_ids, corroborating_modalities)
    """
    base = baseline or WorkloadConditionedBaseline()
    tier = bundle.workload_context.load_tier
    if tier == "out_of_distribution":
        tier = "high"
    ev_idx = _index_evidence(bundle)
    comp_map = {c.component_uid: c for c in bundle.components}
    comp = comp_map.get(component_uid)
    is_db = comp is not None and comp.component_type == "database"
    sql_callers = sorted({e.caller for e in bundle.edges if e.callee == component_uid and e.relation_type == "SQL"})

    supporting_ids: list[str] = []

    def _rec(ev: EvidenceItem | None, condition: bool) -> None:
        if ev is not None and condition:
            supporting_ids.append(ev.evidence_id)

    # f01: z_local_self_time_p95
    st_ev = ev_idx.get((component_uid, "self_time_p95_ms"))
    st_val = _float_val(st_ev)
    f01 = dampening_factor * base.z_score(component_uid, "self_time_p95_ms", st_val, tier) if st_val is not None else 0.0
    _rec(st_ev, mechanism_id in (M2, M3) and f01 >= 2.0)

    # f02: z_pool_acquire_p95
    pa_ev = ev_idx.get((component_uid, "pool_acquire_p95_ms"))
    pa_val = _float_val(pa_ev)
    f02 = base.z_score(component_uid, "pool_acquire_p95_ms", pa_val, tier) if pa_val is not None else 0.0
    _rec(pa_ev, mechanism_id == M1 and f02 >= 2.0)

    # f03: z_sql_exec_p95
    sql_ev = ev_idx.get((component_uid, "sql_execute_p95_ms"))
    sql_val = _float_val(sql_ev)
    f03 = base.z_score(component_uid, "sql_execute_p95_ms", sql_val, tier) if sql_val is not None else 0.0
    _rec(sql_ev, mechanism_id == M4 and f03 >= 2.0)

    # f04: pool_vs_sql_ratio
    pvs_ev = ev_idx.get((component_uid, "pool_vs_sql_ratio"))
    pvs_val = _float_val(pvs_ev)
    if pvs_val is None and is_db and sql_callers:
        caller_pvs = [_float_val(ev_idx.get((c, "pool_vs_sql_ratio"))) for c in sql_callers]
        valid_pvs = [v for v in caller_pvs if v is not None]
        if valid_pvs:
            pvs_val = float(np.mean(valid_pvs))
    f04 = float(np.clip(pvs_val, 0.0, 1.0)) if pvs_val is not None else 0.0
    _rec(pvs_ev, (mechanism_id == M1 and f04 >= 0.65) or (mechanism_id == M4 and pvs_val is not None and f04 <= 0.40))

    # f05: pool_saturation_ratio
    ps_ev = ev_idx.get((component_uid, "pool_saturation_ratio"))
    ps_val = _float_val(ps_ev)
    f05 = float(np.clip(ps_val, 0.0, 1.0)) if ps_val is not None else 0.0
    _rec(ps_ev, mechanism_id == M1 and f05 >= 0.85)

    # f06: db_lock_waiters_norm
    blk_ev = ev_idx.get(("app-postgres", "pg_blocked_sessions"))
    blk_val = _float_val(blk_ev)
    f06 = float(min((blk_val or 0.0) / 5.0, 1.0)) if blk_val is not None else 0.0
    _rec(blk_ev, mechanism_id == M4 and f06 >= 0.20)

    # f07: db_conn_headroom_ratio
    hd_ev = ev_idx.get(("app-postgres", "db_conn_headroom_ratio"))
    hd_val = _float_val(hd_ev)
    f07 = float(np.clip(hd_val, 0.0, 1.0)) if hd_val is not None else 0.0
    _rec(hd_ev, mechanism_id == M1 and f07 >= 0.30 and f06 == 0.0)

    # f08: z_local_error_rate
    le_ev = ev_idx.get((component_uid, "local_error_origin_rate")) or ev_idx.get((component_uid, "err_rate"))
    le_val = _float_val(le_ev)
    f08 = dampening_factor * base.z_score(component_uid, "local_error_origin_rate", le_val, tier) if le_val is not None else 0.0
    _rec(le_ev, mechanism_id in (M1, M2) and f08 >= 2.0)

    # f09: z_log_pool_timeout_rate
    lp_ev = ev_idx.get((component_uid, "log_rate_POOL_TIMEOUT"))
    lp_val = _float_val(lp_ev)
    f09 = base.z_score(component_uid, "log_rate_POOL_TIMEOUT", lp_val, tier) if lp_val is not None else 0.0
    _rec(lp_ev, mechanism_id == M1 and f09 >= 2.0)

    # f10: z_log_lock_timeout_rate (for database component, aggregate SQL callers' lock timeout logs)
    ll_ev = ev_idx.get((component_uid, "log_rate_DB_LOCK_WAIT"))
    ll_val = _float_val(ll_ev)
    if ll_val is None and is_db:
        search_callers = sql_callers or [c.component_uid for c in bundle.components if c.component_type == "service"]
        best_ev: EvidenceItem | None = None
        best_val = -1.0
        for caller in search_callers:
            cand_ev = ev_idx.get((caller, "log_rate_DB_LOCK_WAIT"))
            cand_v = _float_val(cand_ev)
            if cand_v is not None and cand_v > best_val:
                best_val = cand_v
                best_ev = cand_ev
        if best_ev is not None:
            ll_ev = best_ev
            ll_val = best_val
    f10 = base.z_score(component_uid, "log_rate_DB_LOCK_WAIT", ll_val, tier) if ll_val is not None else 0.0
    _rec(ll_ev, mechanism_id == M4 and f10 >= 2.0)

    # f11: z_log_handler_err_rate
    lh_ev = ev_idx.get((component_uid, "log_rate_APP_HANDLER_ERR"))
    lh_val = _float_val(lh_ev)
    f11 = base.z_score(component_uid, "log_rate_APP_HANDLER_ERR", lh_val, tier) if lh_val is not None else 0.0
    _rec(lh_ev, mechanism_id in (M2, M3) and f11 >= 2.0)

    # f12: if_multivariate_score (strictly metric-scoped when heuristic proxy is used; A13)
    if_ev = ev_idx.get((component_uid, "if_multivariate_score"))
    if_val = (if_score_by_component or {}).get(component_uid)
    if if_val is None:
        if_val = _float_val(if_ev)
    if if_val is None:
        # Derive conservative bounded proxy strictly from available metric observations (never db_stat)
        p95_val = _float_val(ev_idx.get((component_uid, "p95_ms")))
        err_val = _float_val(ev_idx.get((component_uid, "err_rate")))
        if p95_val is not None or err_val is not None:
            z_p95 = base.z_score(component_uid, "p95_ms", p95_val, tier) if p95_val is not None else 0.0
            z_err = base.z_score(component_uid, "err_rate", err_val, tier) if err_val is not None else 0.0
            if_val = float(np.clip(max(z_p95, z_err) / 10.0, 0.0, 1.0))
        else:
            if_val = 0.0
    f12 = float(np.clip(if_val, 0.0, 1.0))
    _rec(if_ev, f12 >= 0.60)

    # f13: recent_release_flag
    f13 = 1.0 if (comp is not None and comp.revision_age_seconds is not None and comp.revision_age_seconds <= 1800) else 0.0

    # f14: release_x_local_anom
    f14 = round(f13 * max(0.0, f01 + f08) / 2.0, 4)

    # f15: child_wait_ratio
    cwr_ev = ev_idx.get((component_uid, "child_wait_ratio"))
    cwr_val = _float_val(cwr_ev)
    f15 = float(np.clip(cwr_val, 0.0, 1.0)) if cwr_val is not None else 0.0

    # f16: missing_server_span_rate
    mss_ev = ev_idx.get((component_uid, "missing_server_span_rate"))
    mss_val = _float_val(mss_ev)
    f16 = float(np.clip(max(mss_val or 0.0, bundle.max_missing_server_span_rate(component_uid)), 0.0, 1.0))

    # f17: modality_coverage
    f17 = compute_required_coverage(component_uid, mechanism_id, bundle)

    # f18: mechanism_contradiction_penalty
    contra_score, contra_ids = evaluate_contradictions(
        component_uid,
        mechanism_id,
        bundle,
        db_lock_waiters_norm=f06,
        pool_vs_sql_ratio=pvs_val,
        child_wait_ratio=f15,
        recent_release_flag=f13,
    )
    f18 = contra_score

    values = [
        round(float(f01), 4),
        round(float(f02), 4),
        round(float(f03), 4),
        round(float(f04), 4),
        round(float(f05), 4),
        round(float(f06), 4),
        round(float(f07), 4),
        round(float(f08), 4),
        round(float(f09), 4),
        round(float(f10), 4),
        round(float(f11), 4),
        round(float(f12), 4),
        round(float(f13), 4),
        round(float(f14), 4),
        round(float(f15), 4),
        round(float(f16), 4),
        round(float(f17), 4),
        round(float(f18), 4),
    ]
    vec = np.asarray(values, dtype=np.float64)
    feat_dict = dict(zip(FEATURE_NAMES_V1, values))

    observed_modalities: set[str] = set()
    for ev in bundle.evidence:
        if ev.modality in ("metric", "trace") and ev.component_uid == component_uid:
            observed_modalities.add(ev.modality)
        elif ev.modality == "log" and (ev.component_uid == component_uid or is_db):
            observed_modalities.add("log")
        elif ev.modality == "db_stat":
            observed_modalities.add("db_stat")

    corr_modalities = count_corroborating_modalities(mechanism_id, feat_dict, observed_modalities)

    # Deduplicate supporting evidence IDs deterministically
    seen: set[str] = set()
    supp_dedup = []
    for eid in supporting_ids:
        if eid not in seen:
            seen.add(eid)
            supp_dedup.append(eid)

    return vec, feat_dict, supp_dedup, contra_score, contra_ids, corr_modalities
