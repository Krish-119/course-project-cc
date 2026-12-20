"""Deterministic Pool Connection Budget Equation (docs/13 §13.2, BR-13).

Equation:
    C_demand = sum_s((maxReplicas_s + maxSurge_s + terminating_s) * workers_s
                     * (pool_size_s + max_overflow_s))
               + C_monitoring + C_reserve

Hard Eligibility Rule:
    Execute ONLY if C_demand <= 0.85 * pg_max_connections.
Disqualification:
    - Any client with unbounded overflow (max_overflow < 0)
    - Unknown active external DB connections (unknown_external_connections > 0 or has_unknown_clients)
    - Invalid / non-positive pg_max_connections, pool_size, workers, or max_replicas
"""

from __future__ import annotations

from decimal import Decimal
from typing import Sequence

from .models import PoolBudgetEvaluation, PoolClientBudget

HEADROOM_NUMERATOR = 85
HEADROOM_DENOMINATOR = 100
HEADROOM_FACTOR = 0.85


def evaluate_pool_budget(
    *,
    pg_max_connections: int,
    clients: Sequence[PoolClientBudget],
    monitoring_reserve: int = 5,
    ops_reserve: int = 5,
    unknown_external_connections: int = 0,
    has_unknown_clients: bool = False,
) -> PoolBudgetEvaluation:
    """Evaluate worst-case simultaneous PostgreSQL connection demand."""
    client_inputs = [c.model_dump(mode="json") for c in clients]
    per_client: dict[str, int] = {}

    def _fail(reason: str, c_demand: int = 0) -> PoolBudgetEvaluation:
        max_allowed = float(
            (Decimal(max(pg_max_connections, 0)) * Decimal(HEADROOM_NUMERATOR))
            / Decimal(HEADROOM_DENOMINATOR)
        )
        headroom_conns = max_allowed - c_demand
        headroom_ratio = (
            (pg_max_connections - c_demand) / pg_max_connections
            if pg_max_connections > 0
            else 0.0
        )
        return PoolBudgetEvaluation(
            passed=False,
            pg_max_connections=pg_max_connections,
            headroom_factor=HEADROOM_FACTOR,
            max_allowed_connections=max_allowed,
            c_demand=c_demand,
            monitoring_reserve=monitoring_reserve,
            ops_reserve=ops_reserve,
            headroom_connections=round(headroom_conns, 4),
            headroom_ratio=round(headroom_ratio, 4),
            per_client_demand=per_client,
            client_inputs=client_inputs,
            rejection_reason=reason,
        )

    if pg_max_connections <= 0:
        return _fail("INVALID_PG_MAX_CONNECTIONS")
    if monitoring_reserve < 0 or ops_reserve < 0:
        return _fail("INVALID_RESERVE_CONFIGURATION")
    if has_unknown_clients or unknown_external_connections > 0:
        return _fail("POOL_BUDGET_UNKNOWN_CLIENTS")
    if not clients:
        return _fail("POOL_BUDGET_NO_CLIENTS")

    total_client_demand = 0
    for client in clients:
        if client.max_overflow < 0:
            return _fail(
                f"POOL_BUDGET_UNBOUNDED_OVERFLOW:{client.service_name}",
                c_demand=total_client_demand + monitoring_reserve + ops_reserve,
            )
        if (
            client.max_replicas <= 0
            or client.max_surge < 0
            or client.terminating_pods < 1
            or client.workers <= 0
            or client.pool_size <= 0
        ):
            return _fail(
                f"POOL_BUDGET_INVALID_CLIENT_CONFIG:{client.service_name}",
                c_demand=total_client_demand + monitoring_reserve + ops_reserve,
            )
        pod_multiplier = (
            client.max_replicas + client.max_surge + client.terminating_pods
        )
        demand = pod_multiplier * client.workers * (client.pool_size + client.max_overflow)
        per_client[client.service_name] = demand
        total_client_demand += demand

    c_demand = total_client_demand + monitoring_reserve + ops_reserve
    # Exact integer cross-multiplication avoids floating-point boundary drift.
    passed = (c_demand * HEADROOM_DENOMINATOR) <= (
        pg_max_connections * HEADROOM_NUMERATOR
    )
    max_allowed = float(
        (Decimal(pg_max_connections) * Decimal(HEADROOM_NUMERATOR))
        / Decimal(HEADROOM_DENOMINATOR)
    )
    headroom_conns = max_allowed - c_demand
    headroom_ratio = (pg_max_connections - c_demand) / pg_max_connections

    return PoolBudgetEvaluation(
        passed=passed,
        pg_max_connections=pg_max_connections,
        headroom_factor=HEADROOM_FACTOR,
        max_allowed_connections=max_allowed,
        c_demand=c_demand,
        monitoring_reserve=monitoring_reserve,
        ops_reserve=ops_reserve,
        headroom_connections=round(headroom_conns, 4),
        headroom_ratio=round(headroom_ratio, 4),
        per_client_demand=per_client,
        client_inputs=client_inputs,
        rejection_reason=None if passed else "POOL_BUDGET_EXCEEDED",
    )
