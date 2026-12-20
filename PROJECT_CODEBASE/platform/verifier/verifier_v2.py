"""W11 Independent Recovery Verifier & 7-Attribution Engine.

Separates execution success, mitigation, durable repair, verified recovery, and incident closure.
Never treats HTTP 200 or K8s PodReady alone as recovery proof, and never misattributes native
Kubernetes recovery or fault expiration cleanup to AIOps action causality.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from math import isfinite
from typing import Literal, Sequence

AttributionLabel = Literal[
    "NATIVE_RECOVERY",
    "SPONTANEOUS_RECOVERY",
    "FAULT_EXPIRED_OR_TEST_CLEANUP",
    "AIOPS_ACTION_ASSOCIATED_RECOVERY",
    "AIOPS_ACTION_CAUSALLY_SUPPORTED_IN_EXPERIMENT",
    "MANUAL_RECOVERY",
    "UNKNOWN_ATTRIBUTION",
]

VerdictLabel = Literal[
    "VERIFIED_RECOVERY",
    "MITIGATED_TRANSIENT",
    "PARTIAL_RECOVERY",
    "FAILED",
    "INCONCLUSIVE",
]


@dataclass(frozen=True)
class RecoveryCheckInputs:
    incident_id: str
    action_id: str | None
    action_dispatched_by_aiops: bool
    # None means the collector has no intervention history for this window.
    native_recovery_event: bool | None = None
    manual_intervention: bool = False
    fault_injector_expired_or_cleaned: bool = False
    controlled_experiment_no_cleanup: bool = False
    sli_windows_success_rates: Sequence[float] = ()
    sli_windows_p95_ms: Sequence[float] = ()
    desired_state_converged: bool = False
    original_mechanism_cleared: bool = False
    business_integrity_ok: bool = False
    baseline_demand_rps: float = 20.0
    verification_demand_rps: float = 20.0
    relapse_detected: bool = False
    missing_required_signals: bool = False
    min_success_rate: float = 0.99
    max_p95_ms: float = 500.0
    min_comparable_demand_ratio: float = 0.50


@dataclass(frozen=True)
class RecoveryVerificationV2:
    incident_id: str
    action_id: str | None
    verdict: VerdictLabel
    attribution: AttributionLabel
    safe_to_close_incident: bool
    checks: dict[str, bool] = field(default_factory=dict)
    reasons: list[str] = field(default_factory=list)


def verify_generalized_recovery(inp: RecoveryCheckInputs) -> RecoveryVerificationV2:
    """Evaluate all 6 independent recovery criteria + strict 7-label attribution."""
    reasons: list[str] = []

    rates, latencies = inp.sli_windows_success_rates, inp.sli_windows_p95_ms
    def finite(value: float) -> bool:
        return type(value) in (int, float) and isfinite(value)

    valid = (
        len(rates) == len(latencies) == 3
        and all(finite(rate) and 0 <= rate <= 1 for rate in rates)
        and all(finite(ms) and ms >= 0 for ms in latencies)
        and finite(inp.baseline_demand_rps) and inp.baseline_demand_rps > 0
        and finite(inp.verification_demand_rps) and inp.verification_demand_rps >= 0
    )
    if inp.missing_required_signals or not valid:
        return RecoveryVerificationV2(
            incident_id=inp.incident_id,
            action_id=inp.action_id,
            verdict="INCONCLUSIVE",
            attribution="UNKNOWN_ATTRIBUTION",
            safe_to_close_incident=False,
            checks={"fresh_slis": False},
            reasons=["MISSING_OR_STALE_VERIFICATION_SIGNALS"],
        )

    demand_ratio = inp.verification_demand_rps / max(inp.baseline_demand_rps, 1e-6)
    comparable_workload = demand_ratio >= inp.min_comparable_demand_ratio

    sli_ok = (
        len(inp.sli_windows_success_rates) == len(inp.sli_windows_p95_ms)
        and all(sr >= inp.min_success_rate for sr in inp.sli_windows_success_rates)
        and all(p95 <= inp.max_p95_ms for p95 in inp.sli_windows_p95_ms)
    )
    checks = {
        "fresh_slis": sli_ok,
        "desired_state_converged": inp.desired_state_converged,
        "original_mechanism_cleared": inp.original_mechanism_cleared,
        "business_integrity_ok": inp.business_integrity_ok,
        "comparable_workload": comparable_workload,
        "relapse_free": not inp.relapse_detected,
    }

    if not comparable_workload:
        reasons.append(f"WORKLOAD_DROP_MASKED_FAILURE:{demand_ratio:.2f}<{inp.min_comparable_demand_ratio}")
        return RecoveryVerificationV2(
            incident_id=inp.incident_id,
            action_id=inp.action_id,
            verdict="INCONCLUSIVE",
            attribution="UNKNOWN_ATTRIBUTION",
            safe_to_close_incident=False,
            checks=checks,
            reasons=reasons,
        )

    if inp.relapse_detected:
        reasons.append("SYMPTOM_RELAPSED_DURING_OBSERVATION_WINDOW")
        return RecoveryVerificationV2(
            incident_id=inp.incident_id,
            action_id=inp.action_id,
            verdict="MITIGATED_TRANSIENT" if sli_ok else "FAILED",
            attribution="UNKNOWN_ATTRIBUTION",
            safe_to_close_incident=False,
            checks=checks,
            reasons=reasons,
        )

    if not sli_ok or not inp.business_integrity_ok:
        reasons.append("SLI_OR_BUSINESS_INTEGRITY_FAILED")
        return RecoveryVerificationV2(
            incident_id=inp.incident_id,
            action_id=inp.action_id,
            verdict="FAILED",
            attribution="UNKNOWN_ATTRIBUTION",
            safe_to_close_incident=False,
            checks=checks,
            reasons=reasons,
        )

    if not (inp.desired_state_converged and inp.original_mechanism_cleared):
        reasons.append("SLIS_OK_BUT_UNDERLYING_MECHANISM_OR_STATE_UNCONVERGED")
        return RecoveryVerificationV2(
            incident_id=inp.incident_id,
            action_id=inp.action_id,
            verdict="PARTIAL_RECOVERY",
            attribution="UNKNOWN_ATTRIBUTION",
            safe_to_close_incident=False,
            checks=checks,
            reasons=reasons,
        )

    # All 6 recovery checks passed — determine honest causal/observational attribution across all 7 labels (AUD-16)
    if inp.fault_injector_expired_or_cleaned:
        attr: AttributionLabel = "FAULT_EXPIRED_OR_TEST_CLEANUP"
    elif inp.native_recovery_event:
        attr = "NATIVE_RECOVERY"
    elif inp.manual_intervention:
        attr = "MANUAL_RECOVERY"
    elif inp.action_dispatched_by_aiops and inp.controlled_experiment_no_cleanup:
        attr = "AIOPS_ACTION_CAUSALLY_SUPPORTED_IN_EXPERIMENT"
    elif inp.action_dispatched_by_aiops:
        attr = "AIOPS_ACTION_ASSOCIATED_RECOVERY"
    elif inp.native_recovery_event is False:
        attr = "SPONTANEOUS_RECOVERY"
    else:
        attr = "UNKNOWN_ATTRIBUTION"

    return RecoveryVerificationV2(
        incident_id=inp.incident_id,
        action_id=inp.action_id,
        verdict="VERIFIED_RECOVERY",
        attribution=attr,
        safe_to_close_incident=True,
        checks=checks,
        reasons=["ALL_RECOVERY_CRITERIA_VERIFIED"],
    )
