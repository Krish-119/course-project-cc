"""W6 Generalized Mechanism & Subcase Diagnosis Engine.

Supports all 44 top-level catalogue entries (Stage 2/3/9), all 98 explicit subcases
(05_FAILURE_SUBCASES.csv), component vs mechanism separation, NetworkX propagation dampening,
concurrent faults (CON-01), lookalike disambiguation, and explicit abstention (UNK-01).
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

import networkx as nx
import numpy as np

from shared.contracts_v2 import DiagnosisV2, EvidenceSnapshotV2, HypothesisV2
from shared.registry import get_catalogue_entry, get_failure_catalogue

# Strictly leak-free generalized signal keys (zero service names, zero fault/scenario IDs, zero future keys)
GENERALIZED_FEATURES_V2: tuple[str, ...] = (
    "sli_degraded",
    "demand_ratio",
    "cpu_util",
    "cpu_throttled_ratio",
    "cpu_headroom",
    "memory_slope",
    "memory_limit_ratio",
    "oom_kill_count",
    "node_memory_pressure",
    "node_disk_pressure",
    "node_pid_pressure",
    "node_lost_heartbeat",
    "fs_free_bytes_exhausted",
    "inode_exhausted",
    "node_fs_pressure",
    "backend_quota_denied",
    "storage_io_wait_ratio",
    "pvc_bind_error",
    "pvc_attach_error",
    "pvc_mount_error",
    "storage_backend_error",
    "net_probe_latency_z",
    "net_probe_loss_ratio",
    "net_policy_deny",
    "endpoints_empty",
    "dns_lookup_error",
    "dns_direct_ip_ok",
    "dns_policy_deny",
    "tls_cert_expired",
    "tls_untrusted_chain",
    "tls_identity_mismatch",
    "tcp_connect_ok",
    "process_nonzero_exit",
    "rollout_deletion_event",
    "revision_changed",
    "server_exception_count",
    "client_4xx_only",
    "local_self_time_ratio",
    "child_wait_ratio",
    "queue_age_z",
    "consumer_rate_drop",
    "arrival_rate_spike",
    "retry_amplification_ratio",
    "probe_fail_progress_ok",
    "probe_fail_deadlock",
    "image_missing_tag",
    "image_registry_auth_err",
    "image_registry_unavail",
    "image_policy_denied",
    "sched_insufficient_res",
    "sched_taint_toleration",
    "sched_affinity",
    "sched_quota_denied",
    "sched_policy_denied",
    "service_selector_mismatch",
    "service_target_port_mismatch",
    "gateway_route_mismatch",
    "config_secret_ref_error",
    "runtime_config_changed",
    "control_plane_unavail",
    "pool_acquire_wait_z",
    "db_conn_headroom_ratio",
    "db_conn_refused_ratio",
    "db_lock_waiters",
    "db_query_plan_regression",
    "db_unreachable",
    "external_dep_unavail",
    "telemetry_missing_collector",
    "telemetry_sampling_drop",
    "telemetry_cardinality_drop",
    "telemetry_freshness_lag_s",
    "telemetry_clock_skew",
    "telemetry_conflict_flag",
    "telemetry_timestamp_conflict",
    "telemetry_coverage_bias",
    "plt_api_probe_fail",
    "plt_worker_stalled",
    "plt_queue_aging",
    "plt_storage_unavail",
    "plt_executor_stalled",
    "plt_verifier_stalled",
    "plt_notify_channel_fail",
    "plt_notify_receiver_reject",
    "sec_rbac_denied",
    "sec_cred_auth_err",
    "sec_admission_tamper",
    "sec_digest_mismatch",
    "sec_domain_integrity_fail",
    "shared_dependency_downstream",
    "concurrent_fault_flag",
    "crash_loop_state",
    "downstream_error",
    "image_pull_state",
    "memory_plateau",
    "missing_downstream_telemetry",
    "sched_pending",
    "unknown_perturbation_flag",
)

# Raw observational telemetry recorded in EvidenceSnapshotV2 for audit/inspection; not unknown fault mechanisms
_OBSERVATIONAL_MEASURES: frozenset[str] = frozenset({
    "rps",
    "sli_error_rate",
    "p95_ms",
    "pool_sat",
    "pool_acq_s",
    "dns_errors",
    "queue_depth",
    "consumer_paused",
    "observed_trace_count",
})


@dataclass(frozen=True)
class SubcaseRule:
    parent_id: str
    case_id: str
    submechanism: str
    pos_all: tuple[str, ...]
    neg_any: tuple[str, ...] = ()
    weight: float = 0.92


# Explicit mapping for all 98 discriminator rules in 05_FAILURE_SUBCASES.csv + single-submechanism catalogue entries
SUBCASE_RULES: tuple[SubcaseRule, ...] = (
    # APP-01 (5)
    SubcaseRule("APP-01", "G-APP-01.01", "application exit", ("process_nonzero_exit",), ("rollout_deletion_event", "oom_kill_count", "probe_fail_deadlock")),
    SubcaseRule("APP-01", "G-APP-01.02", "OOM kill", ("oom_kill_count", "memory_limit_ratio"), ()),
    SubcaseRule("APP-01", "G-APP-01.03", "liveness termination", ("probe_fail_deadlock", "process_nonzero_exit"), ()),
    SubcaseRule("APP-01", "G-APP-01.04", "node loss", ("node_lost_heartbeat",), ()),
    SubcaseRule("APP-01", "G-APP-01.05", "intentional termination", ("rollout_deletion_event",), ("process_nonzero_exit",)),
    # APP-02 (single)
    SubcaseRule("APP-02", "G-APP-02", "unhandled_exception", ("server_exception_count",), ("client_4xx_only",)),
    # APP-03 (10) — generic symptom-level mechanisms kept below specific root mechanisms in score
    SubcaseRule("APP-03", "G-APP-03.01", "local compute", ("local_self_time_ratio", "sli_degraded"), ("child_wait_ratio", "cpu_throttled_ratio"), weight=0.68),
    SubcaseRule("APP-03", "G-APP-03.02", "downstream wait", ("child_wait_ratio", "sli_degraded"), ("local_self_time_ratio",), weight=0.68),
    SubcaseRule("APP-03", "G-APP-03.03", "CPU saturation", ("cpu_util", "sli_degraded"), ("cpu_headroom", "cpu_throttled_ratio"), weight=0.68),
    SubcaseRule("APP-03", "G-APP-03.04", "CPU throttling", ("cpu_throttled_ratio", "sli_degraded"), (), weight=0.68),
    SubcaseRule("APP-03", "G-APP-03.05", "queueing", ("queue_age_z", "sli_degraded"), (), weight=0.68),
    SubcaseRule("APP-03", "G-APP-03.06", "storage wait", ("storage_io_wait_ratio", "sli_degraded"), (), weight=0.68),
    SubcaseRule("APP-03", "G-APP-03.07", "DB wait", ("pool_acquire_wait_z", "child_wait_ratio", "sli_degraded"), (), weight=0.68),
    SubcaseRule("APP-03", "G-APP-03.08", "network delay", ("net_probe_latency_z", "sli_degraded"), (), weight=0.68),
    SubcaseRule("APP-03", "G-APP-03.09", "lock contention", ("db_lock_waiters", "sli_degraded"), (), weight=0.68),
    SubcaseRule("APP-03", "G-APP-03.10", "rollout/config regression", ("revision_changed", "local_self_time_ratio", "sli_degraded"), (), weight=0.68),
    # APP-04 (5)
    SubcaseRule("APP-04", "G-APP-04.01", "application exception", ("server_exception_count", "sli_degraded"), ("client_4xx_only",), weight=0.68),
    SubcaseRule("APP-04", "G-APP-04.02", "dependency error", ("child_wait_ratio", "downstream_error", "sli_degraded"), (), weight=0.68),
    SubcaseRule("APP-04", "G-APP-04.03", "overload", ("demand_ratio", "cpu_util", "sli_degraded"), ("cpu_headroom",), weight=0.68),
    SubcaseRule("APP-04", "G-APP-04.04", "rollout", ("revision_changed", "server_exception_count", "sli_degraded"), (), weight=0.68),
    SubcaseRule("APP-04", "G-APP-04.05", "routing/configuration", ("gateway_route_mismatch", "sli_degraded"), ("endpoints_empty",), weight=0.68),
    # APP-05
    SubcaseRule("APP-05", "G-APP-05", "deadlock_or_stall", ("probe_fail_deadlock",), ("probe_fail_progress_ok",)),
    # RES-01..04
    SubcaseRule("RES-01", "G-RES-01", "cpu_saturation", ("cpu_util", "sli_degraded"), ("cpu_headroom", "cpu_throttled_ratio")),
    SubcaseRule("RES-02", "G-RES-02", "container_cpu_throttling", ("cpu_throttled_ratio", "sli_degraded"), ()),
    SubcaseRule("RES-03", "G-RES-03", "memory_leak_growth", ("memory_slope", "sli_degraded"), ("memory_plateau",)),
    SubcaseRule("RES-04", "G-RES-04", "container_oom", ("oom_kill_count", "memory_limit_ratio"), ("node_memory_pressure",)),
    # RES-05 (3)
    SubcaseRule("RES-05", "G-RES-05.01", "node memory pressure", ("node_memory_pressure",), ("oom_kill_count",)),
    SubcaseRule("RES-05", "G-RES-05.02", "node disk pressure", ("node_disk_pressure",), ("fs_free_bytes_exhausted",)),
    SubcaseRule("RES-05", "G-RES-05.03", "node PID pressure", ("node_pid_pressure",), ()),
    # STO-01 (4)
    SubcaseRule("STO-01", "G-STO-01.01", "volume byte capacity", ("fs_free_bytes_exhausted",), ()),
    SubcaseRule("STO-01", "G-STO-01.02", "inode exhaustion", ("inode_exhausted",), ()),
    SubcaseRule("STO-01", "G-STO-01.03", "node filesystem", ("node_fs_pressure",), ("fs_free_bytes_exhausted",)),
    SubcaseRule("STO-01", "G-STO-01.04", "backend quota", ("backend_quota_denied",), ("fs_free_bytes_exhausted",)),
    # STO-02
    SubcaseRule("STO-02", "G-STO-02", "slow_storage_io", ("storage_io_wait_ratio", "sli_degraded"), ()),
    # STO-03 (4)
    SubcaseRule("STO-03", "G-STO-03.01", "bind failure", ("pvc_bind_error",), ("pvc_attach_error",)),
    SubcaseRule("STO-03", "G-STO-03.02", "attach failure", ("pvc_attach_error",), ("pvc_mount_error",)),
    SubcaseRule("STO-03", "G-STO-03.03", "mount failure", ("pvc_mount_error",), ()),
    SubcaseRule("STO-03", "G-STO-03.04", "backend failure", ("storage_backend_error",), ()),
    # NET-01
    SubcaseRule("NET-01", "G-NET-01", "network_delay_loss", ("net_probe_latency_z", "net_probe_loss_ratio"), ()),
    # NET-02 (3)
    SubcaseRule("NET-02", "G-NET-02.01", "policy denial", ("net_policy_deny",), ("endpoints_empty",)),
    SubcaseRule("NET-02", "G-NET-02.02", "endpoint absence", ("endpoints_empty",), ()),
    SubcaseRule("NET-02", "G-NET-02.03", "path interruption", ("net_probe_loss_ratio",), ("net_policy_deny", "endpoints_empty", "tcp_connect_ok", "net_probe_latency_z"), weight=0.84),
    # NET-03 (4)
    SubcaseRule("NET-03", "G-NET-03.01", "resolver failure", ("dns_lookup_error", "dns_direct_ip_ok"), ()),
    SubcaseRule("NET-03", "G-NET-03.02", "Service/discovery error", ("service_selector_mismatch",), ("dns_lookup_error",)),
    SubcaseRule("NET-03", "G-NET-03.03", "DNS-path policy denial", ("dns_policy_deny",), ()),
    SubcaseRule("NET-03", "G-NET-03.04", "dependency unreachability", ("net_probe_loss_ratio",), ("dns_lookup_error", "net_probe_latency_z"), weight=0.84),
    # NET-04 (3)
    SubcaseRule("NET-04", "G-NET-04.01", "expired certificate", ("tcp_connect_ok", "tls_cert_expired"), ()),
    SubcaseRule("NET-04", "G-NET-04.02", "untrusted chain", ("tcp_connect_ok", "tls_untrusted_chain"), ("tls_identity_mismatch",)),
    SubcaseRule("NET-04", "G-NET-04.03", "endpoint identity mismatch", ("tcp_connect_ok", "tls_identity_mismatch"), ()),
    # K8S-01 (8)
    SubcaseRule("K8S-01", "G-K8S-01.01", "process exit", ("crash_loop_state", "process_nonzero_exit"), ("oom_kill_count",)),
    SubcaseRule("K8S-01", "G-K8S-01.02", "unhandled exception", ("crash_loop_state", "server_exception_count"), ()),
    SubcaseRule("K8S-01", "G-K8S-01.03", "OOM", ("crash_loop_state", "oom_kill_count"), ()),
    SubcaseRule("K8S-01", "G-K8S-01.04", "probe failure", ("crash_loop_state", "probe_fail_deadlock"), ()),
    SubcaseRule("K8S-01", "G-K8S-01.05", "missing config/Secret", ("crash_loop_state", "config_secret_ref_error"), ()),
    SubcaseRule("K8S-01", "G-K8S-01.06", "startup dependency", ("crash_loop_state", "external_dep_unavail"), ("server_exception_count",)),
    SubcaseRule("K8S-01", "G-K8S-01.07", "permission denial", ("crash_loop_state", "sec_rbac_denied"), ()),
    SubcaseRule("K8S-01", "G-K8S-01.08", "bad image/runtime", ("crash_loop_state", "revision_changed", "process_nonzero_exit"), ("image_missing_tag",)),
    # K8S-02 (6)
    SubcaseRule("K8S-02", "G-K8S-02.01", "missing tag/digest", ("image_missing_tag",), ("image_registry_auth_err",)),
    SubcaseRule("K8S-02", "G-K8S-02.02", "registry identity", ("image_registry_auth_err",), ("image_missing_tag",)),
    SubcaseRule("K8S-02", "G-K8S-02.03", "registry unavailable", ("image_registry_unavail",), ()),
    SubcaseRule("K8S-02", "G-K8S-02.04", "network path", ("net_probe_loss_ratio", "image_pull_state"), ("dns_lookup_error",)),
    SubcaseRule("K8S-02", "G-K8S-02.05", "DNS", ("dns_lookup_error", "image_pull_state"), ("image_registry_auth_err",)),
    SubcaseRule("K8S-02", "G-K8S-02.06", "image policy", ("image_policy_denied",), ("image_missing_tag",)),
    # K8S-03 (2)
    SubcaseRule("K8S-03", "G-K8S-03.01", "probe configuration", ("probe_fail_progress_ok",), ("probe_fail_deadlock",)),
    SubcaseRule("K8S-03", "G-K8S-03.02", "observed application failure", ("probe_fail_deadlock",), ("probe_fail_progress_ok",)),
    # K8S-04 (6)
    SubcaseRule("K8S-04", "G-K8S-04.01", "insufficient resources", ("sched_insufficient_res",), ("sched_taint_toleration",)),
    SubcaseRule("K8S-04", "G-K8S-04.02", "taint/toleration", ("sched_taint_toleration",), ()),
    SubcaseRule("K8S-04", "G-K8S-04.03", "affinity", ("sched_affinity",), ("pvc_bind_error",)),
    SubcaseRule("K8S-04", "G-K8S-04.04", "PVC binding", ("pvc_bind_error", "sched_pending"), ()),
    SubcaseRule("K8S-04", "G-K8S-04.05", "quota", ("sched_quota_denied",), ()),
    SubcaseRule("K8S-04", "G-K8S-04.06", "policy", ("sched_policy_denied",), ()),
    # K8S-05
    SubcaseRule("K8S-05", "G-K8S-05", "node_unavailable", ("node_lost_heartbeat",), ()),
    # K8S-06 (8)
    SubcaseRule("K8S-06", "G-K8S-06.01", "bad image/code revision", ("revision_changed", "sli_degraded", "local_self_time_ratio"), ()),
    SubcaseRule("K8S-06", "G-K8S-06.02", "Service selector", ("service_selector_mismatch", "endpoints_empty"), ("service_target_port_mismatch",)),
    SubcaseRule("K8S-06", "G-K8S-06.03", "Service targetPort", ("service_target_port_mismatch",), ("endpoints_empty",)),
    SubcaseRule("K8S-06", "G-K8S-06.04", "ingress/gateway route", ("gateway_route_mismatch",), ("endpoints_empty",)),
    SubcaseRule("K8S-06", "G-K8S-06.05", "env/config/Secret reference", ("revision_changed", "config_secret_ref_error"), ()),
    SubcaseRule("K8S-06", "G-K8S-06.06", "invalid resources", ("revision_changed", "cpu_throttled_ratio"), ()),
    SubcaseRule("K8S-06", "G-K8S-06.07", "invalid probe policy", ("revision_changed", "probe_fail_progress_ok"), ("probe_fail_deadlock",)),
    SubcaseRule("K8S-06", "G-K8S-06.08", "runtime configuration", ("runtime_config_changed", "sli_degraded"), ()),
    # K8S-07
    SubcaseRule("K8S-07", "G-K8S-07", "control_plane_degradation", ("control_plane_unavail",), ()),
    # TRF-01, TRF-02, TRF-03 (3), TRF-04
    SubcaseRule("TRF-01", "G-TRF-01", "healthy_high_load", ("demand_ratio", "cpu_headroom"), ("sli_degraded",), weight=0.95),
    SubcaseRule("TRF-02", "G-TRF-02", "capacity_overload", ("demand_ratio", "cpu_util", "sli_degraded"), ("cpu_headroom",), weight=0.80),
    SubcaseRule("TRF-03", "G-TRF-03.01", "consumer capacity", ("queue_age_z", "consumer_rate_drop"), ("arrival_rate_spike", "child_wait_ratio")),
    SubcaseRule("TRF-03", "G-TRF-03.02", "downstream blocking", ("queue_age_z", "child_wait_ratio"), ()),
    SubcaseRule("TRF-03", "G-TRF-03.03", "arrival-rate spike", ("queue_age_z", "arrival_rate_spike"), ("consumer_rate_drop",)),
    SubcaseRule("TRF-04", "G-TRF-04", "retry_amplification", ("retry_amplification_ratio", "sli_degraded"), ()),
    # DEP-01, DEP-02
    SubcaseRule("DEP-01", "G-DEP-01", "dependency_failure", ("child_wait_ratio", "external_dep_unavail", "sli_degraded"), ("local_self_time_ratio",)),
    SubcaseRule("DEP-02", "G-DEP-02", "shared_dependency_cascade", ("shared_dependency_downstream", "sli_degraded"), ()),
    # DB-01 (2), DB-02 (3), DB-03
    SubcaseRule("DB-01", "G-DB-01.01", "application pool exhaustion", ("pool_acquire_wait_z", "db_conn_headroom_ratio"), ("db_conn_refused_ratio", "db_lock_waiters")),
    SubcaseRule("DB-01", "G-DB-01.02", "server connection saturation", ("db_conn_refused_ratio",), ("db_conn_headroom_ratio",)),
    SubcaseRule("DB-02", "G-DB-02.01", "lock contention", ("db_lock_waiters",), ()),
    SubcaseRule("DB-02", "G-DB-02.02", "query/plan regression", ("db_query_plan_regression",), ("storage_io_wait_ratio", "db_lock_waiters")),
    SubcaseRule("DB-02", "G-DB-02.03", "storage I/O wait", ("storage_io_wait_ratio", "child_wait_ratio"), ("db_lock_waiters",)),
    SubcaseRule("DB-03", "G-DB-03", "database_unavailable", ("db_unreachable",), ()),
    # EXT-01
    SubcaseRule("EXT-01", "G-EXT-01", "external_dependency_degraded", ("external_dep_unavail",), ()),
    # OBS-01 (3), OBS-02 (2), OBS-03 (3)
    SubcaseRule("OBS-01", "G-OBS-01.01", "collection loss", ("telemetry_missing_collector",), ()),
    SubcaseRule("OBS-01", "G-OBS-01.02", "sampling loss", ("telemetry_sampling_drop",), ()),
    SubcaseRule("OBS-01", "G-OBS-01.03", "excessive cardinality", ("telemetry_cardinality_drop",), ()),
    SubcaseRule("OBS-02", "G-OBS-02.01", "collection delay", ("telemetry_freshness_lag_s",), ()),
    SubcaseRule("OBS-02", "G-OBS-02.02", "clock skew/bad timestamp", ("telemetry_clock_skew",), ()),
    SubcaseRule("OBS-03", "G-OBS-03.01", "signal conflict", ("telemetry_conflict_flag",), ()),
    SubcaseRule("OBS-03", "G-OBS-03.02", "timestamp conflict", ("telemetry_timestamp_conflict",), ()),
    SubcaseRule("OBS-03", "G-OBS-03.03", "sampling/cardinality bias", ("telemetry_coverage_bias",), ()),
    # CON-01, UNK-01
    SubcaseRule("CON-01", "G-CON-01", "concurrent_independent_faults", ("concurrent_fault_flag",), ()),
    SubcaseRule("UNK-01", "G-UNK-01", "insufficient_or_contradictory_evidence", ("unknown_perturbation_flag",), ()),
    # PLT-01 (6), PLT-02 (2)
    SubcaseRule("PLT-01", "G-PLT-01.01", "API", ("plt_api_probe_fail",), ()),
    SubcaseRule("PLT-01", "G-PLT-01.02", "worker", ("plt_worker_stalled",), ()),
    SubcaseRule("PLT-01", "G-PLT-01.03", "queue", ("plt_queue_aging",), ()),
    SubcaseRule("PLT-01", "G-PLT-01.04", "storage", ("plt_storage_unavail",), ()),
    SubcaseRule("PLT-01", "G-PLT-01.05", "executor", ("plt_executor_stalled",), ()),
    SubcaseRule("PLT-01", "G-PLT-01.06", "verifier", ("plt_verifier_stalled",), ()),
    SubcaseRule("PLT-02", "G-PLT-02.01", "channel failure", ("plt_notify_channel_fail",), ()),
    SubcaseRule("PLT-02", "G-PLT-02.02", "receiver failure", ("plt_notify_receiver_reject",), ()),
    # SEC-01, SEC-02, SEC-03 (3)
    SubcaseRule("SEC-01", "G-SEC-01", "rbac_or_admission_denial", ("sec_rbac_denied",), ()),
    SubcaseRule("SEC-02", "G-SEC-02", "credential_or_identity_failure", ("sec_cred_auth_err",), ()),
    SubcaseRule("SEC-03", "G-SEC-03.01", "unauthorized mutation", ("sec_admission_tamper",), ()),
    SubcaseRule("SEC-03", "G-SEC-03.02", "integrity violation", ("sec_digest_mismatch",), ()),
    SubcaseRule("SEC-03", "G-SEC-03.03", "domain integrity failure", ("sec_domain_integrity_fail",), ()),
)


# AUD-06: Per-signal domain-calibrated anomaly thresholds so normal continuous background telemetry
# (e.g., cpu_util=0.25, storage_io_wait_ratio=0.02, cpu_throttled_ratio=0.01) never triggers false faults.
_SIGNAL_THRESHOLDS: dict[str, float] = {
    "sli_degraded": 0.5,
    "demand_ratio": 0.95,
    "cpu_util": 0.935,
    "cpu_throttled_ratio": 0.15,
    "cpu_headroom": 0.20,
    "memory_slope": 0.10,
    "memory_limit_ratio": 0.70,
    "storage_io_wait_ratio": 0.20,
    "net_probe_latency_z": 0.80,
    "net_probe_loss_ratio": 0.03,
    "local_self_time_ratio": 0.45,
    "child_wait_ratio": 0.40,
    "queue_age_z": 0.90,
    "consumer_rate_drop": 0.20,
    "retry_amplification_ratio": 0.50,
    "pool_acquire_wait_z": 0.62,
    "db_conn_headroom_ratio": 0.25,
    "db_conn_refused_ratio": 0.05,
    "db_lock_waiters": 1.0,
    "telemetry_freshness_lag_s": 0.5,
    "tcp_connect_ok": 0.5,
}

_ROOT_ORIGIN_SIGNALS: tuple[str, ...] = (
    "db_lock_waiters",
    "db_unreachable",
    "pool_acquire_wait_z",
    "external_dep_unavail",
    "server_exception_count",
    "cpu_throttled_ratio",
    "cpu_util",
    "oom_kill_count",
    "fs_free_bytes_exhausted",
    "storage_io_wait_ratio",
    "dns_lookup_error",
    "net_probe_latency_z",
    "crash_loop_state",
    "queue_age_z",
)


def _active(val: Any, key: str | None = None) -> bool:
    if isinstance(val, bool):
        return val
    if isinstance(val, (int, float)):
        thresh = _SIGNAL_THRESHOLDS.get(key or "", 0.5)
        return float(val) >= thresh
    return False


def extract_generalized_feature_vector(
    signals: dict[str, Any],
    *,
    preserve_missing_as_nan: bool = False,
) -> np.ndarray:
    """Convert raw entity signal dict into deterministic leak-free vector."""
    vals: list[float] = []
    for k in GENERALIZED_FEATURES_V2:
        if k not in signals or signals.get(k) is None:
            vals.append(float("nan") if preserve_missing_as_nan else 0.0)
            continue
        raw = signals.get(k)
        if isinstance(raw, bool):
            vals.append(float(raw))
        else:
            vals.append(float(raw))
    dtype = np.float64 if preserve_missing_as_nan else np.float32
    return np.array(vals, dtype=dtype)


def diagnose_generalized_incident(
    *,
    incident_id: str,
    snapshot: EvidenceSnapshotV2 | None = None,
    signals_by_entity: dict[str, dict[str, Any]] | None = None,
    dependency_edges: list[tuple[str, str]] | None = None,
    analysis_attempt_id: str = "diag-v2-001",
    model_version_id: str = "generalized_rules_v2",
    ranker_backend: str = "generalized_subcase_engine_v2",
    min_score_floor: float = 0.55,
    tie_margin: float = 0.08,
    analysis_cutoff_utc: datetime | None = None,
    ml_bundle: Any | None = None,
    hgb_shadow_enabled: bool | None = None,
) -> DiagnosisV2:
    """Evaluate all 44 mechanisms & 98 subcases across candidate entities deterministically."""
    sig_map: dict[str, dict[str, Any]] = {k: dict(v) for k, v in (signals_by_entity or {}).items()}
    ev_id_map: dict[str, dict[str, list[str]]] = {}
    if snapshot is not None:
        conflicted_eids = {eid for c in snapshot.evidence_conflicts for eid in c.evidence_ids}
        grouped_items: dict[tuple[str, str], list[Any]] = {}
        for item in snapshot.evidence_items:
            if item.availability in ("UNAVAILABLE", "UNSUPPORTED", "STALE"):
                continue
            if isinstance(item.value, (int, float, bool)):
                grouped_items.setdefault((item.entity_uid, item.measure), []).append(item)

        for (entity_uid, measure), grp in grouped_items.items():
            distinct_vals = {float(g.value) for g in grp}
            if len(distinct_vals) > 1 or any(g.evidence_id in conflicted_eids for g in grp):
                # Order-independent conflict quarantine: never allow last-write-wins on conflicting evidence
                continue
            latest_item = sorted(grp, key=lambda g: (g.observed_time_utc, g.evidence_id))[-1]
            ent = sig_map.setdefault(entity_uid, {})
            ent[measure] = latest_item.value
            ev_id_map.setdefault(entity_uid, {}).setdefault(measure, []).extend(
                sorted(g.evidence_id for g in grp)
            )

    now = analysis_cutoff_utc or (snapshot.analysis_cutoff_utc if snapshot else datetime.now(timezone.utc))
    snapshot_id = snapshot.snapshot_id if snapshot else f"snap-{incident_id}"
    digest = snapshot.manifest_sha256 if snapshot else "0" * 64

    # Build topology graph for propagation awareness
    graph = nx.DiGraph()
    for ent in sorted(sig_map.keys()):
        graph.add_node(ent)
    for src, dst in dependency_edges or []:
        graph.add_edge(src, dst)

    candidates: list[HypothesisV2] = []
    ml_entity_scores: dict[str, dict[str, Any]] = {}
    any_entity_degraded = any(_active(s.get("sli_degraded"), "sli_degraded") for s in sig_map.values())
    # Physical telemetry consistency guard: cpu_util + cpu_headroom > 1.25 when both reported indicates corrupt/contradictory metrics
    contradictory_entities: set[str] = {
        ent
        for ent, esig in sig_map.items()
        if isinstance(esig.get("cpu_util"), (int, float))
        and isinstance(esig.get("cpu_headroom"), (int, float))
        and float(esig["cpu_util"]) >= 0.70
        and float(esig["cpu_headroom"]) >= 0.45
        and (float(esig["cpu_util"]) + float(esig["cpu_headroom"])) > 1.25
    }
    # Sort entities deterministically for exact replay determinism
    for ent in sorted(sig_map.keys()):
        esig = sig_map[ent]
        if ent in contradictory_entities:
            candidates.append(
                HypothesisV2(
                    entity_id=ent,
                    catalogue_id="UNK-01",
                    submechanism="contradictory_cpu_utilization_headroom",
                    rank=1,
                    ranking_score=0.99,
                    calibrated_probability=None,
                    support_state="SUPPORTED",
                    unsupported_reason="Contradictory metrics: cpu_util + cpu_headroom exceeds physical bound",
                    supporting_evidence_ids=["cpu_util", "cpu_headroom"],
                    counter_evidence_ids=[],
                    missing_evidence=[],
                )
            )
            continue
        ml_out: dict[str, Any] | None = None
        if ml_bundle is not None and hasattr(ml_bundle, "predict_origin_top"):
            vec = extract_generalized_feature_vector(esig)
            try:
                ml_out = ml_bundle.predict_origin_top(vec, hgb_shadow_enabled=hgb_shadow_enabled)
            except TypeError:
                ml_out = ml_bundle.predict_origin_top(vec)
            # If caller provided missingness or explicit HGB shadow needs NaN preservation, attach shadow separately only if not already computed
            if isinstance(ml_out, dict) and "shadow_gbdt" not in ml_out and hasattr(ml_bundle, "predict_shadow_gbdt"):
                try:
                    ml_out["shadow_gbdt"] = ml_bundle.predict_shadow_gbdt(
                        extract_generalized_feature_vector(esig, preserve_missing_as_nan=True),
                        enabled=hgb_shadow_enabled,
                    )
                except Exception as exc:
                    ml_out["shadow_gbdt"] = {
                        "model": "HistGradientBoosting",
                        "role": "PRIMARY_SHADOW_CANDIDATE",
                        "status": "FAILED_ISOLATED",
                        "enabled": True,
                        "error": f"{type(exc).__name__}: {exc}",
                    }
            ml_entity_scores[ent] = ml_out
        downstream_callees = sorted(nx.descendants(graph, ent)) if ent in graph else []
        downstream_has_origin = any(
            any(_active(sig_map.get(cal, {}).get(k), k) for k in _ROOT_ORIGIN_SIGNALS)
            for cal in downstream_callees
        )
        # Missing origin guard (W6 exit oracle: child_wait high but callee uninstrumented/missing -> abstain)
        if _active(esig.get("child_wait_ratio"), "child_wait_ratio") and _active(esig.get("missing_downstream_telemetry"), "missing_downstream_telemetry"):
            continue

        # Guard: active unknown/uncatalogued signals outside GENERALIZED_FEATURES_V2 abstain unless a known root rule matches
        known_root_hit = any(
            r.parent_id not in ("TRF-01", "UNK-01", "APP-03", "APP-04", "TRF-02")
            and all(_active(esig.get(k), k) for k in r.pos_all)
            and not any(_active(esig.get(k), k) for k in r.neg_any)
            for r in SUBCASE_RULES
        )
        uncatalogued_active = [
            k
            for k, v in esig.items()
            if k not in GENERALIZED_FEATURES_V2
            and k not in _OBSERVATIONAL_MEASURES
            and k != "missing_downstream_telemetry"
            and isinstance(v, (int, float, bool))
            and float(bool(v) if isinstance(v, bool) else v) >= 0.5
        ]
        if uncatalogued_active and not known_root_hit:
            candidates.append(
                HypothesisV2(
                    entity_id=ent,
                    catalogue_id="UNK-01",
                    submechanism="uncatalogued_perturbation",
                    rank=1,
                    ranking_score=0.99,
                    calibrated_probability=None,
                    support_state="SUPPORTED",
                    unsupported_reason=f"Uncatalogued active signal(s) outside known mechanisms: {sorted(uncatalogued_active)}",
                    supporting_evidence_ids=sorted(uncatalogued_active),
                    counter_evidence_ids=[],
                    missing_evidence=[],
                )
            )
            continue
        ent_degraded = _active(esig.get("sli_degraded"), "sli_degraded")
        for rule in SUBCASE_RULES:
            # Exclude healthy-demand negative control TRF-01 whenever any entity has degraded SLI (ML-02)
            if rule.parent_id == "TRF-01" and (ent_degraded or any_entity_degraded):
                continue
            pos_hits = [k for k in rule.pos_all if _active(esig.get(k), k)]
            neg_hits = [k for k in rule.neg_any if _active(esig.get(k), k)]
            if len(pos_hits) != len(rule.pos_all):
                continue

            # Explicit negative discriminator penalty / withholding (05_FAILURE_SUBCASES.csv)
            if neg_hits:
                candidates.append(
                    HypothesisV2(
                        entity_id=ent,
                        catalogue_id=rule.parent_id,
                        submechanism=rule.submechanism,
                        rank=1,
                        ranking_score=0.15,
                        calibrated_probability=None,
                        support_state="CONTRADICTED",
                        unsupported_reason=f"Withheld by negative discriminator(s): {neg_hits}",
                        supporting_evidence_ids=pos_hits,
                        counter_evidence_ids=neg_hits,
                        missing_evidence=[],
                    )
                )
                continue

            score = rule.weight
            # TRF-02 genuine extreme demand overload (>= 4.0x) vs normal busy traffic
            if rule.parent_id == "TRF-02" and (float(esig.get("demand_ratio", 0.0) or 0.0) >= 4.0 or _active(esig.get("arrival_rate_spike"), "arrival_rate_spike")):
                score = 0.94
            # Propagation dampening: if caller shows downstream wait/errors while downstream callee has direct origin evidence
            if downstream_has_origin and rule.parent_id in ("APP-02", "APP-03", "APP-04") and "local_self_time_ratio" not in rule.pos_all:
                score *= 0.72
            # Same-entity origin specificity: an ERROR log accompanying an infrastructure/DB/DNS root signal is a symptom, not a tie
            if rule.parent_id == "APP-02" and any(
                _active(esig.get(k), k)
                for k in (
                    "pool_acquire_wait_z",
                    "db_conn_refused_ratio",
                    "db_lock_waiters",
                    "db_unreachable",
                    "dns_lookup_error",
                    "external_dep_unavail",
                    "storage_io_wait_ratio",
                    "crash_loop_state",
                )
            ):
                score *= 0.72
            # Reward specific deep submechanisms (especially multi-signal conjunctions) over generic fallbacks
            if rule.parent_id not in ("APP-03", "APP-04", "K8S-01", "TRF-02"):
                spec_bonus = 0.03 + 0.015 * min(max(0, len(rule.pos_all) - 1), 2)
                score = min(0.99, score + spec_bonus)
            # Healthy busy sibling dampening: when another entity in the incident has sli_degraded=1 and this entity does not,
            # prevent incidental background fluctuations on healthy siblings from tying with the degraded origin—never penalize
            # database/infrastructure entities carrying direct active root-origin evidence (databases lack HTTP sli_degraded).
            has_root_origin = any(_active(esig.get(k), k) for k in _ROOT_ORIGIN_SIGNALS if k != "cpu_util")
            if any_entity_degraded and not ent_degraded and not has_root_origin and rule.parent_id not in ("UNK-01",):
                score *= 0.78
            # Conflict penalty if snapshot holds unresolved OBS-03 conflicts for this entity
            conf_ids: list[str] = []
            if snapshot is not None:
                conf_ids = [
                    c.conflict_id
                    for c in snapshot.evidence_conflicts
                    if any(eid in c.evidence_ids for eid in [i.evidence_id for i in snapshot.evidence_items if i.entity_uid == ent])
                ]
                if conf_ids:
                    score = max(0.10, score - 0.30 * len(conf_ids))

            cal_prob: float | None = None
            if ml_out is not None and rule.parent_id not in ("TRF-01", "UNK-01", "CON-01"):
                cls_score = float(ml_out.get("class_scores", {}).get(rule.parent_id, 0.0))
                if rule.parent_id in ml_out.get("class_scores", {}):
                    if cls_score >= 0.45:
                        score = min(0.99, 0.85 * score + 0.15 * cls_score + 0.02)
                elif rule.parent_id in ("APP-03", "APP-04", "TRF-02") and ml_out.get("predicted_class") not in (None, "TRF-01"):
                    score = min(score, 0.68)
                if ml_out.get("predicted_class") == rule.parent_id:
                    cal_prob = ml_out.get("calibrated_probability")

            supporting_ids = sorted(
                {eid for k in pos_hits for eid in ev_id_map.get(ent, {}).get(k, [])}
            ) if snapshot is not None else sorted(pos_hits)
            support_state = "SUPPORTED" if (score >= min_score_floor and (snapshot is None or bool(supporting_ids))) else "WEAK"
            candidates.append(
                HypothesisV2(
                    entity_id=ent,
                    catalogue_id=rule.parent_id,
                    submechanism=rule.submechanism,
                    rank=1,
                    ranking_score=round(float(score), 4),
                    calibrated_probability=cal_prob,
                    support_state=support_state,
                    supporting_evidence_ids=supporting_ids,
                    counter_evidence_ids=[],
                    missing_evidence=[],
                    conflict_ids=conf_ids,
                )
            )

        # AUD-06 / ML-02: Allow loaded ML bundle to propose a hypothesis backed by resolvable evidence IDs
        # Exclude unknown_perturbation_flag or unmodeled discrete mechanisms so ML never overrides novel UNK-01 signals
        if (
            ml_out is not None
            and ent_degraded
            and not _active(esig.get("unknown_perturbation_flag"), "unknown_perturbation_flag")
            and ml_out.get("predicted_class") not in ("TRF-01", "UNK-01", "CON-01")
            and float(ml_out.get("ranking_score", 0.0)) >= 0.70
        ):
            ml_cls = str(ml_out["predicted_class"])
            already_present = any(c.entity_id == ent and c.catalogue_id == ml_cls for c in candidates)
            active_sig_keys = [k for k, v in esig.items() if k in GENERALIZED_FEATURES_V2 and k != "sli_degraded" and _active(v, k)]
            if not already_present and active_sig_keys:
                ml_score = round(min(0.95, max(0.75, float(ml_out["ranking_score"]))), 4)
                if snapshot is not None:
                    ml_ev_ids = sorted({eid for k in [*active_sig_keys, "sli_degraded"] for eid in ev_id_map.get(ent, {}).get(k, [])})
                else:
                    ml_ev_ids = sorted(f"signal:{ent}:{k}" for k in active_sig_keys)
                ml_supported = bool(ml_score >= min_score_floor and ml_ev_ids)
                candidates.append(
                    HypothesisV2(
                        entity_id=ent,
                        catalogue_id=ml_cls,
                        submechanism="ml_inferred_mechanism",
                        rank=1,
                        ranking_score=ml_score,
                        calibrated_probability=ml_out.get("calibrated_probability"),
                        support_state="SUPPORTED" if ml_supported else "WEAK",
                        supporting_evidence_ids=ml_ev_ids,
                        counter_evidence_ids=[],
                        missing_evidence=[] if ml_ev_ids else ["active_supporting_telemetry"],
                    )
                )

    # Sort deterministically by (-score, catalogue_id, entity_id, submechanism)
    candidates.sort(key=lambda h: (-h.ranking_score, h.catalogue_id, h.entity_id, h.submechanism))

    fault_candidates = [c for c in candidates if c.catalogue_id != "TRF-01"]
    healthy_controls = [c for c in candidates if c.catalogue_id == "TRF-01"]
    supported = [c for c in fault_candidates if c.support_state == "SUPPORTED" and c.catalogue_id != "UNK-01"]
    distinct_entities = {c.entity_id for c in supported}
    symptom_parents = {"APP-01", "APP-03", "APP-04"}
    root_supported = [c for c in supported if c.catalogue_id not in symptom_parents]

    # Check abstention criteria (UNK-01)
    abstained = False
    abstention_reason: str | None = None
    if any(c.catalogue_id == "UNK-01" and c.support_state == "SUPPORTED" for c in candidates):
        abstained = True
        abstention_reason = "INSUFFICIENT_OR_CONTRADICTORY_EVIDENCE"
    elif not supported:
        abstained = True
        abstention_reason = "INSUFFICIENT_OR_MISSING_ORIGIN_EVIDENCE"
    elif snapshot is not None and snapshot.source_health.get("metrics") == "UNAVAILABLE" and snapshot.source_health.get("traces") == "UNAVAILABLE":
        abstained = True
        abstention_reason = "MANDATORY_TELEMETRY_UNAVAILABLE"
    elif len(root_supported) >= 2 and root_supported[0].entity_id == root_supported[1].entity_id and root_supported[0].catalogue_id != root_supported[1].catalogue_id:
        if (root_supported[0].ranking_score - root_supported[1].ranking_score) < tie_margin and "CON-01" not in {c.catalogue_id for c in supported}:
            abstained = True
            abstention_reason = "AMBIGUOUS_COMPETING_MECHANISMS"
    elif not root_supported and len(supported) >= 2 and supported[0].entity_id == supported[1].entity_id and supported[0].catalogue_id != supported[1].catalogue_id:
        if (supported[0].ranking_score - supported[1].ranking_score) < tie_margin and "CON-01" not in {c.catalogue_id for c in supported}:
            abstained = True
            abstention_reason = "AMBIGUOUS_COMPETING_MECHANISMS"

    # Concurrent independent faults across >=2 disconnected entities -> emit CON-01 marker alongside independent origins
    if not abstained and len(distinct_entities) >= 2:
        has_edge = any(graph.has_edge(u, v) or graph.has_edge(v, u) for u in distinct_entities for v in distinct_entities if u != v)
        if not has_edge and all(c.catalogue_id != "CON-01" for c in supported):
            con_hyp = HypothesisV2(
                entity_id=",".join(sorted(distinct_entities)),
                catalogue_id="CON-01",
                submechanism="concurrent_independent_faults",
                rank=1,
                ranking_score=0.95,
                calibrated_probability=None,
                support_state="SUPPORTED",
                supporting_evidence_ids=sorted({eid for c in supported for eid in c.supporting_evidence_ids}),
                counter_evidence_ids=[],
                missing_evidence=[],
            )
            candidates.insert(0, con_hyp)
            fault_candidates.insert(0, con_hyp)

    if abstained:
        unk = HypothesisV2(
            entity_id="unknown",
            catalogue_id="UNK-01",
            submechanism="insufficient_or_contradictory_evidence",
            rank=1,
            ranking_score=0.0,
            calibrated_probability=None,
            support_state="UNSUPPORTED",
            unsupported_reason=abstention_reason,
            supporting_evidence_ids=[],
            counter_evidence_ids=[],
            missing_evidence=["discriminating_telemetry"],
        )
        # Preserve healthy-demand control markers ONLY under abstained controls when no causal faults ran
        tail = fault_candidates[:5] if fault_candidates else healthy_controls[:3]
        ranked = [unk] + tail
    else:
        # Causal diagnosis MUST NOT include healthy-demand control TRF-01 in hypotheses (ML-02)
        ranked = [c for c in fault_candidates if c.catalogue_id != "TRF-01"][:8]

    for idx, hyp in enumerate(ranked, start=1):
        hyp.rank = idx

    shadow_summary: dict[str, Any] | None = None
    if ml_entity_scores:
        shadow_entries = {
            ent: val["shadow_gbdt"]
            for ent, val in ml_entity_scores.items()
            if isinstance(val, dict) and isinstance(val.get("shadow_gbdt"), dict)
        }
        if shadow_entries:
            statuses = [str(s.get("status", "UNKNOWN")) for s in shadow_entries.values()]
            enabled_flag = any(bool(s.get("enabled", False)) for s in shadow_entries.values())
            avail_items = [(ent, s) for ent, s in shadow_entries.items() if s.get("status") == "AVAILABLE"]
            agree_cnt = sum(
                1 for ent, s in avail_items
                if s.get("predicted_class") == ml_entity_scores[ent].get("predicted_class")
            )
            disagree_cnt = len(avail_items) - agree_cnt
            latencies = [float(s["latency_ms"]) for _, s in shadow_entries.items() if isinstance(s.get("latency_ms"), (int, float))]
            overall_status = (
                "FAILED_ISOLATED" if "FAILED_ISOLATED" in statuses
                else "QUARANTINED" if "QUARANTINED" in statuses
                else "AVAILABLE" if "AVAILABLE" in statuses
                else statuses[0]
            )
            shadow_summary = {
                "hist_gradient_boosting": {
                    "role": "PRIMARY_SHADOW_CANDIDATE",
                    "enabled": enabled_flag,
                    "status": overall_status,
                    "entities_scored": len(avail_items),
                    "agrees_with_primary_ml_count": agree_cnt,
                    "disagrees_with_primary_ml_count": disagree_cnt,
                    "total_latency_ms": round(sum(latencies), 4),
                    "max_latency_ms": round(max(latencies, default=0.0), 4),
                    "per_entity": {
                        ent: {
                            k: s[k]
                            for k in (
                                "status",
                                "enabled",
                                "predicted_class",
                                "ranking_score",
                                "latency_ms",
                                "missing_feature_count",
                                "preprocessing",
                                "reason",
                                "error",
                            )
                            if k in s
                        }
                        for ent, s in shadow_entries.items()
                    },
                }
            }

    return DiagnosisV2(
        diagnosis_attempt_id=analysis_attempt_id,
        incident_id=incident_id,
        snapshot_id=snapshot_id,
        status="ABSTAINED" if abstained else "COMPLETED",
        capability_level="L2" if ml_bundle is None else "L3",
        analysis_cutoff_utc=now,
        model_version_id=ml_bundle.version_id if ml_bundle is not None else model_version_id,
        calibration_version_id=(ml_bundle.calibration_version_id if getattr(ml_bundle, "calibration_accepted", False) else None) if ml_bundle is not None else None,
        abstained=abstained,
        abstention_reason=abstention_reason,
        hypotheses=ranked,
        provenance={
            "feature_schema": "generalized_v2",
            "ranker_backend": f"hybrid_{ml_bundle.primary_name}" if ml_bundle is not None else ranker_backend,
            "embedding_backend": "offline_or_bge",
            "context_digest": digest,
            **({"ml_entity_scores": ml_entity_scores} if ml_entity_scores else {}),
            **({"shadow_candidates": shadow_summary} if shadow_summary else {}),
        },
    )
