"""Workload-conditioned Robust Median/MAD anomaly detector & SLI breach gate (docs/05, BR-04..07)."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Literal

import numpy as np

DETECTOR_FEATURES: tuple[str, ...] = (
    "rps",
    "err_rate",
    "p50_ms",
    "p95_ms",
    "pool_wait_p95_ms",
    "sql_p95_ms",
    "cpu_util",
    "db_lock_waiters",
)

# Per-metric scale floors (sigma_min) preventing divide-by-zero on constant healthy series
DEFAULT_SIGMA_FLOORS: dict[str, float] = {
    "rps": 0.5,
    "err_rate": 0.005,
    "p50_ms": 5.0,
    "p95_ms": 15.0,
    "self_time_p95_ms": 10.0,
    "pool_wait_p95_ms": 5.0,
    "pool_acquire_p95_ms": 5.0,
    "sql_p95_ms": 5.0,
    "sql_execute_p95_ms": 5.0,
    "cpu_util": 0.05,
    "db_lock_waiters": 0.5,
    "local_error_origin_rate": 0.005,
    "log_rate_POOL_TIMEOUT": 0.005,
    "log_rate_DB_LOCK_WAIT": 0.005,
    "log_rate_APP_HANDLER_ERR": 0.005,
}

# Reasonable default healthy reference stats for cold-start before dev calibration is loaded
DEFAULT_HEALTHY_MEDIANS: dict[str, float] = {
    "rps": 8.0,
    "err_rate": 0.001,
    "p50_ms": 25.0,
    "p95_ms": 80.0,
    "self_time_p95_ms": 20.0,
    "pool_wait_p95_ms": 3.0,
    "pool_acquire_p95_ms": 3.0,
    "sql_p95_ms": 12.0,
    "sql_execute_p95_ms": 12.0,
    "cpu_util": 0.15,
    "db_lock_waiters": 0.0,
    "local_error_origin_rate": 0.001,
    "log_rate_POOL_TIMEOUT": 0.0001,
    "log_rate_DB_LOCK_WAIT": 0.0001,
    "log_rate_APP_HANDLER_ERR": 0.0001,
}


def load_tier_for_rps(rps: float) -> str:
    if rps < 5.0:
        return "low"
    if rps <= 15.0:
        return "med"
    return "high"


@dataclass(frozen=True)
class BaselineStats:
    median: float
    mad: float
    sigma_min: float
    sample_count: int

    def robust_z(self, value: float) -> float:
        scale = max(1.4826 * self.mad, self.sigma_min)
        z = (value - self.median) / scale
        return float(np.clip(z, -5.0, 10.0))


@dataclass
class WorkloadConditionedBaseline:
    """Per-(service, load_tier, metric) healthy medians & MADs with pooled fallback."""

    tier_stats: dict[tuple[str, str, str], BaselineStats] = field(default_factory=dict)
    pooled_stats: dict[tuple[str, str], BaselineStats] = field(default_factory=dict)
    min_tier_samples: int = 15

    def fit(self, service: str, healthy_windows: list[dict[str, float]]) -> None:
        if not healthy_windows:
            return
        by_tier: dict[str, list[dict[str, float]]] = {"low": [], "med": [], "high": []}
        for w in healthy_windows:
            tier = load_tier_for_rps(float(w.get("rps", 0.0)))
            by_tier[tier].append(w)

        metric_keys = sorted({k for w in healthy_windows for k in w.keys()})
        for metric in metric_keys:
            sigma_min = DEFAULT_SIGMA_FLOORS.get(metric, 0.1)
            pooled_vals = [float(w[metric]) for w in healthy_windows if metric in w]
            if pooled_vals:
                med = float(np.median(pooled_vals))
                mad = float(np.median(np.abs(np.asarray(pooled_vals) - med)))
                self.pooled_stats[(service, metric)] = BaselineStats(med, mad, sigma_min, len(pooled_vals))

            for tier, rows in by_tier.items():
                vals = [float(w[metric]) for w in rows if metric in w]
                if len(vals) >= self.min_tier_samples:
                    med = float(np.median(vals))
                    mad = float(np.median(np.abs(np.asarray(vals) - med)))
                    self.tier_stats[(service, tier, metric)] = BaselineStats(med, mad, sigma_min, len(vals))

    def z_score(self, service: str, metric: str, value: float, load_tier: str = "med") -> float:
        stats = self.tier_stats.get((service, load_tier, metric)) or self.pooled_stats.get((service, metric))
        if stats is not None:
            return stats.robust_z(value)
        med = DEFAULT_HEALTHY_MEDIANS.get(metric, 0.0)
        sigma = DEFAULT_SIGMA_FLOORS.get(metric, 1.0)
        return float(np.clip((value - med) / sigma, -5.0, 10.0))


@dataclass(frozen=True)
class SLIWindow:
    """Single 30s ingress SLI observation for booking-gateway POST /reservations."""

    window_utc: str
    service: str
    eligible_attempts: int
    successful_reservations: int
    p95_ms: float
    metrics: dict[str, float]
    telemetry_lag_s: float = 0.0
    available_modalities: int = 4
    duplicate_seats: int = 0
    orphan_reserved_seats: int = 0

    @property
    def success_rate(self) -> float:
        if self.eligible_attempts <= 0:
            return 1.0
        return self.successful_reservations / self.eligible_attempts

    def is_sli_breach(
        self,
        min_availability: float = 0.99,
        max_p95_ms: float = 500.0,
    ) -> bool:
        return self.success_rate < min_availability or self.p95_ms > max_p95_ms


def _parse_window_utc(raw: str) -> datetime | None:
    text = raw.strip()
    if not text:
        return None
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(text)
    except ValueError:
        return None
    return dt.astimezone(timezone.utc) if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


@dataclass(frozen=True)
class DetectionDecision:
    service: str
    window_utc: str
    sli_breach: bool
    mad_max_z: float
    if_score: float | None
    event_kind: Literal["HEALTHY", "WATCH", "INCIDENT", "MONITORING_DEGRADED"]
    severity: Literal["INFO", "MEDIUM", "HIGH", "CRITICAL"]
    trigger_symptom: str
    per_metric_z: dict[str, float]


class RobustMADDetector:
    """Workload-tiered Robust Median/MAD + 2x30s SLI Gate detector (BR-04..BR-07)."""

    def __init__(
        self,
        baseline: WorkloadConditionedBaseline | None = None,
        min_availability: float = 0.99,
        max_p95_ms: float = 500.0,
        min_attempts_two_windows: int = 20,
        mad_watch_threshold: float = 3.5,
        if_watch_threshold: float = 0.65,
        stale_lag_s: float = 60.0,
    ) -> None:
        self.baseline = baseline or WorkloadConditionedBaseline()
        self.min_availability = min_availability
        self.max_p95_ms = max_p95_ms
        self.min_attempts_two_windows = min_attempts_two_windows
        self.mad_watch_threshold = mad_watch_threshold
        self.if_watch_threshold = if_watch_threshold
        self.stale_lag_s = stale_lag_s

    def score_window(self, window: SLIWindow) -> tuple[float, dict[str, float]]:
        rps = float(window.metrics.get("rps", 0.0))
        tier = load_tier_for_rps(rps)
        per_metric: dict[str, float] = {}
        for feat in DETECTOR_FEATURES:
            if feat in window.metrics and window.metrics[feat] is not None:
                per_metric[feat] = round(self.baseline.z_score(window.service, feat, float(window.metrics[feat]), tier), 4)
        max_z = max(per_metric.values(), default=0.0)
        return round(max_z, 4), per_metric

    def evaluate(
        self,
        recent_windows: list[SLIWindow],
        if_score: float | None = None,
    ) -> DetectionDecision:
        """
        Evaluate 30s windows for SLI breach, WATCH, or MONITORING_DEGRADED (BR-04..BR-07, A04):
        - Seat-integrity violations take immediate CRITICAL precedence even under degraded telemetry.
        - Deduplicates by `(service, normalized_window_utc)`, groups by service, sorts chronologically,
          and requires 2 distinct, chronologically adjacent 30s cadence windows (`25s <= dt <= 35s`)
          on the SAME service with >= 20 total eligible attempts before opening `INCIDENT`.
        """
        if not recent_windows:
            raise ValueError("recent_windows must contain at least one SLIWindow")

        # 1. BR-06 / BR-07: Immediate CRITICAL precedence on any seat-integrity violation
        for win in reversed(recent_windows):
            if win.duplicate_seats > 0 or win.orphan_reserved_seats > 0:
                mad_z, per_z = self.score_window(win) if win.metrics else (0.0, {})
                return DetectionDecision(
                    service=win.service,
                    window_utc=win.window_utc,
                    sli_breach=True,
                    mad_max_z=mad_z,
                    if_score=if_score,
                    event_kind="INCIDENT",
                    severity="CRITICAL",
                    trigger_symptom=(
                        f"Seat integrity violation: duplicate_seats={win.duplicate_seats}, "
                        f"orphan_reserved_seats={win.orphan_reserved_seats}"
                    ),
                    per_metric_z=per_z,
                )

        # 2. Deduplicate by (service, window_timestamp) keeping worst/latest sample, and sort chronologically
        target_service = recent_windows[-1].service
        dedup_for_svc: dict[str, tuple[datetime | None, SLIWindow]] = {}
        any_other_svc_breach = False
        for win in recent_windows:
            if win.service != target_service:
                if win.is_sli_breach(self.min_availability, self.max_p95_ms):
                    any_other_svc_breach = True
                continue
            dt = _parse_window_utc(win.window_utc)
            key = dt.isoformat() if dt is not None else f"raw:{win.window_utc}"
            prev_entry = dedup_for_svc.get(key)
            if prev_entry is None:
                dedup_for_svc[key] = (dt, win)
            else:
                prev_win = prev_entry[1]
                prev_breach = prev_win.is_sli_breach(self.min_availability, self.max_p95_ms)
                curr_breach = win.is_sli_breach(self.min_availability, self.max_p95_ms)
                if curr_breach or not prev_breach:
                    dedup_for_svc[key] = (dt, win)

        ordered_entries = sorted(
            dedup_for_svc.values(),
            key=lambda item: (item[0] is None, item[0] or datetime.min.replace(tzinfo=timezone.utc)),
        )
        latest_dt, latest = ordered_entries[-1]

        # 3. BR-04 / BR-06: Missing/stale observability (>60s lag or <2 modalities) -> MONITORING_DEGRADED
        if latest.available_modalities < 2 or latest.telemetry_lag_s > self.stale_lag_s or not latest.metrics:
            return DetectionDecision(
                service=latest.service,
                window_utc=latest.window_utc,
                sli_breach=False,
                mad_max_z=0.0,
                if_score=if_score,
                event_kind="MONITORING_DEGRADED",
                severity="INFO",
                trigger_symptom=(
                    f"Telemetry degraded for {latest.service}: available_modalities="
                    f"{latest.available_modalities}, lag_s={latest.telemetry_lag_s:.1f}"
                ),
                per_metric_z={},
            )

        mad_max_z, per_metric_z = self.score_window(latest)

        # 4. BR-05 / BR-06 (A04): Require 2 distinct, chronologically adjacent 30s windows (25s..35s)
        sli_breach = False
        total_attempts = latest.eligible_attempts
        if len(ordered_entries) >= 2:
            prev_dt, prev_win = ordered_entries[-2]
            if prev_dt is not None and latest_dt is not None:
                delta_s = (latest_dt - prev_dt).total_seconds()
                if 25.0 <= delta_s <= 35.0:
                    total_attempts = prev_win.eligible_attempts + latest.eligible_attempts
                    both_breached = (
                        prev_win.is_sli_breach(self.min_availability, self.max_p95_ms)
                        and latest.is_sli_breach(self.min_availability, self.max_p95_ms)
                    )
                    sli_breach = both_breached and total_attempts >= self.min_attempts_two_windows

        if sli_breach:
            severity: Literal["INFO", "MEDIUM", "HIGH", "CRITICAL"] = (
                "CRITICAL" if latest.success_rate < 0.80 else "HIGH"
            )
            return DetectionDecision(
                service=latest.service,
                window_utc=latest.window_utc,
                sli_breach=True,
                mad_max_z=mad_max_z,
                if_score=if_score,
                event_kind="INCIDENT",
                severity=severity,
                trigger_symptom=(
                    f"{latest.service} POST /reservations p95={latest.p95_ms:.1f}ms "
                    f"(>{self.max_p95_ms:.0f}ms) or success_rate={latest.success_rate:.3f} "
                    f"(<{self.min_availability:.2f}) across 2x30s windows (n={total_attempts})"
                ),
                per_metric_z=per_metric_z,
            )

        # 5. Single-window / gapped / mixed-service breach, 30..60s partial lag, or MAD/IF spike -> WATCH
        single_breach = latest.is_sli_breach(self.min_availability, self.max_p95_ms) or any_other_svc_breach
        partial_lag = 30.0 < latest.telemetry_lag_s <= self.stale_lag_s
        if (
            single_breach
            or partial_lag
            or mad_max_z >= self.mad_watch_threshold
            or (if_score is not None and if_score >= self.if_watch_threshold)
        ):
            reason = (
                f"Single-window or non-consecutive SLI watch on {latest.service}"
                if single_breach
                else (
                    f"Partial telemetry lag watch on {latest.service} (lag_s={latest.telemetry_lag_s:.1f})"
                    if partial_lag
                    else f"Non-SLI anomaly watch on {latest.service} (mad_max_z={mad_max_z:.2f})"
                )
            )
            return DetectionDecision(
                service=latest.service,
                window_utc=latest.window_utc,
                sli_breach=False,
                mad_max_z=mad_max_z,
                if_score=if_score,
                event_kind="WATCH",
                severity="INFO",
                trigger_symptom=reason,
                per_metric_z=per_metric_z,
            )

        return DetectionDecision(
            service=latest.service,
            window_utc=latest.window_utc,
            sli_breach=False,
            mad_max_z=mad_max_z,
            if_score=if_score,
            event_kind="HEALTHY",
            severity="INFO",
            trigger_symptom="",
            per_metric_z=per_metric_z,
        )
