"""Independent Recovery Verifier service (docs/13 §13.5, BR-19, BR-21, FR-14).

A Kubernetes 200 OK or Ready pod NEVER proves recovery. Recovery is proved ONLY when:
  - 3 consecutive 30s windows pass (>=10 fresh synthetic probes/window, >=99% success, p95 <=500ms)
  - app_db.vw_seat_integrity shows duplicate_seat_count == 0 AND orphan_reserved_seats == 0
  - Prometheus mechanism clearance holds (pool_acquire p95 <=50ms & blocked=0 for M1;
    local handler p95 <=200ms & 5xx <1% for M2)
  - Receipt is signed with HMAC-SHA256 and accepted by POST /api/v1/internal/verifications.
"""

from __future__ import annotations

import asyncio
import json
import logging
import math
import socket
import time
import uuid
from datetime import datetime, timezone
from typing import Any, Awaitable, Callable, Literal, Sequence

import httpx
from pydantic import BaseModel, ConfigDict, Field, model_validator

from .probes import (
    MechanismClearanceReader,
    ObservedAction,
    ObservedActionStore,
    ReceiptSubmitter,
    SeatIntegrityReader,
    SyntheticProbeRunner,
)

logger = logging.getLogger("aiops.recovery_verifier")

VerificationVerdict = Literal[
    "VERIFIED_RECOVERY",
    "MITIGATED_TRANSIENT",
    "FAILED",
    "INCONCLUSIVE",
]


def compute_p95(latencies_ms: Sequence[float]) -> float:
    """Deterministic nearest-rank 95th percentile in milliseconds."""
    if not latencies_ms:
        return 0.0
    ordered = sorted(float(x) for x in latencies_ms)
    idx = max(0, min(len(ordered) - 1, math.ceil(0.95 * len(ordered)) - 1))
    return round(ordered[idx], 2)


class VerifierConfig(BaseModel):
    """Production defaults enforce 3x30s (>=30 probes); shortened windows require explicit test flag."""

    model_config = ConfigDict(extra="forbid")

    stabilization_seconds: float = 10.0
    window_count: int = 3
    window_seconds: float = 30.0
    min_probes_per_window: int = 10
    hard_deadline_seconds: float = 180.0
    min_success_rate: float = 0.99
    max_p95_ms: float = 500.0
    allow_short_window_for_testing: bool = False

    @model_validator(mode="after")
    def _enforce_production_window_floor(self) -> "VerifierConfig":
        if not self.allow_short_window_for_testing:
            if self.window_count < 3:
                raise ValueError("Production verification requires at least 3 consecutive windows")
            if self.window_seconds < 30.0:
                raise ValueError("Production verification requires window_seconds >= 30.0")
            if self.min_probes_per_window < 10:
                raise ValueError("Production verification requires >= 10 probes per window (>= 30 total)")
        if self.window_count < 1 or self.min_probes_per_window < 1:
            raise ValueError("window_count and min_probes_per_window must be >= 1")
        return self


class WindowSummary(BaseModel):
    model_config = ConfigDict(extra="forbid")

    window_index: int
    attempts: int
    successes: int
    unreachable_count: int
    success_rate: float
    p95_ms: float
    passed: bool


class VerificationReceiptPayload(BaseModel):
    """Matches contracts/schemas/verification_receipt_v1.schema.json and docs/11 §11.3."""

    model_config = ConfigDict(extra="forbid")

    schema_version: Literal["1.0"] = "1.0"
    receipt_id: str = Field(min_length=1, max_length=64)
    action_id: str
    expected_resource_version: str | None = Field(default=None, max_length=64)
    expected_k8s_uid: str | None = Field(default=None, max_length=64)
    action_digest: str | None = Field(default=None, pattern=r"^[a-f0-9]{64}$")
    verdict: VerificationVerdict
    windows_passed: int = Field(ge=0)
    probe_attempts: int = Field(ge=0)
    probe_successes: int = Field(ge=0)
    probe_p95_ms: float = Field(ge=0)
    duplicate_seats: int = Field(ge=0)
    mechanism_cleared: bool
    guard_metrics_json: dict[str, Any]
    verified_at_utc: str


class RecoveryVerifier:
    def __init__(
        self,
        *,
        store: ObservedActionStore | None = None,
        probe_runner: SyntheticProbeRunner,
        seat_integrity_reader: SeatIntegrityReader,
        clearance_reader: MechanismClearanceReader,
        receipt_submitter: ReceiptSubmitter,
        config: VerifierConfig | None = None,
        lease_owner: str | None = None,
        pool_config_url: str | None = None,
        pool_config_reader: Callable[[], Awaitable[dict[str, Any]]] | None = None,
    ) -> None:
        self.store = store
        self.probe_runner = probe_runner
        self.seat_integrity_reader = seat_integrity_reader
        self.clearance_reader = clearance_reader
        self.receipt_submitter = receipt_submitter
        self.config = config or VerifierConfig()
        self.lease_owner = lease_owner or f"verifier-{socket.gethostname()}"
        self.pool_config_url = pool_config_url.rstrip("/") if pool_config_url else None
        self.pool_config_reader = pool_config_reader

    async def _run_single_window(
        self, action_id: str, window_index: int, deadline: float
    ) -> tuple[WindowSummary, list[float]]:
        cfg = self.config
        window_start = time.monotonic()
        attempts = 0
        successes = 0
        unreachable_count = 0
        latencies: list[float] = []

        spacing = cfg.window_seconds / max(cfg.min_probes_per_window, 1)
        for i in range(cfg.min_probes_per_window):
            if time.monotonic() >= deadline:
                break
            probe_idx = window_index * cfg.min_probes_per_window + i
            res = await self.probe_runner.run_probe(action_id, probe_idx)
            attempts += 1
            latencies.append(res.latency_ms)
            if res.success and res.readback_ok:
                successes += 1
            if res.unreachable:
                unreachable_count += 1

            # Pace probes across the window when window_seconds > 0.
            if i + 1 < cfg.min_probes_per_window and cfg.window_seconds > 0:
                target_elapsed = (i + 1) * spacing
                remaining = target_elapsed - (time.monotonic() - window_start)
                if remaining > 0 and time.monotonic() + remaining < deadline:
                    await asyncio.sleep(remaining)

        success_rate = (successes / attempts) if attempts > 0 else 0.0
        p95_ms = compute_p95(latencies)
        passed = (
            attempts >= cfg.min_probes_per_window
            and success_rate >= cfg.min_success_rate
            and p95_ms <= cfg.max_p95_ms
        )
        return (
            WindowSummary(
                window_index=window_index,
                attempts=attempts,
                successes=successes,
                unreachable_count=unreachable_count,
                success_rate=round(success_rate, 4),
                p95_ms=p95_ms,
                passed=passed,
            ),
            latencies,
        )

    async def verify_action(
        self, action: ObservedAction
    ) -> tuple[VerificationReceiptPayload, int, dict[str, Any]]:
        """Execute full 3-window independent verification and submit HMAC-signed receipt."""
        cfg = self.config
        deadline = time.monotonic() + cfg.hard_deadline_seconds

        if cfg.stabilization_seconds > 0:
            await asyncio.sleep(min(cfg.stabilization_seconds, cfg.hard_deadline_seconds))

        window_summaries: list[WindowSummary] = []
        all_latencies: list[float] = []
        for w in range(cfg.window_count):
            if time.monotonic() >= deadline:
                break
            summary, lats = await self._run_single_window(action.action_id, w, deadline)
            window_summaries.append(summary)
            all_latencies.extend(lats)

        total_attempts = sum(w.attempts for w in window_summaries)
        total_successes = sum(w.successes for w in window_summaries)
        total_unreachable = sum(w.unreachable_count for w in window_summaries)
        windows_passed = sum(1 for w in window_summaries if w.passed)
        overall_p95_ms = compute_p95(all_latencies)
        overall_success_rate = (total_successes / total_attempts) if total_attempts > 0 else 0.0

        seat_integrity = await self.seat_integrity_reader.check_seat_integrity()
        clearance = await self.clearance_reader.check_clearance(
            action.action_type, action.target_workload
        )

        # Deterministic verdict assignment (BR-19, BR-21, docs/13 §13.5).
        min_total_probes = cfg.window_count * cfg.min_probes_per_window
        verdict: VerificationVerdict
        verdict_reason: str

        if (
            total_attempts == 0
            or total_unreachable == total_attempts
            or not seat_integrity.available
            or not clearance.available
        ):
            verdict = "INCONCLUSIVE"
            verdict_reason = "VERIFIER_DEPENDENCY_UNREACHABLE_OR_INCOMPLETE"
        elif (
            seat_integrity.duplicate_seat_count > 0
            or seat_integrity.orphan_reserved_seats > 0
        ):
            verdict = "FAILED"
            verdict_reason = "SEAT_INTEGRITY_VIOLATION"
        elif (
            windows_passed == cfg.window_count
            and total_attempts >= min_total_probes
            and overall_success_rate >= cfg.min_success_rate
            and overall_p95_ms <= cfg.max_p95_ms
            and clearance.cleared
        ):
            if action.action_type == "CONTROLLED_ROLLING_RESTART":
                # M3 rolling restart is strictly a temporary mitigation, never a permanent fix.
                verdict = "MITIGATED_TRANSIENT"
                verdict_reason = "MITIGATED_TEMPORARY_DEV_FIX_NEEDED"
            else:
                verdict = "VERIFIED_RECOVERY"
                verdict_reason = "ALL_WINDOWS_INTEGRITY_AND_MECHANISM_CLEARED"
        elif windows_passed >= 1:
            verdict = "MITIGATED_TRANSIENT"
            verdict_reason = (
                "MECHANISM_NOT_CLEARED"
                if (windows_passed == cfg.window_count and not clearance.cleared)
                else "PARTIAL_OR_REGRESSED_WINDOWS"
            )
        else:
            verdict = "FAILED"
            verdict_reason = "SLI_VERIFICATION_FAILED"

        pool_readback: dict[str, Any] | None = None
        pool_readback_error: str | None = None
        if (
            action.action_type in ("RESTORE_POOL_PROFILE", "COMPENSATING_REVERT")
            and action.target_workload == "reservation-service"
            and (self.pool_config_reader is not None or self.pool_config_url)
        ):
            try:
                if self.pool_config_reader is not None:
                    pool_readback = await self.pool_config_reader()
                else:
                    async with httpx.AsyncClient(timeout=5.0) as client:
                        resp = await client.get(f"{self.pool_config_url}/internal/pool-config")
                        resp.raise_for_status()
                        pool_readback = resp.json()
            except Exception as exc:
                pool_readback_error = f"POOL_CONFIG_READBACK_ERROR:{type(exc).__name__}"
                if verdict == "VERIFIED_RECOVERY":
                    verdict = "INCONCLUSIVE"
                    verdict_reason = pool_readback_error

            if isinstance(pool_readback, dict):
                expected_pool = getattr(action, "proposed_change_json", None) or getattr(
                    action, "expected_pool_config", None
                )
                if expected_pool is None and getattr(self.store, "ops_pool", None) is not None:
                    try:
                        async with self.store.ops_pool.acquire() as conn:  # type: ignore[union-attr]
                            raw_prop = await conn.fetchval(
                                "SELECT proposed_change_json FROM remediation_actions WHERE action_id = $1::uuid",
                                action.action_id,
                            )
                            if isinstance(raw_prop, str):
                                expected_pool = json.loads(raw_prop)
                            elif isinstance(raw_prop, dict):
                                expected_pool = raw_prop
                    except Exception:
                        expected_pool = None
                if isinstance(expected_pool, dict):
                    mismatch = False
                    if expected_pool.get("pool_size") is not None and pool_readback.get("pool_size") is not None:
                        if int(pool_readback["pool_size"]) != int(expected_pool["pool_size"]):
                            mismatch = True
                    if expected_pool.get("max_overflow") is not None and pool_readback.get("max_overflow") is not None:
                        if int(pool_readback["max_overflow"]) != int(expected_pool["max_overflow"]):
                            mismatch = True
                    if expected_pool.get("pool_timeout_s") is not None and pool_readback.get("pool_timeout_s") is not None:
                        if abs(float(pool_readback["pool_timeout_s"]) - float(expected_pool["pool_timeout_s"])) > 1e-6:
                            mismatch = True
                    if mismatch:
                        verdict = "FAILED"
                        verdict_reason = "POOL_CONFIG_READBACK_MISMATCH"

        guard_metrics: dict[str, Any] = {
            **clearance.guard_metrics,
            "verdict_reason": verdict_reason,
            "orphan_reserved_seats": seat_integrity.orphan_reserved_seats,
            "seat_integrity_available": seat_integrity.available,
            "clearance_available": clearance.available,
            "windows": [w.model_dump(mode="json") for w in window_summaries],
        }
        if pool_readback is not None:
            guard_metrics["pool_config_readback"] = pool_readback
        if pool_readback_error is not None:
            guard_metrics["pool_config_readback_error"] = pool_readback_error
        if verdict in ("FAILED", "INCONCLUSIVE") and action.action_type == "RESTORE_POOL_PROFILE":
            guard_metrics["compensating_revert_requested"] = True
        if action.action_type == "CONTROLLED_ROLLING_RESTART":
            guard_metrics["mitigation_classification"] = "MITIGATED_TEMPORARY_DEV_FIX_NEEDED"
        if action.expected_resource_version:
            guard_metrics["expected_resource_version"] = action.expected_resource_version
        if action.post_patch_resource_version:
            guard_metrics["observed_resource_version"] = action.post_patch_resource_version
        if seat_integrity.error:
            guard_metrics["seat_integrity_error"] = seat_integrity.error
        if clearance.error:
            guard_metrics["clearance_error"] = clearance.error

        receipt = VerificationReceiptPayload(
            receipt_id=f"rcpt_{uuid.uuid4().hex[:16]}",
            action_id=action.action_id,
            expected_resource_version=action.expected_resource_version,
            expected_k8s_uid=action.expected_k8s_uid,
            action_digest=action.action_digest,
            verdict=verdict,
            windows_passed=windows_passed,
            probe_attempts=total_attempts,
            probe_successes=total_successes,
            probe_p95_ms=overall_p95_ms,
            duplicate_seats=seat_integrity.duplicate_seat_count,
            mechanism_cleared=bool(clearance.available and clearance.cleared),
            guard_metrics_json=guard_metrics,
            verified_at_utc=datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        )

        status_code, resp_body, _sig = await self.receipt_submitter.submit_receipt(
            receipt.model_dump(mode="json")
        )
        if status_code in (200, 201):
            await self._record_attribution_and_revert(
                action=action,
                receipt=receipt,
                resp_body=resp_body,
                verdict_reason=verdict_reason,
                pool_readback=pool_readback,
            )
        return receipt, status_code, resp_body

    async def _record_attribution_and_revert(
        self,
        *,
        action: ObservedAction,
        receipt: VerificationReceiptPayload,
        resp_body: dict[str, Any],
        verdict_reason: str,
        pool_readback: dict[str, Any] | None,
    ) -> None:
        attribution_class = (
            "AIOPS_ACTION_ASSOCIATED_RECOVERY"
            if receipt.verdict in ("VERIFIED_RECOVERY", "MITIGATED_TRANSIENT")
            else "UNKNOWN_ATTRIBUTION"
        )
        safe_to_close = receipt.verdict == "VERIFIED_RECOVERY"
        raw_verif_id = resp_body.get("verification_id")
        verif_uuid: str | None = None
        if raw_verif_id:
            try:
                verif_uuid = str(uuid.UUID(str(raw_verif_id)))
            except (TypeError, ValueError):
                verif_uuid = None

        supporting = {
            "receipt_id": receipt.receipt_id,
            "verification_id": verif_uuid,
            "action_id": action.action_id,
            "action_type": action.action_type,
            "verdict": receipt.verdict,
            "attribution": attribution_class,
            "safe_to_close": safe_to_close,
            "reason": verdict_reason,
            "windows_passed": receipt.windows_passed,
            "probe_attempts": receipt.probe_attempts,
            "probe_successes": receipt.probe_successes,
            "probe_p95_ms": receipt.probe_p95_ms,
            "duplicate_seats": receipt.duplicate_seats,
            "mechanism_cleared": receipt.mechanism_cleared,
            "verified_at_utc": receipt.verified_at_utc,
            "pool_config_readback": pool_readback,
        }

        recorder = getattr(self.store, "record_recovery_attribution", None) if self.store is not None else None
        if callable(recorder):
            await recorder(
                incident_id=action.incident_id,
                verification_id=verif_uuid,
                attribution_class=attribution_class,
                supporting_records_json=supporting,
            )
            return

        ops_pool = getattr(self.store, "ops_pool", None) if self.store is not None else None
        if ops_pool is None:
            return

        async with ops_pool.acquire() as conn:
            async with conn.transaction():
                already_written = await conn.fetchval(
                    """
                    SELECT EXISTS(
                        SELECT 1 FROM recovery_attributions
                        WHERE incident_id = $1::uuid
                          AND supporting_records_json->>'receipt_id' = $2
                    )
                    """,
                    action.incident_id,
                    receipt.receipt_id,
                )
                if not already_written:
                    await conn.execute(
                        """
                        INSERT INTO recovery_attributions (
                            incident_id, verification_id, attribution_class, supporting_records_json
                        )
                        VALUES ($1::uuid, $2::uuid, $3, $4::jsonb)
                        """,
                        action.incident_id,
                        verif_uuid,
                        attribution_class,
                        json.dumps(supporting, default=str),
                    )
                    await conn.execute(
                        """
                        INSERT INTO incident_timeline (incident_id, event_type, actor_identity, payload_json)
                        VALUES ($1::uuid, 'RECOVERY_VERIFIED', 'recovery-verifier', $2::jsonb)
                        """,
                        action.incident_id,
                        json.dumps(
                            {
                                "receipt_id": receipt.receipt_id,
                                "verification_id": verif_uuid,
                                "action_id": action.action_id,
                                "verdict": receipt.verdict,
                                "attribution": attribution_class,
                                "safe_to_close": safe_to_close,
                            },
                            default=str,
                        ),
                    )
                if receipt.verdict in ("FAILED", "INCONCLUSIVE") and action.action_type == "RESTORE_POOL_PROFILE":
                    await conn.execute(
                        """
                        INSERT INTO outbox_events (
                            aggregate_type, aggregate_id, event_type, payload_json, dedupe_key
                        )
                        VALUES ('RemediationAction', $1, 'COMPENSATING_REVERT_REQUESTED', $2::jsonb, $3)
                        ON CONFLICT (dedupe_key) WHERE dedupe_key IS NOT NULL DO NOTHING
                        """,
                        action.action_id,
                        json.dumps(
                            {
                                "action_id": action.action_id,
                                "incident_id": action.incident_id,
                                "reason": f"VERIFIER_{receipt.verdict}:{verdict_reason}",
                                "live_k8s_uid": action.expected_k8s_uid,
                                "live_resource_version": (
                                    action.post_patch_resource_version
                                    or receipt.guard_metrics_json.get("observed_resource_version")
                                    or action.expected_resource_version
                                ),
                            },
                            default=str,
                        ),
                        f"revert-req:{action.action_id}",
                    )

    async def run_once(self) -> VerificationReceiptPayload | None:
        if self.store is None:
            raise RuntimeError("ObservedActionStore is required for run_once()")
        observed = await self.store.claim_next_observed_action(self.lease_owner)
        if observed is None:
            return None
        logger.info("Verifying OBSERVED action %s (%s)", observed.action_id, observed.action_type)
        receipt, status_code, _ = await self.verify_action(observed)
        logger.info(
            "Submitted receipt %s verdict=%s http_status=%s",
            receipt.receipt_id,
            receipt.verdict,
            status_code,
        )
        return receipt

    async def run_forever(self, poll_interval_seconds: float = 3.0) -> None:
        while True:
            try:
                receipt = await self.run_once()
                if receipt is not None:
                    continue
            except Exception:
                logger.exception("Unhandled error in recovery-verifier poll iteration")
            await asyncio.sleep(poll_interval_seconds)
