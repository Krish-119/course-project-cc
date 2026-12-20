"""CLI entrypoint for the independent recovery-verifier service (AUD-04, AUD-05, AUD-12).

Consumes `VERIFY_RECOVERY_V2` jobs from `durable_jobs` using `ops_verifier` (the sole DB role
allowed to write `recovery_attributions`), runs `verifier_v2.verify_generalized_recovery` with
multi-application HTTP SLI probing, and persists `FunctionalHeartbeat` progress for FND-03.
"""

from __future__ import annotations

from datetime import datetime, timezone
import asyncio
import json
import logging
import os
import time
from typing import Any, Callable
import uuid

import asyncpg
import httpx

from shared.heartbeat import FunctionalHeartbeat
from shared.models import sha256_hex
from shared.outbox import claim_next_durable_job, finish_durable_job, finish_durable_job_in_tx
from shared.security import sign_hmac_sha256
from verifier.verifier_v2 import RecoveryCheckInputs, verify_generalized_recovery

from .observations import measure_recovery
from .probes import (
    AppDbSeatIntegrityReader,
    AsyncpgObservedActionStore,
    BookingGatewayProbeRunner,
    HttpReceiptSubmitter,
    PrometheusMechanismClearanceReader,
)
from .service import RecoveryVerifier, VerifierConfig


def _build_ops_db_dsn() -> str:
    if url := os.environ.get("OPS_DB_URL"):
        return url
    host = os.environ.get("OPS_DB_HOST", "localhost")
    port = os.environ.get("OPS_DB_PORT", "5433")
    name = os.environ.get("OPS_DB_NAME", "ops_db")
    user = os.environ.get("OPS_DB_USER", "ops_verifier")
    pw = os.environ.get("OPS_DB_PASSWORD", "dev_ops_verifier_change_me")
    return f"postgresql://{user}:{pw}@{host}:{port}/{name}"


def _build_app_ro_dsn() -> str | None:
    if url := os.environ.get("APP_DB_RO_URL") or os.environ.get("APP_DB_URL"):
        return url
    if "APP_DB_HOST" not in os.environ:
        return None
    host = os.environ.get("APP_DB_HOST", "localhost")
    port = os.environ.get("APP_DB_PORT", "5432")
    name = os.environ.get("APP_DB_NAME", "app_db")
    user = os.environ.get("APP_DB_RO_USER", "app_reader")
    pw = os.environ.get("APP_DB_RO_PASSWORD", "dev_app_reader_change_me")
    return f"postgresql://{user}:{pw}@{host}:{port}/{name}"


def _is_uuid(val: str | None) -> bool:
    if not val:
        return False
    try:
        uuid.UUID(str(val))
        return True
    except (TypeError, ValueError):
        return False


async def collect_independent_recovery_inputs(
    conn: Any,
    *,
    inc_id: str,
    action_id: str | None,
    job_id: str,
    probe_collector: Callable[..., Any] | None = None,
) -> tuple[RecoveryCheckInputs, dict[str, Any]]:
    """Collect fresh, independent workload/telemetry recovery observations (C01 / UI-02).

    NEVER trusts client-supplied success flags from request payloads. Missing, stale,
    revoked, or unreachable observations fail closed with missing_required_signals=True.
    """
    if probe_collector is not None:
        return await probe_collector(conn, inc_id=inc_id, action_id=action_id, job_id=job_id)

    has_incidents = bool(await conn.fetchval("SELECT to_regclass('public.incidents') IS NOT NULL"))
    has_receipts = bool(await conn.fetchval("SELECT to_regclass('public.action_receipts') IS NOT NULL"))
    has_approvals = bool(await conn.fetchval("SELECT to_regclass('public.approval_bindings') IS NOT NULL"))
    has_timeline = bool(await conn.fetchval("SELECT to_regclass('public.incident_timeline') IS NOT NULL"))

    manual_intervention = False
    k8s_native_change = False
    k8s_history_checked = False
    if has_timeline:
        tl_rows = await conn.fetch(
            "SELECT event_type FROM incident_timeline WHERE incident_id = $1::uuid",
            inc_id,
        )
        tl_events = {str(r["event_type"]) for r in tl_rows}
        manual_intervention = bool(tl_events & {"MANUAL_INTERVENTION", "OPERATOR_RESTORE", "RESOLVED_MANUAL"})
        k8s_native_change = bool(tl_events & {"K8S_NATIVE_CHANGE_OBSERVED", "NATIVE_K8S_SCALING", "NATIVE_K8S_POD_RESTART"})
        k8s_history_checked = k8s_native_change or ("K8S_HISTORY_OBSERVED" in tl_events)

    app_id: str | None = None
    inc_version: int | None = None
    if has_incidents:
        inc_row = await conn.fetchrow(
            "SELECT app_id, state_version, status FROM incidents WHERE incident_id = $1::uuid",
            inc_id,
        )
        if not inc_row:
            return (
                RecoveryCheckInputs(
                    incident_id=inc_id,
                    action_id=action_id,
                    action_dispatched_by_aiops=False,
                    missing_required_signals=True,
                ),
                {"reason": "INCIDENT_NOT_FOUND", "observed_windows": []},
            )
        app_id = str(inc_row["app_id"])
        inc_version = int(inc_row["state_version"])

    action_dispatched = False
    is_action_uuid = _is_uuid(action_id)
    if has_receipts and has_approvals and action_id:
        if is_action_uuid:
            receipt_row = await conn.fetchrow(
                """
                SELECT ar.receipt_id, ar.phase
                FROM action_receipts ar
                JOIN authorization_reservations az ON az.permit_id = ar.permit_id
                JOIN approval_bindings ab ON ab.approval_id = az.approval_id
                WHERE az.action_attempt_id = $1::uuid AND ab.incident_id = $2::uuid
                  AND ab.action_id = az.action_id
                  AND (ab.target_uid = az.target_uid OR ab.target_uid = az.target_name)
                  AND ar.phase = 'READBACK'
                ORDER BY ar.recorded_at_utc DESC
                LIMIT 1
                """,
                action_id, inc_id,
            )
        else:
            receipt_row = await conn.fetchrow(
                """
                SELECT ar.receipt_id, ar.phase
                FROM action_receipts ar
                JOIN authorization_reservations az ON az.permit_id = ar.permit_id
                JOIN approval_bindings ab ON ab.approval_id = az.approval_id
                WHERE az.action_id = $1 AND ab.incident_id = $2::uuid
                  AND ab.action_id = az.action_id
                  AND (ab.target_uid = az.target_uid OR ab.target_uid = az.target_name)
                  AND ar.phase = 'READBACK'
                ORDER BY ar.recorded_at_utc DESC
                LIMIT 1
                """,
                action_id, inc_id,
            )
        action_dispatched = receipt_row is not None

    approval_revoked = False
    if has_approvals and action_id:
        if is_action_uuid:
            rev_row = await conn.fetchval(
                """
                SELECT EXISTS(
                    SELECT 1 FROM approval_bindings ab
                    JOIN authorization_reservations az ON az.approval_id = ab.approval_id
                    WHERE ab.incident_id = $1::uuid AND az.action_attempt_id = $2::uuid
                      AND ab.status IN ('REVOKED', 'REJECTED')
                )
                """,
                inc_id,
                action_id,
            )
        else:
            rev_row = await conn.fetchval(
                """
                SELECT EXISTS(
                    SELECT 1 FROM approval_bindings
                    WHERE incident_id = $1::uuid AND action_id = $2 AND status IN ('REVOKED', 'REJECTED')
                )
                """,
                inc_id,
                action_id,
            )
        approval_revoked = bool(rev_row)

    # Resolve real live workload probe URL for the incident's application
    if app_id in ("order-processor", "order-processor-test"):
        target_url = os.environ.get("ORDER_PROCESSOR_URL")
        probe_path = "/orders/stats"
    elif app_id == "seat-reservation":
        target_url = os.environ.get("BOOKING_GATEWAY_URL")
        probe_path = "/availability?event_id=evt-001"
    else:
        target_url = os.environ.get("WORKLOAD_PROBE_URL")
        probe_path = "/health/ready"

    observed_at = datetime.now(timezone.utc)
    if not target_url:
        return (
            RecoveryCheckInputs(
                incident_id=inc_id,
                action_id=action_id,
                action_dispatched_by_aiops=action_dispatched,
                missing_required_signals=True,
            ),
            {
                "reason": "NO_WORKLOAD_PROBE_TARGET_CONFIGURED",
                "incident_version": inc_version,
                "approval_revoked": approval_revoked,
                "observed_at_utc": observed_at.isoformat(),
                "observed_windows": [],
            },
        )

    # Collect 3 disjoint fresh probe samples over HTTP
    win_rates: list[float] = []
    win_p95: list[float] = []
    probe_samples: list[dict[str, Any]] = []
    try:
        async with httpx.AsyncClient(timeout=1.5) as client:
            for w in range(3):
                ok_cnt = 0
                latencies: list[float] = []
                for _ in range(10):
                    t0 = time.perf_counter()
                    r = await client.get(f"{target_url.rstrip('/')}{probe_path}")
                    ms = round((time.perf_counter() - t0) * 1000.0, 2)
                    latencies.append(ms)
                    if 200 <= r.status_code < 300:
                        body = r.json()
                        if app_id == "seat-reservation":
                            seats = body["available_seats"]
                            if body["event_id"] == "evt-001" and len(set(seats)) == len(seats) <= body["available_count"]:
                                ok_cnt += 1
                        elif app_id == "order-processor" and body["service"] == app_id and body["queue_depth"] >= 0:
                            ok_cnt += 1
                win_rates.append(ok_cnt / 10.0)
                win_p95.append(sorted(latencies)[9])
                probe_samples.append({"window": w + 1, "attempts": 10, "successes": ok_cnt, "p95_ms": win_p95[-1]})
    except Exception as exc:
        return (
            RecoveryCheckInputs(
                incident_id=inc_id,
                action_id=action_id,
                action_dispatched_by_aiops=action_dispatched,
                missing_required_signals=True,
            ),
            {
                "reason": f"WORKLOAD_PROBE_UNREACHABLE:{type(exc).__name__}",
                "target_url": target_url,
                "incident_version": inc_version,
                "observed_at_utc": observed_at.isoformat(),
                "observed_windows": probe_samples,
            },
        )

    prom_failure_reason: str | None = None
    if app_id and not approval_revoked and all(rate == 1 for rate in win_rates):
        try:
            observed = await measure_recovery(conn, inc_id, job_id, app_id, True)
            if observed is None:
                prom_failure_reason = "PROMETHEUS_GATES_UNMET_OR_COOLDOWN"
        except (ValueError, KeyError, TypeError, OSError, httpx.HTTPError, asyncpg.PostgresError) as exc:
            observed = None
            prom_failure_reason = f"PROMETHEUS_QUERY_ERROR:{type(exc).__name__}"
            logging.warning("Recovery evidence unavailable (%s)", type(exc).__name__)
        if observed is not None:
            windows = observed["windows"]
            rates = [min(1.0, window["success"] / window["attempts"]) for window in windows]
            latency = [window["p95"] for window in windows]
            healthy = [rate >= .99 and p95 <= 500 for rate, p95 in zip(rates, latency)]
            return RecoveryCheckInputs(
                incident_id=inc_id, action_id=action_id, action_dispatched_by_aiops=action_dispatched,
                manual_intervention=manual_intervention,
                native_recovery_event=True if k8s_native_change else (False if k8s_history_checked else None),
                sli_windows_success_rates=rates, sli_windows_p95_ms=latency,
                desired_state_converged=True, original_mechanism_cleared=observed["cleared"],
                business_integrity_ok=observed["integrity"], baseline_demand_rps=observed["baseline"],
                verification_demand_rps=min(window["attempts"] for window in windows) / 60,
                relapse_detected=any(first and not second for first, second in zip(healthy, healthy[1:])),
            ), {"observed_windows": probe_samples, "prometheus_windows": len(windows), "independent_metrics": observed,
                "manual_intervention": manual_intervention, "k8s_native_change": k8s_native_change,
                "k8s_history_checked": k8s_history_checked,
                "incident_version": inc_version, "observed_at_utc": observed_at.isoformat()}
    elif approval_revoked:
        prom_failure_reason = "APPROVAL_REVOKED"
    else:
        prom_failure_reason = "HTTP_PROBES_DEGRADED"

    # HTTP samples establish reachability. A scrape cannot prove integrity,
    # mechanism clearance, comparable load or post-recovery stability.
    return (
        RecoveryCheckInputs(
            incident_id=inc_id,
            action_id=action_id,
            action_dispatched_by_aiops=action_dispatched,
            sli_windows_success_rates=win_rates,
            sli_windows_p95_ms=win_p95,
            missing_required_signals=True,
        ),
        {
            "reason": "APPROVAL_REVOKED" if approval_revoked else "MECHANISM_CLEARANCE_UNVERIFIED",
            "prometheus_windows": 0,
            "prometheus_failure_reason": prom_failure_reason,
            "target_url": target_url,
            "incident_version": inc_version,
            "approval_revoked": approval_revoked,
            "observed_at_utc": observed_at.isoformat(),
            "observed_windows": probe_samples,
        },
    )


async def process_one_verification_job_v2(
    conn: Any,
    *,
    worker_id: str,
    hb: FunctionalHeartbeat | None = None,
    probe_collector: Callable[..., Any] | None = None,
) -> dict[str, Any] | None:
    """Claim one `VERIFY_RECOVERY_V2` job, collect independent probes, and atomically commit under live lease fence (C01, C02)."""
    job = await claim_next_durable_job(conn, worker_id=worker_id, job_type="VERIFY_RECOVERY_V2", lease_seconds=60)
    if not job:
        return None
    payload = job["payload_json"]
    while isinstance(payload, str):
        payload = json.loads(payload)
    inc_id = str(payload.get("incident_id") or job["aggregate_id"])
    action_id = payload.get("action_id")
    job_id = str(job["job_id"])
    lease_gen = int(job["lease_generation"])

    try:
        # C01: Independent observations collected here — client request assertions ignored
        inputs, evidence_meta = await collect_independent_recovery_inputs(
            conn,
            inc_id=inc_id,
            action_id=action_id,
            job_id=job_id,
            probe_collector=probe_collector,
        )
        res = verify_generalized_recovery(inputs)
        evidence_envelope = {
            "job_id": job_id,
            "incident_id": inc_id,
            "action_id": action_id,
            "lease_generation": lease_gen,
            "verdict": res.verdict,
            "attribution": res.attribution,
            "safe_to_close": res.safe_to_close_incident,
            "checks": res.checks,
            "reasons": res.reasons,
            "evidence": evidence_meta,
            "verified_by": worker_id,
        }
        evidence_digest = sha256_hex(evidence_envelope)
        hmac_secret = os.environ.get("VERIFIER_HMAC_SECRET", "dev-only-change-in-k8s-secret-verifier-hmac-key")
        signature = sign_hmac_sha256(evidence_envelope, hmac_secret)
        evidence_envelope["evidence_sha256"] = evidence_digest
        evidence_envelope["hmac_signature"] = signature

        # C02: Single atomic transaction validating live lease ownership BEFORE writing results!
        async with conn.transaction():
            fenced_ok = await finish_durable_job_in_tx(
                conn,
                job_id=job_id,
                lease_owner=worker_id,
                lease_generation=lease_gen,
                success=True,
            )
            if not fenced_ok:
                if hb is not None:
                    hb.mark_progress("FENCED_OUT_V2", job_id=job_id, db_ok=True)
                return {
                    "job_id": job_id,
                    "incident_id": inc_id,
                    "verdict": "LEASE_LOST",
                    "attribution": "UNKNOWN_ATTRIBUTION",
                    "safe_to_close_incident": False,
                    "fenced_out": True,
                }

            if (probe_collector is None and payload.get("observation_only") and payload.get("recommendation_id")
                    and evidence_meta.get("reason") == "MECHANISM_CLEARANCE_UNVERIFIED"):
                # Wait for three full post-diagnosis minutes without holding a worker lease.
                await conn.execute("""
                    INSERT INTO durable_jobs (dedupe_key, job_type, aggregate_type, aggregate_id,
                                              payload_json, scheduled_at_utc, max_attempts)
                    SELECT $1, 'VERIFY_RECOVERY_V2', 'Incident', $2, payload_json,
                           now() + interval '195 seconds', 3
                    FROM durable_jobs WHERE job_id=$3::uuid AND lease_owner=$4
                        AND lease_generation=$5 AND state='SUCCEEDED'
                    ON CONFLICT (dedupe_key) DO NOTHING
                """, "relapse:" + str(payload["recommendation_id"]), inc_id, job_id, worker_id, lease_gen)

            already_written = await conn.fetchval(
                """
                SELECT EXISTS(
                    SELECT 1 FROM recovery_attributions
                    WHERE incident_id = $1::uuid AND supporting_records_json->>'job_id' = $2
                )
                """,
                inc_id,
                job_id,
            )
            if not already_written:
                await conn.execute(
                    """
                    INSERT INTO recovery_attributions (incident_id, attribution_class, supporting_records_json)
                    VALUES ($1::uuid, $2, $3::jsonb)
                    """,
                    inc_id,
                    res.attribution,
                    json.dumps(evidence_envelope),
                )
                await conn.execute(
                    """
                    INSERT INTO incident_timeline (incident_id, event_type, actor_identity, payload_json)
                    VALUES ($1::uuid, 'RECOVERY_VERIFIED_V2', 'recovery-verifier', $2::jsonb)
                    """,
                    inc_id,
                    json.dumps(
                        {
                            "job_id": job_id,
                            "verdict": res.verdict,
                            "attribution": res.attribution,
                            "safe_to_close": res.safe_to_close_incident,
                            "evidence_sha256": evidence_digest,
                        }
                    ),
                )

        if hb is not None:
            hb.mark_progress("VERIFIED_V2", job_id=job_id, db_ok=True)
        return {
            "job_id": job_id,
            "incident_id": inc_id,
            "verdict": res.verdict,
            "attribution": res.attribution,
            "safe_to_close_incident": res.safe_to_close_incident,
            "evidence_sha256": evidence_digest,
        }
    except Exception as exc:
        err_cls = "PERMANENT" if isinstance(exc, (ValueError, TypeError, KeyError)) else "TRANSIENT"
        await finish_durable_job(
            conn,
            job_id=job_id,
            lease_owner=worker_id,
            lease_generation=lease_gen,
            success=False,
            error_class=err_cls,
            error_message=str(exc),
        )
        raise


async def _run() -> None:
    logging.basicConfig(level=os.environ.get("LOG_LEVEL", "INFO"))
    log = logging.getLogger("recovery-verifier")
    hb = FunctionalHeartbeat("recovery-verifier", stall_threshold_seconds=90.0)
    ops_pool = await asyncpg.create_pool(_build_ops_db_dsn(), min_size=1, max_size=4)
    app_dsn = _build_app_ro_dsn()
    app_ro_pool = None
    if app_dsn:
        try:
            app_ro_pool = await asyncpg.create_pool(app_dsn, min_size=1, max_size=2, timeout=5.0)
            hb.set_dependency_state("app_db", "OK")
        except Exception as exc:
            log.warning("optional app_ro_pool unavailable (continuing in generalized verifier mode): %s", exc)
            hb.set_dependency_state("app_db", "UNAVAILABLE")
    poll_s = float(os.environ.get("VERIFIER_POLL_INTERVAL_S", "3.0"))
    try:
        legacy_verifier = None
        if app_ro_pool is not None:
            legacy_verifier = RecoveryVerifier(
                store=AsyncpgObservedActionStore(ops_pool),
                probe_runner=BookingGatewayProbeRunner(
                    gateway_url=os.environ.get("BOOKING_GATEWAY_URL", "http://localhost:8001")
                ),
                seat_integrity_reader=AppDbSeatIntegrityReader(app_ro_pool),
                clearance_reader=PrometheusMechanismClearanceReader(
                    prometheus_url=os.environ.get("PROMETHEUS_URL", "http://localhost:9090"),
                    app_ro_pool=app_ro_pool,
                ),
                receipt_submitter=HttpReceiptSubmitter(
                    operations_api_url=os.environ.get("OPERATIONS_API_URL", "http://localhost:8000"),
                    service_token=os.environ.get(
                        "VERIFIER_SERVICE_TOKEN", "dev-only-verifier-service-token"
                    ),
                    hmac_secret=os.environ.get(
                        "VERIFIER_HMAC_SECRET", "dev-only-change-in-k8s-secret-verifier-hmac-key"
                    ),
                ),
                config=VerifierConfig(),
                pool_config_url=os.environ.get("RESERVATION_SERVICE_URL"),
            )
        log.info("recovery-verifier started (generalized durable_jobs + legacy multi-app mode)")
        while True:
            try:
                async with ops_pool.acquire() as conn:
                    res = await process_one_verification_job_v2(conn, worker_id=hb.instance_id, hb=hb)
                    if res:
                        log.info("Processed generalized verification job: %s", json.dumps(res))
                    if legacy_verifier is not None:
                        await legacy_verifier.run_once()
                    hb.mark_progress("IDLE", db_ok=True)
                    await hb.persist(conn)
            except Exception as exc:
                hb.set_dependency_state("ops_db", "UNAVAILABLE")
                hb.write_probe_file()
                log.warning("verifier loop error: %s", exc)
            await asyncio.sleep(poll_s)
    finally:
        await ops_pool.close()
        if app_ro_pool:
            await app_ro_pool.close()


if __name__ == "__main__":
    asyncio.run(_run())
