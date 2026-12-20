---
doc_id: rb-m1-pool-restore
doc_type: APPROVED_RUNBOOK
title: "Runbook: Restore Approved Database Connection Pool Profile (M1)"
version: "2.0.0"
status: approved
applicable_mechanisms: ["M1_CLIENT_POOL_EXHAUSTION", "DB-01", "APP-03"]
applicable_components: ["reservation-service", "availability-service", "app-postgres"]
trust_level: authoritative
effective_utc: "2026-12-20T00:00:00Z"
---

# Runbook: Restore Approved Database Connection Pool Profile (`RESTORE_POOL_PROFILE`)

## Telltale Symptoms
- Elevated HTTP 5xx error rates and `p95_ms` latency spikes on `seat-reservation` (`POST /api/reservations` or `GET /api/availability`) while `app-postgres` CPU and SQL execution times remain near baseline.
- Application logs report SQLAlchemy `QueuePool limit of size ... overflow ... reached` or connection acquisition timeouts (`pool_acquire_wait_z >= 3.0`, `pool_wait_ms` dominating total trace span duration).
- `db.pool.acquire` span duration accounts for the majority of request latency while `db.sql.execute` stays fast and `app_db.vw_db_waits` shows zero database row-lock contention.

## Evidence Needed to Confirm
- **Metrics (`Prometheus`):** `pool_acquire_wait_z` elevated, `pool_size_configured` below approved baseline (e.g., `pool_size + max_overflow < 15`), and `sli_error_rate >= 0.05` or `p95_ms >= 500`.
- **Traces (`Tempo`):** Representative traces show high `pool_acq_ms` relative to `sql_ms` (`pool_vs_sql_ratio` high) and low downstream database lock wait.
- **Database Wait Stats (`app_db.vw_db_waits`):** `blocked_sessions == 0` and `lock_waiting_sessions == 0` (ruling out `DB-02` / `M4_DB_LOCK_CONTENTION`).
- **Logs (`Loki`):** Correlated `POOL_TIMEOUT` or `QUEUE_POOL_EXHAUSTED` log groups on `reservation-service` or `availability-service`.

## Ordered Diagnostic Steps
1. Verify `app_db.vw_db_waits` confirms `blocked_sessions == 0` and `lock_waiting_sessions == 0` before considering any pool profile change.
2. Inspect `reservation-service` and `availability-service` pool metrics (`pool_size_configured`, `db_conn_headroom_ratio`, `pool_acquire_wait_z`) in the frozen evidence snapshot.
3. Compare current `ConfigMap/reservation-pool-config` (`POOL_PROFILE_ID`, `DB_POOL_SIZE`, `DB_MAX_OVERFLOW`, `DB_POOL_TIMEOUT_S`) against the approved `ops_db.pool_profiles` target (`reservation-pool-good-v1`: `pool_size=10`, `max_overflow=5`, `pool_timeout_s=5.00`).
4. Confirm total worst-case connection demand across all `app_db` client workloads at HPA peak (`replicas + max_surge`) remains strictly within PostgreSQL `max_connections` headroom (`C_demand <= 0.85 * pg_max_connections`).

## Action Prerequisites
- **Advisory Boundary:** This runbook recommends `RESTORE_POOL_PROFILE` only; retrieved runbook text never grants execution permission or bypasses policy/admission gates.
- **Policy & Mode Gate (`BR-14`/`BR-15`):** Active policy must allow `RESTORE_POOL_PROFILE` on `reservation-service` or `availability-service` (`HUMAN_APPROVAL` requires explicit `ADMIN` confirmation matching `action_digest`, `expected_resource_version`, and non-stale `approval_evidence_time`).
- **Zero Lock Contention (`BR-13`):** `blocked_sessions == 0` and `lock_waiting_sessions == 0`; never enlarge pools while DB locks are held.
- **Pool Budget & Clean Target:** No active rollout in progress, no concurrent `target_locks` / in-flight action on the workload, global kill switch (`automation_paused`) is `FALSE`, and target `profile_id` has `is_approved = TRUE` in `ops_db.pool_profiles`.

## Expected Change
- **Target ConfigMap:** `app-workload/ConfigMap/reservation-pool-config` updated by `mutation-broker` (`aiops-broker-sa`) to the approved `ops_db.pool_profiles` entry (`POOL_PROFILE_ID=reservation-pool-good-v1`, `DB_POOL_SIZE=10`, `DB_MAX_OVERFLOW=5`, `DB_POOL_TIMEOUT_S=5.00`).
- **Target Deployment Rollout Trigger:** `app-workload/Deployment/reservation-service` receives bounded annotation update (`aiops.platform/permit-id`, `aiops.platform/pool-profile-id`) with container image unchanged, passing CEL `ValidatingAdmissionPolicy` and dynamic admission webhook checks.
- **Expected Impact:** Brief graceful pod rolling update; pool acquisition wait drops to baseline and HTTP 5xx timeouts cease once Ready pods reload the approved pool config.

## Rollback Procedure
1. If verification fails (`FAILED` or `INCONCLUSIVE`), `app-postgres` active connections approach the safety ceiling, or `blocked_sessions > 0` emerges after the patch, reconcile live `ConfigMap` and `Deployment` state against `pre_image_json` first.
2. Issue at most one owner-approved `COMPENSATING_REVERT` restoring the recorded `pre_image_json` ConfigMap and annotation state through `recovery-executor` and `mutation-broker`.
3. Never apply blind ad-hoc pod restarts or manual `ALTER SYSTEM` changes outside the bounded permit flow.

## Independent Recovery Checks
- `recovery-verifier` must observe **3 consecutive healthy 30-second windows** with `>= 10` fresh user-facing reservation/availability probes per window (`>= 99%` success rate, `p95 <= 500ms`).
- `app_db.vw_seat_integrity` must report `duplicate_seat_count == 0` and `orphan_reserved_seats == 0`.
- `PrometheusMechanismClearanceReader` confirms `pool_acquire_wait_z` and `db_conn_headroom_ratio` returned to healthy baseline without lock waiters (`blocked_sessions == 0`).

## Escalation Criteria
- Escalate immediately to `ESCALATED` / on-call DBA + service owner if:
  - `app_db.vw_db_waits.blocked_sessions > 0` (reclassify / handle under `rb-m4-db-escalate`),
  - `C_demand > 0.85 * pg_max_connections` or unknown database clients fail the pool budget check,
  - `action_verifications` records `FAILED` or `INCONCLUSIVE` after restoration, or
  - `vw_seat_integrity` detects any duplicate or orphan seat records.
