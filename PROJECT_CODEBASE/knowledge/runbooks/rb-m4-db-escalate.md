---
doc_id: rb-m4-db-escalate
doc_type: APPROVED_RUNBOOK
title: "Runbook: Escalate Database Lock Contention with Zero Writes (M4)"
version: "2.0.0"
status: approved
applicable_mechanisms: ["M4_DB_LOCK_CONTENTION", "DB-02", "DB-03"]
applicable_components: ["app-postgres", "reservation-service", "availability-service"]
trust_level: authoritative
effective_utc: "2026-12-20T00:00:00Z"
---

# Runbook: Escalate Database Lock Contention (`ESCALATE`)

## Telltale Symptoms
- Request latency and timeout errors spike across `reservation-service` or `availability-service` (`p95_ms >= 500`), while `db.sql.execute` spans stall behind PostgreSQL row or table locks.
- `app_db.vw_db_waits` reports `blocked_sessions > 0`, `lock_waiting_sessions > 0`, and elevated `max_lock_wait_ms`.
- Client connection pools may appear full simply because SQL queries are queued waiting on a database lock held by an external or long-running transaction.

## Evidence Needed to Confirm
- **Database Wait Stats (`app_db.vw_db_waits`):** `blocked_sessions > 0` or `lock_waiting_sessions > 0` with `max_lock_wait_ms` above threshold.
- **Traces (`Tempo`):** `db.sql.execute` span duration dominates request latency (unlike `DB-01` where `db.pool.acquire` dominates while `db.sql.execute` stays fast).
- **Correlated Logs (`Loki`):** Lock wait timeout errors or stalled write queries referencing `seat` / `reservations` rows.

## Ordered Diagnostic Steps
1. Query `app_db.vw_db_waits` (read-only view via `app_reader`) to confirm `blocked_sessions`, `lock_waiting_sessions`, and `max_lock_wait_ms`.
2. Inspect `db.sql.execute` vs `db.pool.acquire` trace breakdown in the frozen Context Bundle to separate lock contention (`DB-02`) from client pool sizing (`DB-01`).
3. Hand off the incident ID, wait snapshot, and trace IDs to an authorized DBA / database owner to inspect `pg_stat_activity` and `pg_locks` directly via an authorized DBA session.
4. Keep all automated application restarts and pool enlargements blocked until the DBA confirms the blocking transaction has committed or cleared.

## Action Prerequisites
- **Zero-Write Safety Rule (`BR-13`):** The AIOps platform holds read-only `app_reader` access to `app_db.vw_db_waits` only and **MUST NEVER** issue `pg_terminate_backend`, `pg_cancel_backend`, `DELETE`/`UPDATE`, or schema mutations.
- **Zero Pool Enlargement:** Explicitly block `RESTORE_POOL_PROFILE` while `blocked_sessions > 0` — adding more client connections increases blocked PostgreSQL backends and worsens exhaustion.
- **Zero Blind Restarts:** Do not restart `reservation-service` or `availability-service` pods; client restarts do not release external database locks and cause retry storms.

## Expected Change
- **Cluster/Platform Change:** None (`RECOMMEND_ESCALATE_ONLY` / manual DBA intervention only). No Kubernetes Workload or ConfigMap is patched by `recovery-executor`.
- **Operator/DBA Action:** Authorized DBA identifies the blocking transaction PID/query outside the AIOps automation boundary and allows it to complete or resolves the lock safely.

## Rollback Procedure
1. Because the AIOps platform performs zero automated mutations for `DB-02` / `M4_DB_LOCK_CONTENTION`, no cluster rollback is required.
2. If an operator manually intervened on a workload configuration during troubleshooting, verify `ConfigMap/reservation-pool-config` still matches the approved baseline profile before closing.

## Independent Recovery Checks
- Confirm `app_db.vw_db_waits` returns to `blocked_sessions == 0`, `lock_waiting_sessions == 0`, and `max_lock_wait_ms == 0`.
- Verify **3 consecutive healthy synthetic probe windows** (`>= 99%` success, `p95 <= 500ms`) succeed cleanly after the DBA clears the lock.
- Confirm `app_db.vw_seat_integrity` reports `duplicate_seat_count == 0` and `orphan_reserved_seats == 0` before recording `RESOLVED_MANUAL` via `POST /api/v1/incidents/{id}/interventions`.

## Escalation Criteria
- This runbook is escalation-first by design; escalate immediately to the on-call DBA and application owner whenever `blocked_sessions > 0` or `lock_waiting_sessions > 0` persists across consecutive observation windows.
