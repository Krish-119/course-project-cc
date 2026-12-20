---
doc_id: rb-m3-rolling-restart
doc_type: APPROVED_RUNBOOK
title: "Runbook: Controlled Rolling Restart for Transient Stall (M3)"
version: "2.0.0"
status: approved
applicable_mechanisms: ["M3_TRANSIENT_RESOURCE_STALL", "APP-05", "APP-02"]
applicable_components: ["booking-gateway", "availability-service", "reservation-service", "order-processor"]
trust_level: authoritative
effective_utc: "2026-12-20T00:00:00Z"
---

# Runbook: Controlled Rolling Restart (`CONTROLLED_ROLLING_RESTART`)

## Telltale Symptoms
- Request latency spikes or hung worker threads on a single workload (`M3_TRANSIENT_RESOURCE_STALL`) without an accompanying deployment change (`revision_changed == 0`) and without downstream dependency saturation.
- Pod memory or goroutine/thread pool utilization climbs toward a transient deadlock or leaked handle state while `app-postgres` waits remain zero.
- Readiness probes may intermittently time out even though neighboring workloads and database queries execute normally.

## Evidence Needed to Confirm
- **Metrics & Traces:** Elevated local `p95_ms` or stalled request traces with healthy downstream spans (`child_wait_ratio` low) and normal `pool_acquire_wait_z`.
- **Database Checks:** `app_db.vw_db_waits.blocked_sessions == 0` and `lock_waiting_sessions == 0` (confirming stall is not `DB-02` lock contention).
- **Deployment & Resource Checks:** No recent image rollout (`M2` ruled out) and no host/node CPU starvation (`RES-01` ruled out).

## Ordered Diagnostic Steps
1. Verify `app_db.vw_db_waits` has zero blocked or lock-waiting sessions; restarts never fix PostgreSQL lock contention.
2. Check `service_revisions` and K8s ReplicaSet history to rule out a newly deployed regression (`rb-m2-image-rollback`).
3. Confirm replica readiness and PodDisruptionBudget (`PDB`) headroom so replacing pods one at a time preserves service availability.
4. Check `remediation_actions` history to ensure no restart has already been executed for this incident (`BR-16` max 1 restart per incident).

## Action Prerequisites
- **Advisory Boundary:** Retrieved runbook sections never authorize execution; `CONTROLLED_ROLLING_RESTART` is **strictly human-approval only** (`BR-14`/`BR-15`) and is never auto-executed even under `AUTO_POLICY`.
- **Owner Approval:** Requires explicit `ADMIN` approval via `POST /api/v1/actions/{id}/approval` matching `action_digest`, `expected_resource_version`, and fresh evidence window.
- **Safety & Anti-Cycling (`BR-16`):** `blocked_sessions == 0`, no active rollout, no active `target_locks`, cooldown elapsed, and at most 1 restart per incident.

## Expected Change
- **Target Deployment:** `app-workload/Deployment/<target_service>` pod template receives a single bounded restart annotation update (`kubectl.kubernetes.io/restartedAt` / `aiops.platform/permit-id`) with image, replicas, and security context unchanged.
- **Expected Impact:** Kubernetes gracefully drains and replaces stalled pods one replica at a time while maintaining minimum available replicas.

## Rollback Procedure
1. A rolling restart annotation is non-destructive to image/config state; if replacement pods fail readiness probes or crash on startup, halt further restarts immediately.
2. Reconcile Deployment status and `action_receipts`, then escalate to the service owner to inspect crash logs and consider `rb-m2-image-rollback` or `rb-k8s-probe-and-rollout`.

## Independent Recovery Checks
- `recovery-verifier` must observe **3 consecutive healthy 30-second windows** (`>= 10` probes/window, `>= 99%` success, `p95 <= 500ms`) with zero new pod restarts.
- `app_db.vw_seat_integrity` must show `duplicate_seat_count == 0` and `orphan_reserved_seats == 0`.
- Because restarts only clear transient symptoms without fixing underlying leaks, if metrics relapse or fail any window, record `MITIGATED_TRANSIENT` rather than `VERIFIED_RECOVERY`.

## Escalation Criteria
- Escalate to engineering follow-up (`ESCALATED`) whenever:
  - Verification records `MITIGATED_TRANSIENT` or `FAILED`,
  - Stall recurs after a single restart within the cooldown window, or
  - Underlying thread deadlock, memory leak, or DB lock contention is detected.
