---
doc_id: rb-k8s-probe-and-rollout
doc_type: APPROVED_RUNBOOK
title: "Runbook: Probe Misconfiguration vs Deadlock & Bad Rollout Recovery (K8S-03/06)"
version: "2.1.0"
status: approved
applicable_mechanisms: ["K8S-01", "K8S-02", "K8S-03", "K8S-04", "K8S-06", "APP-05"]
applicable_components: ["reservation-service", "availability-service", "booking-gateway", "order-processor"]
trust_level: authoritative
effective_utc: "2026-12-20T00:00:00Z"
---

# Runbook: Probe Misconfiguration vs Deadlock & Bad Rollout (`K8S-03` / `K8S-06`)

## Telltale Symptoms
- **Probe Misconfiguration (`K8S-03`):** Kubernetes marks pods `NotReady` or restarts them via failing `readinessProbe` / `livenessProbe` (`probe_fail_progress_ok == 1` when the app actually serves healthy responses or takes longer than `initialDelaySeconds` to warm up).
- **Bad Rollout (`K8S-06`):** Readiness failures, `CrashLoopBackOff`, or error spikes appear immediately after a Deployment revision change (`revision_changed == 1`).
- **Process Deadlock (`APP-05`):** Health endpoint `/health/live` or `/health/ready` genuinely times out while process threads are deadlocked (`probe_fail_progress_ok == 0`).

## Evidence Needed to Confirm
- **Kubernetes Events & Pod Status:** `Unhealthy` readiness/liveness probe events, container exit codes (`OOMKilled`, `1`, `137`), `pod_restarts_window`, and `replicas_ready < replicas_desired`.
- **Probe vs Traffic Signal:** `probe_fail_progress_ok == 1` (requests succeed despite probe failure) vs `probe_fail_progress_ok == 0` (traffic and probes fail together).
- **Revision History:** `revision_changed == 1` and image digest comparison against `ops_db.service_revisions` (`is_known_good = TRUE`).

## Ordered Diagnostic Steps
1. Separate probe misconfiguration (`probe_fail_progress_ok == 1`, wrong path/port or too-tight `initialDelaySeconds`) from genuine application deadlock (`APP-05`) or bad image rollout (`K8S-06`).
2. Inspect pod termination reasons and container logs (`lastState.terminated.reason`) to rule out `OOMKilled` (`RES-04`) or missing ConfigMap/Secret mounts.
3. Check `ops_db.service_revisions` if `revision_changed == 1` to determine whether a verified known-good image rollback (`rb-m2-image-rollback`) applies.
4. Verify `/health/live` (process-only) vs `/health/ready` (dependency-aware) separation so transient dependency blips do not trigger cascading liveness restarts.

## Action Prerequisites
- **Advisory Boundary:** Retrieved runbook guidance never grants execution permission or issues direct cluster commands; all patches must follow `remediation_policies` and admission controls.
- **No Probe Removal:** Never remove `readinessProbe` or `livenessProbe` completely to silence alerts; restore verified probe thresholds/paths or roll back the bad revision (`A6-ACT-001` / `A6-ACT-013`).
- **Approval & Anti-Cycling (`BR-14`/`BR-16`):** Active policy must allow the target workload, global kill switch must be `FALSE`, and no concurrent rollout lock may exist.

## Expected Change
- **Bad Rollout (`K8S-06`):** Bounded rollback to the prior `is_known_good = TRUE` `@sha256:` image digest (`rb-m2-image-rollback`).
- **Probe Misconfiguration (`K8S-03`):** Restore the approved `/health/live` and `/health/ready` probe path, port, and `initialDelaySeconds`/`timeoutSeconds` values via version-controlled manifest change.

## Rollback Procedure
1. If restoring probe timings or rolling back an image fails to stabilize `replicas_ready == replicas_desired`, halt further automated changes immediately.
2. Reconcile Deployment revision and ReplicaSet state, preserve pod logs for postmortem, and escalate to the workload owner.

## Independent Recovery Checks
- Confirm `replicas_ready == replicas_desired` with **zero new container restarts** across **3 consecutive 60-second observation windows**.
- Verify Service `Endpoints` are populated and synthetic user-facing probes pass (`>= 99%` success, `p95 <= 500ms`) with `vw_seat_integrity` clean (`0` duplicate/orphan seats).

## Escalation Criteria
- Escalate immediately to the workload owner if:
  - Pods enter `CrashLoopBackOff` due to missing secrets, schema mismatch, or `OOMKilled`,
  - No `is_known_good = TRUE` revision exists for a failing rollout, or
  - Health probes remain failing after restoring verified probe settings.
