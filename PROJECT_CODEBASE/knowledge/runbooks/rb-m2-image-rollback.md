---
doc_id: rb-m2-image-rollback
doc_type: APPROVED_RUNBOOK
title: "Runbook: Rollback Container Image Digest to Known-Good Revision (M2)"
version: "2.0.0"
status: approved
applicable_mechanisms: ["M2_RELEASE_REGRESSION", "K8S-06", "APP-04"]
applicable_components: ["booking-gateway", "availability-service", "reservation-service"]
trust_level: authoritative
effective_utc: "2026-12-20T00:00:00Z"
---

# Runbook: Rollback Container Image Digest (`ROLLBACK_IMAGE_DIGEST`)

## Telltale Symptoms
- Sudden jump in HTTP 5xx error rates or local handler `self_time` immediately after a Deployment revision change (`revision_changed == 1`, low `revision_age_seconds`).
- Downstream dependencies (`app-postgres`, `availability-service`) remain healthy (`child_wait_ratio` low), isolating the regression to local application code in the newly deployed image.
- Pod logs show unhandled exceptions, serialization errors, or crashing worker threads introduced by the latest container digest.

## Evidence Needed to Confirm
- **Deployment & K8s Context:** `revision_changed == 1` with a distinct current image digest different from the latest `is_known_good = TRUE` entry in `ops_db.service_revisions`.
- **Traces (`Tempo`):** Local `self_time` inflated or handler spans failing with local errors while downstream DB/HTTP child spans are normal (`child_wait_ratio` low, ruling out C3 decoy releases).
- **Metrics & Logs:** Correlated error-rate spike (`sli_error_rate >= 0.05`) and traceback/exception log groups starting strictly after the rollout timestamp.

## Ordered Diagnostic Steps
1. Confirm the error or latency spike started after the most recent container image rollout (`revision_age_seconds` matches symptom onset).
2. Inspect trace breakdown (`self_ms` vs `child_wait_ratio`) to verify the fault is local to the rolled-out service and not a downstream dependency outage.
3. Look up the most recent `is_known_good = TRUE` revision in `ops_db.service_revisions` for the target service and verify `schema_compat` compatibility.
4. Confirm the candidate rollback digest is from an allowlisted registry with an immutable `@sha256:` digest.

## Action Prerequisites
- **Advisory Boundary:** This runbook recommends `ROLLBACK_IMAGE_DIGEST` only; retrieved text never grants execution permission or bypasses approval gates.
- **Known-Good Compatible Revision (`BR-15`):** A prior `is_known_good = TRUE` digest with compatible `schema_compat` exists in `ops_db.service_revisions` and differs from the running digest.
- **Admission & Policy Rules (`BR-14`/`BR-16`):** Target workload is in `remediation_policies.allowed_targets`, has no active rollout or conflicting `target_locks`, global kill switch is `FALSE`, and at most 1 corrective action is attempted per incident.
- **CEL Enforcement:** Rollback patch may modify ONLY the container image digest (immutable `@sha256:` from trusted prefix); replica counts and `securityContext` remain immutable.

## Expected Change
- **Target Deployment:** `app-workload/Deployment/<target_service>` container image field updated by `mutation-broker` from the regressed digest to the verified known-good `@sha256:` image digest from `ops_db.service_revisions`.
- **Expected Impact:** Kubernetes performs a controlled ReplicaSet rollout back to the known-good image; no schema migrations or database writes are performed.

## Rollback Procedure
1. Before submitting a `COMPENSATING_REVERT`, reconcile live Deployment revision and pod readiness in `app-workload`.
2. If the target known-good digest fails readiness or introduces schema errors, halt further automated rollouts, escalate to the service owner, and restore `pre_image_json` only under explicit owner approval if safer than the broken state.

## Independent Recovery Checks
- `recovery-verifier` observes **3 consecutive healthy 30-second windows** (`>= 10` probes/window, `>= 99%` success, `p95 <= 500ms`) after the rolled-back ReplicaSet reaches full Ready status.
- `app_db.vw_seat_integrity` reports `duplicate_seat_count == 0` and `orphan_reserved_seats == 0`.
- Local handler error rate and `self_time` return to pre-release baseline without pod CrashLoopBackOff restarts.

## Escalation Criteria
- Escalate to the application engineering owner if:
  - No `is_known_good = TRUE` compatible revision exists in `ops_db.service_revisions`,
  - `schema_compat` indicates a forward-only database migration prevents safe rollback, or
  - Error rates persist after the known-good digest reaches full Ready status.
