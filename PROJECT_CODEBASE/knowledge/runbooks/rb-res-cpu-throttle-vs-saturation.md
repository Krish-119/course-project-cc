---
doc_id: rb-res-cpu-throttle-vs-saturation
doc_type: APPROVED_RUNBOOK
title: "Runbook: CPU Saturation vs CFS Throttling Triage & Remediation (RES-01/02)"
version: "2.1.0"
status: approved
applicable_mechanisms: ["RES-01", "RES-02", "RES-03"]
applicable_components: ["booking-gateway", "reservation-service", "availability-service", "order-processor"]
trust_level: authoritative
effective_utc: "2026-12-20T00:00:00Z"
---

# Runbook: CPU Saturation vs CFS Throttling Triage (`RES-01` / `RES-02`)

## Telltale Symptoms
- **CPU Saturation (`RES-01`):** Sustained `cpu_util >= 0.90`, `cpu_headroom == 0`, and elevated local handler `self_time` across all replicas without downstream wait inflation.
- **CFS CPU Throttling (`RES-02`):** High `cpu_throttled_ratio >= 0.25` causing erratic tail latency spikes (`p95_ms` elevated) even while average container CPU utilization looks moderate, because Linux CFS quota pauses burst threads every 100ms period.

## Evidence Needed to Confirm
- **Metrics (`Prometheus` / cAdvisor):** `cpu_throttled_ratio >= 0.25` (`container_cpu_cfs_throttled_periods_total / periods_total`) vs `cpu_util >= 0.90` and `cpu_headroom`.
- **Traffic Context (`TRF-01` Exclusion):** Compare `offered_rps` / `demand_ratio` against baseline to confirm whether load surged legitimately or a single pod is CFS-starved.
- **Traces (`Tempo`):** Local `self_ms` inflated across CPU-bound handlers while `db.pool.acquire` and downstream HTTP child spans stay normal.

## Ordered Diagnostic Steps
1. Compare `cpu_throttled_ratio` against `cpu_util` to distinguish CFS quota throttling (`RES-02`) from full-core saturation (`RES-01`).
2. Check whether `booking-gateway` HPA (`min=1..max=3`, 65% CPU target) is scaling cleanly or blocked by pod resource requests/limits.
3. Inspect recent deployments (`service_revisions`) to rule out a newly introduced CPU-burn loop (`rb-m2-image-rollback`).
4. Check PostgreSQL connection-pool headroom (`C_demand <= 0.85 * pg_max_connections`) before allowing higher replica counts on DB-connected services.

## Action Prerequisites
- **Advisory Boundary:** Retrieved runbook sections recommend bounded resource/HPA verification (`A6-ACT-004` / `A6-APP-003`) only; they never grant execution permission or bypass CEL/admission gates.
- **HPA & Quota Bounds (`BR-15`):** Never bypass native `HorizontalPodAutoscaler` with a competing scaling loop; any CPU limit adjustment must remain bounded (`<= 1.25x` step, `<= 1000m`) and owner-approved.
- **DB Connection Safety:** Scaling DB-client workloads must never violate the worst-case `pg_max_connections` pool budget.

## Expected Change
- **Operator / Supervised Mitigation:** Clear any synthetic CPU regression or adjust bounded container CPU limits / HPA capacity within namespace `ResourceQuota` and cluster RAM limits (`<= 6.8 GiB` core budget).
- **Expected Impact:** `cpu_throttled_ratio` drops below `0.10`, `cpu_headroom` recovers, and request `p95_ms` stabilizes.

## Rollback Procedure
1. If a CPU limit adjustment causes node CPU pressure or OOM/eviction on sibling pods, revert the Deployment resource limits to `pre_image_json` under owner review.
2. Restore baseline HPA targets if replica expansion exceeds `app-postgres` connection headroom.

## Independent Recovery Checks
- Verify `cpu_throttled_ratio < 0.10` (for `RES-02`) and `cpu_util < 0.80` (for `RES-01`) across **3 consecutive 60-second windows**.
- Confirm synthetic user-facing probes pass (`>= 99%` success, `p95 <= 500ms`) with zero `CrashLoopBackOff` or pod evictions.

## Escalation Criteria
- Escalate to cluster/service owners if:
  - Node-level CPU capacity is exhausted across KIND worker nodes,
  - High CPU is traced to an application code regression requiring `rb-m2-image-rollback`, or
  - Scaling replicas would breach `app-postgres` connection limits.
