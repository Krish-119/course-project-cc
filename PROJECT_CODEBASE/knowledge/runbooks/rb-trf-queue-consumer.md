---
doc_id: rb-trf-queue-consumer
doc_type: APPROVED_RUNBOOK
title: "Runbook: Queue Consumer Saturation & Lag Mitigation (TRF-03)"
version: "2.0.0"
status: approved
applicable_mechanisms: ["TRF-01", "TRF-02", "TRF-03", "TRF-04"]
applicable_components: ["order-processor", "booking-gateway"]
trust_level: authoritative
effective_utc: "2026-12-20T00:00:00Z"
---

# Runbook: Queue Consumer Saturation & Lag Mitigation (`TRF-03`)

## Telltale Symptoms
- `order-processor` queue backlog grows continuously (`order_queue_depth >= 5`, `queue_age_z` elevated) while incoming request traffic remains within normal bounds.
- Consumer processing rate drops sharply (`consumer_rate_drop >= 0.20` or `order_consumer_paused == 1`), delaying asynchronous order completion.
- Unlike `NET-03`, DNS lookup error counters stay zero (`dns_lookup_error == 0`) and downstream connections remain reachable.

## Evidence Needed to Confirm
- **Metrics (`Prometheus`):** `order_queue_depth`, `queue_age_z`, `consumer_rate_drop >= 0.20`, or `order_consumer_paused == 1`, alongside healthy `dns_lookup_error == 0`.
- **Lookalike Exclusion (`TRF-01`):** Check `demand_ratio`, `cpu_headroom`, and `sli_degraded`; high demand with healthy headroom and `sli_degraded == 0` is benign load (`TRF-01`), not consumer failure.
- **Logs & Pod Status:** Consumer pause events, worker thread pool saturation logs, or downstream backpressure errors in `order-processor`.

## Ordered Diagnostic Steps
1. Check `order_consumer_paused` and `consumer_rate_drop` to determine whether the consumer loop was paused or is saturated by slow downstream calls.
2. Rule out `NET-03` DNS failure (`dns_lookup_error == 0`) and `RES-02` CPU throttling (`cpu_throttled_ratio < 0.25`) before changing consumer concurrency.
3. Inspect `order-processor` pod readiness and recent Deployment events to confirm no active rollout lock or CrashLoopBackOff is blocking consumers.
4. Check downstream database/service capacity before scaling or resuming high-concurrency consumer workers.

## Action Prerequisites
- **Advisory Boundary:** This runbook advises `A6-ACT-007` (consumer worker restoration / scaling review) or manual intervention only; retrieved runbook text never grants execution permission.
- **No Message Purging:** Never drop, purge, or truncate queued order messages without explicit application-owner approval (risk of silent order loss).
- **Downstream Capacity Gate:** Confirm backing datastore and target services have sufficient connection and CPU headroom before increasing consumer concurrency.

## Expected Change
- **Operator / Supervised Restoration:** Unpause the `order-processor` consumer worker or restore approved consumer concurrency so queued messages drain steadily back to baseline.
- **Expected Impact:** `order_queue_depth` trends monotonically toward zero and `order_processed_total` catches up to `order_enqueued_total` without dropping messages.

## Rollback Procedure
1. If resuming or scaling consumers causes downstream latency spikes or database pool exhaustion, pause/throttle consumer concurrency back to the previous safe rate.
2. Record the rollback or interim mitigation in the incident timeline and escalate to the `order-processor` service owner.

## Independent Recovery Checks
- `recovery-verifier` (`VERIFY_RECOVERY_V2`) validates **3 consecutive 60-second Prometheus windows** confirming `order_queue_depth < 5` and `order_consumer_paused == 0`.
- Processed-order parity (`|processed - success| <= 1`) and healthy request throughput (`>= 20/min`) must hold across all 3 verification windows before `VERIFIED_RECOVERY`.

## Escalation Criteria
- Escalate to the `order-processor` owner if:
  - Queue depth continues climbing after consumer workers are unpaused and Ready,
  - Dead-letter or poison-pill messages block queue head-of-line processing, or
  - Downstream `NET-03` or `DB-01`/`DB-02` saturation prevents safe consumer drainage.
