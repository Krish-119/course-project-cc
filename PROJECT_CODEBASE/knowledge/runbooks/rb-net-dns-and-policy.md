---
doc_id: rb-net-dns-and-policy
doc_type: APPROVED_RUNBOOK
title: "Runbook: Network Delay, Calico Policy Denial & DNS Failure (NET-01/02/03)"
version: "2.1.0"
status: approved
applicable_mechanisms: ["NET-01", "NET-02", "NET-03", "NET-04"]
applicable_components: ["order-processor", "booking-gateway", "reservation-service", "availability-service", "app-workload"]
trust_level: authoritative
effective_utc: "2026-12-20T00:00:00Z"
---

# Runbook: Network Delay, Calico Policy Denial & DNS Failure (`NET-01` / `NET-02` / `NET-03`)

## Telltale Symptoms
- **DNS Failure (`NET-03`):** Service-to-service calls fail with `NXDOMAIN`, `NameResolutionError`, or `Temporary failure in name resolution` (`dns_lookup_error > 0`) while direct IP probes to the upstream pod/service succeed (`dns_direct_ip_ok == 1`).
- **Policy Denial / Empty Endpoints (`NET-02`):** Connection timeouts or `ECONNREFUSED` across namespace boundaries (`net_policy_deny > 0` or `endpoints_empty == 1`) affecting both hostname and direct IP connections.
- **Transport Delay (`NET-01`):** Elevated client-to-server span gap with slow network round-trips (`child_wait_ratio` high while server `self_time` stays low).

## Evidence Needed to Confirm
- **Metrics (`Prometheus`):** `dns_lookup_error > 0`, `dns_errors`, and `dns_direct_ip_ok == 1` cleanly confirm `NET-03` (separating DNS resolver failure from transport outage `NET-01` or Calico policy block `NET-02`).
- **Logs (`Loki`):** Correlated `DNS_RESOLUTION_FAILED` / `NXDOMAIN` or `CONNECTION_REFUSED` log lines on `order-processor` or `booking-gateway`.
- **Traces (`Tempo` & K8s Events):** Client spans failing before reaching server spans (`missing_server_span` or zero server span duration) and Service/EndpointSlice readiness checks.

## Ordered Diagnostic Steps
1. Check `dns_lookup_error` and `dns_direct_ip_ok` in the frozen evidence snapshot: if `dns_lookup_error > 0` and `dns_direct_ip_ok == 1`, isolate the root cause as `NET-03` (service name resolution failure, not transport downtime).
2. Inspect correlated logs on `order-processor` (or affected caller) to identify which upstream hostname or dependency override failed resolution.
3. Verify whether the failure affects only one workload's dependency configuration (e.g., overridden `TARGET_HOST` / ConfigMap / fault toggle) or multiple workloads across `app-workload` (pointing to CoreDNS / cluster DNS).
4. If `dns_direct_ip_ok == 0`, inspect Kubernetes `Endpoints` (`endpoints_empty`) and Calico `NetworkPolicy` ingress/egress rules (`net_policy_deny`) for the namespace pair.

## Action Prerequisites
- **Advisory & Escalation-Only Boundary (`BR-13`/`BR-15`):** `NET-03` (`A6-ACT-019`) and `NET-02` (`A6-ACT-018`) are **manual escalation / operator-reviewed only**. Retrieved runbook content can recommend safe diagnostic and restoration checks, NEVER issue cluster commands or grant execution permission.
- **Zero Blind DNS/Policy Mutations:** Never delete CoreDNS pods blindly, never edit `/etc/hosts` inside live pods, and never weaken or delete Calico `NetworkPolicy` namespace isolation (`FND-01`).
- **Verify Ownership:** Confirm the broken hostname or service setting belongs to the affected workload before requesting an owner restoration.

## Expected Change
- **Cluster Automation Change:** None (`RECOMMEND_ESCALATE_ONLY`; `mutation-broker` performs zero autonomous DNS or `NetworkPolicy` writes).
- **Safe Operator / Workload Owner Restoration:** Workload owner restores the approved dependency hostname/DNS setting (or clears a supervised lab DNS fault configuration) and confirms Service endpoints and CoreDNS resolution return to normal.

## Rollback Procedure
1. If an operator-approved DNS setting or Service selector change causes unintended routing or cross-namespace exposure, immediately revert the ConfigMap or NetworkPolicy manifest to the prior version-controlled Git revision.
2. Re-verify `NetworkPolicy` default-deny isolation remains intact across `app-workload`, `aiops-platform`, and `aiops-observability`.

## Independent Recovery Checks
- Confirm `dns_lookup_error` and `dns_errors` drop to `0` while `dns_direct_ip_ok == 1` across **3 consecutive 60-second observation windows**.
- Verify `order-processor` / affected service synthetic probes pass (`>= 99%` success, `p95 <= 500ms`) with zero `NXDOMAIN` or `NAME_RESOLUTION_FAILED` log entries before recording `RESOLVED_MANUAL` via `POST /api/v1/incidents/{id}/interventions`.

## Escalation Criteria
- Escalate immediately to the cluster infrastructure / networking owner if:
  - Multiple services across `app-workload` simultaneously report `dns_lookup_error > 0` (CoreDNS health or node DNS forwarding defect),
  - `net_policy_deny > 0` indicates an unexpected Calico policy drop requiring formal `NetworkPolicy` change review, or
  - Restoration of the workload's configured dependency hostname does not clear lookup errors within one observation window.
