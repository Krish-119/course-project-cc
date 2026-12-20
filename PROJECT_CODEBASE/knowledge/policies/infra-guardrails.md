---
doc_id: policy-infra-guardrails
doc_type: INFRA_POLICY_DOC
title: "Infrastructure Guardrails, Topology & Remediation Safety Policy"
version: "1.0.0"
status: approved
applicable_mechanisms: ["M1_CLIENT_POOL_EXHAUSTION", "M2_RELEASE_REGRESSION", "M3_TRANSIENT_RESOURCE_STALL", "M4_DB_LOCK_CONTENTION", "M5_AMBIGUOUS_DEPENDENCY_PATH", "DB-01", "DB-02", "TRF-03", "NET-03", "K8S-06", "RES-02"]
applicable_components: ["booking-gateway", "availability-service", "reservation-service", "order-processor", "app-postgres"]
trust_level: authoritative
effective_utc: "2026-12-10T00:00:00Z"
---

# Infrastructure Guardrails, Topology & Remediation Safety Policy

## Monitored Workload Topology (`app-workload`)
- `booking-gateway` (HTTP ingress, HPA `1..3` replicas) calls `availability-service` (HTTP, read-only DB client) and `reservation-service` (HTTP, read-write atomic transactional DB client).
- Both `availability-service` and `reservation-service` connect to `app-postgres` (`app_db`).
- Business integrity invariant (`BR-24`): `reservations` enforces `UNIQUE(event_id, seat_id)` and `UNIQUE(operation_key)` in a single transaction; `vw_seat_integrity` must report `duplicate_seat_count == 0` and `orphan_reserved_seats == 0`.

## Strict Control-Plane Separation & Least Privilege
- Neither `intelligence-worker` nor the optional local Ollama investigation agent (`qwen2.5:3b-instruct`) holds Kubernetes write RBAC, `app_db` write privileges, or shell execution tools.
- Only `recovery-executor` (`aiops-executor-sa`) may issue scoped Strategic Merge Patches against `reservation-service` or `availability-service` in `app-workload`.
- Kubernetes 1.30+ native `ValidatingAdmissionPolicy` (CEL) blocks replica edits, `securityContext` modifications, untrusted image registries, `serviceAccountName` changes, and cross-namespace writes.

## Policy Precedence & Governance Rules
- Document precedence in Hybrid RAG conflict resolution is strictly deterministic: `INFRA_POLICY_DOC > APPROVED_RUNBOOK > MECHANISM_CATALOGUE > VERIFIED_INCIDENT_SUMMARY`.
- Emergency Kill Switch (`BR-18`): `OPERATOR` or `ADMIN` can pause all automation immediately; only `ADMIN` can resume.
- Policy Expiry (`BR-17`): Expired `AUTO_POLICY` automatically downgrades to `RECOMMEND` mode.
- Uncalibrated Ranking Scores: All mechanism scores are explicitly labeled as uncalibrated `ranking_score` (`0.00-1.00`), never calibrated probability.
