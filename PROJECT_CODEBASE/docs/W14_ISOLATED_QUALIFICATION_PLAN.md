# W14 Isolated Corrective-Action Qualification Plan

## Safety Posture
- **Operational remediation dispatch remains `DISABLED`** across all production/default runtime environments.
- Physical mutation qualification (`W14`) is authorized ONLY against a disposable isolated KIND cluster (`aiops-course-local`) with non-production test workloads (`app-workload`), explicit per-action dry-run validation passing beforehand, and zero bypasses of CEL / Webhook / RBAC / Pool Budget controls.

## Prerequisite Gates (Verified Before Enabling W14)
1. **Non-mutating contract safety (`validate_action_contract_non_mutating`):**
   - All 12 non-executable catalogue entries (`A6-NAT-001..003`, `A6-ACT-003`, `005..009`, `011`, `012`, `019`) unconditionally return blocked dispositions.
   - All 11 typed executable contracts (`A6-ACT-001`, `002`, `004`, `010`, `013`, `014`, `015`, `016`, `017`, `018`, `020`) pass exact `allowed_paths`, immutable image digest (`@sha256:`), HPA replica non-overlap (`no /spec/replicas`), multi-node guard (`A6-ACT-017`), and target mutex checks.
2. **Webhook TLS + Fail-Closed Admission:**
   - `remediation-admission-webhook` denies non-`aiops-broker-sa` principals, missing/expired/consumed permits, stale `policy_generation`, mismatched `semantic_diff_sha256`, and forbidden fields (`securityContext`, `serviceAccountName`, `volumes`, `replicas`).
3. **Database Least Privilege & Approval Integrity:**
   - `ops_worker` and `ops_executor` cannot mutate `approval_bindings`; superseded recommendations revoke stale approvals via DB trigger `fn_revoke_approvals_on_superseded_rec`.
   - `action_receipts`, `state_transitions`, `audit_events` remain append-only.
4. **Independent 3-Window Recovery Assurance (`recovery-verifier`):**
   - 3 disjoint comparable 60s windows, business integrity (`app_db` seat uniqueness / `order-processor` queue drain or DNS clear), mechanism clearance, relapse check, and honest attribution (`AIOPS_ACTION_CAUSALLY_SUPPORTED_IN_EXPERIMENT` vs `MANUAL_RECOVERY` vs `NATIVE_RECOVERY` vs `SPONTANEOUS_RECOVERY` vs `UNKNOWN_ATTRIBUTION`).

## Isolated W14 Execution Sequence (When Explicitly Authorized)
1. Create disposable cluster snapshot/restore checkpoint and verify global + app kill-switch roundtrip (`423`/`409` under block).
2. Execute single bounded typed patch (`A6-ACT-001` on `reservation-service` pool config or `A6-ACT-002` controlled rollout) through `recovery-executor` -> `mutation-broker` -> live `remediation-admission-webhook` -> K8s `app-workload`.
3. Exercise ambiguous-outcome reconciliation (`OUTCOME_UNKNOWN` transport interruption -> readback reconciliation without blind double-patch) and stale-`resourceVersion` `409` conflict handling.
4. Verify full 3-window `VERIFIED_RECOVERY` + compensating revert on synthetic injected regression, then reset `operational_dispatch = DISABLED` before cluster handoff.
