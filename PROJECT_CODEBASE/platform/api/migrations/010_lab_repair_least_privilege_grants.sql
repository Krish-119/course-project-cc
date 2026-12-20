-- Migration 010: R4 Isolated Lab Repair Target Metadata & Least-Privilege Grants (FND-06)
-- Strictly additive & idempotent; preserves 66-table schema and FND-06 write isolation.

-- 1. Add explicit Kubernetes target identity fields on authorization_reservations
--    so remediation-admission-webhook validates namespace, name, resource, and subresource.
ALTER TABLE authorization_reservations
    ADD COLUMN IF NOT EXISTS target_namespace VARCHAR(64),
    ADD COLUMN IF NOT EXISTS target_name VARCHAR(128),
    ADD COLUMN IF NOT EXISTS target_resource VARCHAR(64),
    ADD COLUMN IF NOT EXISTS target_subresource VARCHAR(64);

-- 2. Ensure seat-reservation HPA/surge metadata and reservation-pool-good-v1 profile are cleanly seeded
UPDATE services
SET hpa_max_replicas = 1,
    max_surge = COALESCE(NULLIF(max_surge, 0), 1),
    uses_app_db = TRUE
WHERE app_id = 'seat-reservation'
  AND logical_name IN ('reservation-service', 'availability-service')
  AND hpa_max_replicas IS NULL;

UPDATE services
SET hpa_max_replicas = 3,
    max_surge = COALESCE(NULLIF(max_surge, 0), 1)
WHERE app_id = 'seat-reservation'
  AND logical_name = 'booking-gateway'
  AND hpa_max_replicas IS NULL;

INSERT INTO pool_profiles (
    profile_id, service_id, configmap_name, pool_size, max_overflow, pool_timeout_s, is_approved
)
SELECT 'reservation-pool-good-v1', s.service_id, 'reservation-pool-good', 10, 5, 5.00, TRUE
FROM services s
WHERE s.app_id = 'seat-reservation'
  AND s.namespace = 'app-workload'
  AND s.logical_name = 'reservation-service'
ON CONFLICT (profile_id) DO NOTHING;

-- 3. Strictly least-privilege DB grants preserving FND-06 boundaries:
-- ops_worker: read pool_profiles/service_revisions & insert PROPOSED remediation_actions ONLY (no UPDATE/DELETE, no approvals/permits/receipts/verifications)
GRANT SELECT ON TABLE pool_profiles, service_revisions TO ops_worker;
GRANT SELECT, INSERT ON TABLE remediation_actions TO ops_worker;

-- ops_executor: read-only policy/service/pool/analysis/entity_versions metadata for preflight & permit minting (zero receipt/verification writes)
GRANT SELECT ON TABLE
    remediation_policies,
    services,
    pool_profiles,
    topology_edges,
    analysis_runs,
    analysis_jobs,
    entity_versions
TO ops_executor;
GRANT UPDATE (status, state_version) ON TABLE incidents TO ops_executor;

-- ops_broker: read pool_profiles/services and transition executed actions to OBSERVED + incidents to VERIFYING (never RESOLVED_VERIFIED)
GRANT SELECT ON TABLE pool_profiles, services TO ops_broker;
GRANT SELECT, UPDATE (state, k8s_receipt_json, lease_until_utc, updated_at_utc) ON TABLE remediation_actions TO ops_broker;
GRANT SELECT, UPDATE (status, state_version) ON TABLE incidents TO ops_broker;

-- ops_verifier: column-scoped incident closure after independent 3-window verification passes for manual interventions
GRANT UPDATE (status, v2_state, resolved_at_utc, state_version) ON TABLE incidents TO ops_verifier;
