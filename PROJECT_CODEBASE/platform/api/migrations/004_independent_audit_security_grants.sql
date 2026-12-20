-- Migration 004: Independent Audit Least-Privilege Security & Backup Grants (AUD-05, AUD-21, AUD-23)
-- Idempotent and strictly additive; preserves 66-table schema and verifier DB write separation.

-- AUD-23: ops_runtime must read service_heartbeats for /api/v1/platform/overview and /api/v1/platform/components
GRANT SELECT ON TABLE service_heartbeats TO ops_runtime;

-- AUD-21: ops_backup must read sequence states for non-superuser pg_dump
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO ops_backup;
ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT USAGE, SELECT ON SEQUENCES TO ops_backup;

-- Ensure ops_readonly (used by remediation-admission-webhook) can read permits, policies, and kill switches
GRANT SELECT ON TABLE authorization_reservations, policy_generations, system_controls, target_locks, action_contract_versions TO ops_readonly;

-- AUD-04: Read-only joins needed by least-privilege ops_executor & ops_broker for policy/kill-switch checks
GRANT SELECT ON TABLE incidents, system_controls TO ops_executor;
GRANT SELECT ON TABLE system_controls TO ops_broker;

-- AUD-14: Allow recommendations to link to real analysis_runs when present without fabricating fake A6_POLICY_TARGET rows
ALTER TABLE recommendations ALTER COLUMN analysis_id DROP NOT NULL;
