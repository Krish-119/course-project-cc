-- Migration 005: Carbon Deep Review Remediation Contracts (C01..C07, UI-01..04)
-- Strictly additive/altering on existing 66 public base tables; preserves least-privilege separation.

-- C04: Allow explicit IN_FLIGHT claim ownership and AMBIGUOUS/OUTCOME_UNKNOWN delivery tracking
ALTER TABLE notification_deliveries DROP CONSTRAINT IF EXISTS notification_deliveries_status_check;
ALTER TABLE notification_deliveries
    ADD CONSTRAINT notification_deliveries_status_check
    CHECK (status IN ('QUEUED', 'IN_FLIGHT', 'SENT', 'RETRY_PENDING', 'OUTCOME_UNKNOWN', 'FAILED', 'DEAD_LETTER'));

-- UI-01: Track explicit service observation state instead of assuming synthetic READY defaults
ALTER TABLE services
    ADD COLUMN IF NOT EXISTS observation_state VARCHAR(24) NOT NULL DEFAULT 'UNOBSERVED';
DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint WHERE conname = 'services_observation_state_check'
    ) THEN
        ALTER TABLE services
            ADD CONSTRAINT services_observation_state_check
            CHECK (observation_state IN ('UNOBSERVED', 'OBSERVED', 'STALE', 'UNAVAILABLE'));
    END IF;
END $$;

-- C05 / C07: Persist immutable serialized EvidenceSnapshotV2 items for offline replay without S3 dependency
ALTER TABLE evidence_snapshots
    ADD COLUMN IF NOT EXISTS evidence_items_json JSONB NOT NULL DEFAULT '[]'::jsonb;

-- UI-04: Support immediate token session invalidation upon ADMIN role/activation update
ALTER TABLE users
    ADD COLUMN IF NOT EXISTS tokens_valid_after_utc TIMESTAMPTZ;

-- C01: Allow independent ops_verifier to read registered app topology/probe metadata & approval bindings (read-only)
GRANT SELECT ON TABLE monitored_apps, applications, services, telemetry_sources, recommendations, approval_bindings TO ops_verifier;

-- C05: Allow intelligence-worker (ops_worker) to discover registered apps/topology and update observed service freshness
GRANT SELECT, UPDATE ON TABLE services TO ops_worker;
GRANT SELECT ON TABLE monitored_apps, topology_edges TO ops_worker;
