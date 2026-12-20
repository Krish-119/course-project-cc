-- Post-Audit Security, Cluster Metadata, Pool Budget & Provenance Migration (A06, A07, A08, A13, BR-22, BR-23)

-- 1. Cluster metadata & peak connection budget columns on services (A07, A08)
ALTER TABLE services ADD COLUMN IF NOT EXISTS current_resource_version VARCHAR(64);
ALTER TABLE services ADD COLUMN IF NOT EXISTS hpa_max_replicas INT;
ALTER TABLE services ADD COLUMN IF NOT EXISTS max_surge INT NOT NULL DEFAULT 1;
ALTER TABLE services ADD COLUMN IF NOT EXISTS uses_app_db BOOLEAN NOT NULL DEFAULT FALSE;

UPDATE services
SET uses_app_db = TRUE
WHERE logical_name IN ('reservation-service', 'availability-service');

-- Remove synthetic non-cluster placeholder UIDs so missing K8s metadata fails closed (A07)
UPDATE services
SET k8s_uid = NULL
WHERE k8s_uid LIKE 'local-uid-%';

-- 2. Model & embedding provenance metadata (A13, BR-23)
ALTER TABLE knowledge_chunks
    ADD COLUMN IF NOT EXISTS embedding_backend VARCHAR(64) NOT NULL DEFAULT 'bge-small-en-v1.5';

ALTER TABLE analysis_runs
    ADD COLUMN IF NOT EXISTS if_backend VARCHAR(32);

ALTER TABLE analysis_runs
    ADD COLUMN IF NOT EXISTS embedding_backend VARCHAR(64);

CREATE OR REPLACE FUNCTION fn_guard_analysis_runs_immutable()
RETURNS TRIGGER AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN
        RAISE EXCEPTION 'BR-11 violation: analysis_runs rows are immutable and cannot be deleted';
    END IF;
    IF OLD.decision IS DISTINCT FROM NEW.decision
       OR OLD.affected_component IS DISTINCT FROM NEW.affected_component
       OR OLD.originating_component IS DISTINCT FROM NEW.originating_component
       OR OLD.failure_mechanism IS DISTINCT FROM NEW.failure_mechanism
       OR OLD.probable_cause IS DISTINCT FROM NEW.probable_cause
       OR OLD.context_digest IS DISTINCT FROM NEW.context_digest
       OR OLD.model_version_id IS DISTINCT FROM NEW.model_version_id
       OR OLD.coverage_summary IS DISTINCT FROM NEW.coverage_summary
       OR OLD.contradictions_json IS DISTINCT FROM NEW.contradictions_json
       OR OLD.if_backend IS DISTINCT FROM NEW.if_backend
       OR OLD.embedding_backend IS DISTINCT FROM NEW.embedding_backend
    THEN
        RAISE EXCEPTION 'BR-11 violation: analysis_runs diagnostic fields are immutable once persisted';
    END IF;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

-- 3. Least-privilege non-superuser, non-owner runtime roles (A06, BR-22)
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'ops_runtime') THEN
        CREATE ROLE ops_runtime LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS
            PASSWORD 'dev_ops_runtime_change_me';
    ELSE
        ALTER ROLE ops_runtime WITH LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
    END IF;

    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'ops_verifier') THEN
        CREATE ROLE ops_verifier LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS
            PASSWORD 'dev_ops_verifier_change_me';
    ELSE
        ALTER ROLE ops_verifier WITH LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
    END IF;

    EXECUTE format('GRANT CONNECT ON DATABASE %I TO ops_runtime, ops_verifier', current_database());
END $$;

-- 4. Strip default PUBLIC / runtime privileges & schema CREATE authority
REVOKE ALL ON ALL TABLES IN SCHEMA public FROM PUBLIC, ops_runtime, ops_verifier;
REVOKE ALL ON ALL SEQUENCES IN SCHEMA public FROM PUBLIC, ops_runtime, ops_verifier;
REVOKE CREATE ON SCHEMA public FROM PUBLIC, ops_runtime, ops_verifier;
GRANT USAGE ON SCHEMA public TO ops_runtime, ops_verifier;

-- 5. Immutable append-only tables: SELECT, INSERT ONLY (zero UPDATE, zero DELETE, zero TRUNCATE)
GRANT SELECT, INSERT ON TABLE
    audit_events,
    analysis_runs,
    candidate_rankings,
    evidence_items,
    agent_investigations,
    action_verifications
TO ops_runtime;

-- 6. Migration ledger (SELECT only) & mutable operational tables (SELECT, INSERT, UPDATE only — zero DELETE)
DO $$
DECLARE
    tbl TEXT;
BEGIN
    IF to_regclass('public.schema_migrations') IS NOT NULL THEN
        EXECUTE 'GRANT SELECT ON TABLE public.schema_migrations TO ops_runtime';
    END IF;

    FOREACH tbl IN ARRAY ARRAY[
        'users',
        'system_controls',
        'monitored_apps',
        'applications',
        'services',
        'service_revisions',
        'pool_profiles',
        'topology_edges',
        'remediation_policies',
        'incidents',
        'analysis_jobs',
        'model_versions',
        'evaluation_runs',
        'remediation_actions',
        'knowledge_documents',
        'knowledge_chunks',
        'service_heartbeats',
        'api_idempotency_keys'
    ]
    LOOP
        IF to_regclass('public.' || tbl) IS NOT NULL THEN
            EXECUTE format('GRANT SELECT, INSERT, UPDATE ON TABLE public.%I TO ops_runtime', tbl);
        END IF;
    END LOOP;
END $$;

GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO ops_runtime;

-- 7. Scoped verifier DB privileges (poll/lease OBSERVED actions only; receipts go via HMAC API)
GRANT SELECT, UPDATE ON TABLE remediation_actions TO ops_verifier;
GRANT SELECT ON TABLE action_verifications TO ops_verifier;
