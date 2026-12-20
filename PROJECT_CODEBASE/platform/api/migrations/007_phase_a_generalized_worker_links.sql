-- Migration 007: Phase A Generalized Worker Evidence-Linked Recommendations, Observe-Only Policy Decisions & Grants
-- Strictly additive & idempotent; preserves 66-table schema and FND-06 least-privilege separation.

-- 1. Allow generalized durable_jobs runs in analysis_runs alongside legacy analysis_jobs
ALTER TABLE analysis_runs
    ALTER COLUMN job_id DROP NOT NULL;

ALTER TABLE analysis_runs
    ADD COLUMN IF NOT EXISTS durable_job_id UUID REFERENCES durable_jobs(job_id);

CREATE UNIQUE INDEX IF NOT EXISTS uq_analysis_runs_durable_job_id
    ON analysis_runs (durable_job_id)
    WHERE durable_job_id IS NOT NULL;

DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint WHERE conname = 'chk_analysis_runs_job_ref'
    ) THEN
        ALTER TABLE analysis_runs
            ADD CONSTRAINT chk_analysis_runs_job_ref
            CHECK (job_id IS NOT NULL OR durable_job_id IS NOT NULL);
    END IF;
END $$;

-- 2. Link recommendations directly to immutable evidence_snapshots and supporting evidence IDs
ALTER TABLE recommendations
    ADD COLUMN IF NOT EXISTS evidence_snapshot_id VARCHAR(128) REFERENCES evidence_snapshots(snapshot_id),
    ADD COLUMN IF NOT EXISTS supporting_evidence_ids TEXT[] NOT NULL DEFAULT '{}';

-- 3. Allow policy_decisions to persist deterministic OBSERVE_ONLY and RECOMMENDED decisions from policy_v2
ALTER TABLE policy_decisions DROP CONSTRAINT IF EXISTS policy_decisions_decision_check;
ALTER TABLE policy_decisions
    ADD CONSTRAINT policy_decisions_decision_check
    CHECK (decision IN ('ELIGIBLE', 'BLOCKED', 'ESCALATED', 'OBSERVE_ONLY', 'RECOMMENDED'));

-- 4. Seed generalized model version identifiers so analysis_runs FK succeeds under least-privilege ops_worker
INSERT INTO model_versions (
    model_version_id, algorithm, feature_schema, training_manifest_uri,
    artifact_uri, artifact_sha256, hyperparams_json, val_metrics_json, is_active
)
VALUES
    (
        'generalized_rules_v2',
        'generalized_subcase_engine_v2',
        'generalized_v2',
        'local://manifests/generalized_rules_v2.json',
        'builtin://generalized_engine_v2',
        repeat('0', 64),
        '{"min_score_floor": 0.55, "tie_margin": 0.08}'::jsonb,
        '{"status": "deterministic_rules"}'::jsonb,
        TRUE
    ),
    (
        'generalized_ml_v2_20261213',
        'hybrid_l2_logreg_histgbdt_if',
        'generalized_v2',
        'local://platform/ranking/artifacts/generalized_v2/metadata.json',
        'local://platform/ranking/artifacts/generalized_v2/model.joblib',
        'c2876356efc9e121a5d137ed460d983b752b66aa5b49de6da0fe101bcd2ab124',
        '{"n_features": 97}'::jsonb,
        '{"source": "w7_benchmark_results.json"}'::jsonb,
        TRUE
    )
ON CONFLICT (model_version_id) DO NOTHING;

-- 5. Minimal least-privilege grants for ops_worker to persist evidence-linked recommendations & observe-only policy_decisions
GRANT SELECT ON TABLE action_contract_versions, system_controls, remediation_policies TO ops_worker;
GRANT SELECT, INSERT ON TABLE policy_decisions TO ops_worker;
GRANT INSERT ON TABLE model_versions TO ops_worker;
