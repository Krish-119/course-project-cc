-- Generalized Platform Contracts & Stage 5/6/9 Security Separation (W3, W2, S8-02..S8-10, FND-06)
-- Purely additive forward migration: preserves 001/002 tables, existing data, and existing tests.

-- 1. Shared immutable append-only trigger for new ledger tables
CREATE OR REPLACE FUNCTION fn_guard_immutable_ledger()
RETURNS TRIGGER AS $$
BEGIN
    RAISE EXCEPTION 'Stage 9 immutability violation: table % is append-only (% prohibited)', TG_TABLE_NAME, TG_OP;
END;
$$ LANGUAGE plpgsql;

-- 2. Tenants, Clusters, Applications, Scopes & UID-Bound Kubernetes Inventory (Stage 5 pp8-9)
CREATE TABLE IF NOT EXISTS tenants (
    tenant_id      VARCHAR(64)  PRIMARY KEY,
    slug           VARCHAR(64)  NOT NULL UNIQUE,
    status         VARCHAR(24)  NOT NULL DEFAULT 'ACTIVE' CHECK (status IN ('ACTIVE', 'SUSPENDED', 'ARCHIVED')),
    version        INT          NOT NULL DEFAULT 1,
    created_at_utc TIMESTAMPTZ  NOT NULL DEFAULT NOW()
);
INSERT INTO tenants (tenant_id, slug, status)
VALUES ('tenant-default', 'default', 'ACTIVE')
ON CONFLICT (tenant_id) DO NOTHING;

CREATE TABLE IF NOT EXISTS clusters (
    cluster_id               VARCHAR(64)  PRIMARY KEY,
    tenant_id                VARCHAR(64)  NOT NULL REFERENCES tenants(tenant_id),
    fingerprint              VARCHAR(128) NOT NULL UNIQUE,
    api_server_identity_hash CHAR(64)     NOT NULL,
    environment              VARCHAR(24)  NOT NULL CHECK (environment IN ('LOCAL_KIND', 'STAGING', 'TEST_ONLY', 'PRODUCTION')),
    capability_state         VARCHAR(24)  NOT NULL DEFAULT 'PARTIAL'
                             CHECK (capability_state IN ('UNTESTED', 'PARTIAL', 'VERIFIED-IN-TEST', 'VERIFIED-PORTABLE')),
    credential_ref           VARCHAR(128) NOT NULL,
    k8s_version              VARCHAR(32)  NOT NULL,
    cni_version              VARCHAR(32)  NOT NULL DEFAULT 'unknown',
    profile_name             VARCHAR(64)  NOT NULL DEFAULT 'primary-kind-local',
    status                   VARCHAR(24)  NOT NULL DEFAULT 'AVAILABLE'
                             CHECK (status IN ('AVAILABLE', 'PARTIAL', 'STALE', 'UNAVAILABLE', 'UNSUPPORTED')),
    row_version              INT          NOT NULL DEFAULT 1,
    created_at_utc           TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    updated_at_utc           TIMESTAMPTZ  NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS cluster_namespaces (
    cluster_id VARCHAR(64) NOT NULL REFERENCES clusters(cluster_id),
    namespace  VARCHAR(64) NOT NULL,
    ownership  VARCHAR(64) NOT NULL DEFAULT 'workload',
    allowlisted BOOLEAN    NOT NULL DEFAULT TRUE,
    created_at_utc TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (cluster_id, namespace)
);

CREATE TABLE IF NOT EXISTS applications (
    application_id   VARCHAR(64) PRIMARY KEY,
    tenant_id        VARCHAR(64) NOT NULL REFERENCES tenants(tenant_id),
    owner            VARCHAR(64) NOT NULL,
    criticality      VARCHAR(16) NOT NULL DEFAULT 'HIGH' CHECK (criticality IN ('LOW', 'MEDIUM', 'HIGH', 'CRITICAL')),
    onboarding_state VARCHAR(24) NOT NULL DEFAULT 'REGISTERED'
                     CHECK (onboarding_state IN ('REGISTERED', 'OBSERVABLE', 'DIAGNOSABLE', 'REMEDIABLE', 'UNSUPPORTED')),
    capability_level VARCHAR(8)  NOT NULL DEFAULT 'L0' CHECK (capability_level IN ('L0', 'L1', 'L2', 'L3', 'L4', 'L5')),
    capability_status VARCHAR(24) NOT NULL DEFAULT 'UNTESTED'
                      CHECK (capability_status IN ('UNTESTED', 'PARTIAL', 'VERIFIED-IN-TEST', 'VERIFIED-PORTABLE')),
    adapter_type     VARCHAR(64) NOT NULL DEFAULT 'kubernetes-http',
    version          INT         NOT NULL DEFAULT 1,
    created_at_utc   TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at_utc   TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS application_scopes (
    scope_id       UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    application_id VARCHAR(64) NOT NULL REFERENCES applications(application_id),
    cluster_id     VARCHAR(64) NOT NULL REFERENCES clusters(cluster_id),
    namespace      VARCHAR(64) NOT NULL,
    status         VARCHAR(16) NOT NULL DEFAULT 'ACTIVE' CHECK (status IN ('ACTIVE', 'DISABLED', 'UNSUPPORTED')),
    created_at_utc TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT uq_app_cluster_ns UNIQUE (application_id, cluster_id, namespace)
);

CREATE TABLE IF NOT EXISTS entities (
    entity_id      UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id      VARCHAR(64) NOT NULL REFERENCES tenants(tenant_id),
    cluster_id     VARCHAR(64) NOT NULL REFERENCES clusters(cluster_id),
    namespace      VARCHAR(64),
    api_group      VARCHAR(64) NOT NULL DEFAULT '',
    kind           VARCHAR(64) NOT NULL,
    kubernetes_uid VARCHAR(64) NOT NULL,
    name           VARCHAR(128) NOT NULL,
    controller_uid VARCHAR(64),
    node_name      VARCHAR(128),
    first_seen_utc TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_seen_utc  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT uq_cluster_k8s_uid UNIQUE (cluster_id, kubernetes_uid)
);

CREATE TABLE IF NOT EXISTS entity_versions (
    version_id        UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    entity_id         UUID        NOT NULL REFERENCES entities(entity_id) ON DELETE CASCADE,
    resource_version  VARCHAR(64) NOT NULL,
    observed_at_utc   TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    redacted_spec_json JSONB      NOT NULL DEFAULT '{}',
    spec_sha256       CHAR(64)    NOT NULL,
    artifact_uri      TEXT
);

CREATE TABLE IF NOT EXISTS sli_definitions (
    sli_id           UUID         PRIMARY KEY DEFAULT gen_random_uuid(),
    application_id   VARCHAR(64)  NOT NULL REFERENCES applications(application_id),
    operation_name   VARCHAR(128) NOT NULL,
    sli_type         VARCHAR(32)  NOT NULL CHECK (sli_type IN ('AVAILABILITY', 'LATENCY_P95', 'THROUGHPUT', 'SATURATION', 'PROBE')),
    query_ref        TEXT         NOT NULL,
    denominator_ref  TEXT         NOT NULL,
    target_threshold NUMERIC(12,4) NOT NULL,
    contract_version VARCHAR(32)  NOT NULL DEFAULT 'v2.0',
    enabled          BOOLEAN      NOT NULL DEFAULT TRUE
);

CREATE TABLE IF NOT EXISTS workload_contracts (
    contract_id             UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    application_id          VARCHAR(64) NOT NULL REFERENCES applications(application_id),
    metric_definitions_json JSONB       NOT NULL DEFAULT '{}',
    expected_state_json     JSONB       NOT NULL DEFAULT '{}',
    version                 VARCHAR(32) NOT NULL DEFAULT 'v2.0',
    created_at_utc          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT uq_workload_contract_ver UNIQUE (application_id, version)
);

CREATE TABLE IF NOT EXISTS telemetry_sources (
    source_id             VARCHAR(64)  PRIMARY KEY,
    cluster_id            VARCHAR(64)  NOT NULL REFERENCES clusters(cluster_id),
    source_type           VARCHAR(32)  NOT NULL CHECK (source_type IN ('prometheus', 'loki', 'tempo', 'kubernetes', 'probe', 'db_stat')),
    instance_ref          VARCHAR(128) NOT NULL,
    endpoint_ref          TEXT         NOT NULL,
    owner_metric_families TEXT[]       NOT NULL DEFAULT '{}',
    availability          VARCHAR(16)  NOT NULL DEFAULT 'UNAVAILABLE'
                          CHECK (availability IN ('AVAILABLE', 'PARTIAL', 'STALE', 'UNAVAILABLE', 'UNSUPPORTED')),
    freshness_lag_ms      INT,
    last_checked_utc      TIMESTAMPTZ
);

CREATE TABLE IF NOT EXISTS source_capabilities (
    source_id             VARCHAR(64) NOT NULL REFERENCES telemetry_sources(source_id) ON DELETE CASCADE,
    catalogue_id          VARCHAR(16) NOT NULL,
    submechanism          VARCHAR(96) NOT NULL,
    supported             BOOLEAN     NOT NULL DEFAULT FALSE,
    missing_signal_reason TEXT,
    PRIMARY KEY (source_id, catalogue_id, submechanism)
);

CREATE TABLE IF NOT EXISTS metric_family_ownership (
    ownership_id  UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    cluster_id    VARCHAR(64) NOT NULL REFERENCES clusters(cluster_id),
    metric_family VARCHAR(64) NOT NULL,
    target_scope  VARCHAR(64) NOT NULL DEFAULT '*',
    owner_role    VARCHAR(32) NOT NULL DEFAULT 'PRIMARY' CHECK (owner_role IN ('PRIMARY', 'SECONDARY')),
    source_id     VARCHAR(64) NOT NULL REFERENCES telemetry_sources(source_id),
    is_primary    BOOLEAN     NOT NULL DEFAULT TRUE
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_primary_metric_owner
    ON metric_family_ownership (cluster_id, metric_family, target_scope)
    WHERE is_primary = TRUE;

-- 3. Generalized Incidents, Snapshots, Hypotheses, Transitions & Registries
ALTER TABLE incidents
    ADD COLUMN IF NOT EXISTS tenant_id VARCHAR(64) NOT NULL DEFAULT 'tenant-default',
    ADD COLUMN IF NOT EXISTS v2_state VARCHAR(28) NOT NULL DEFAULT 'DETECTED'
        CHECK (v2_state IN ('DETECTED', 'INVESTIGATING', 'CAUSE_PROBABLE', 'CAUSE_UNKNOWN', 'MITIGATION_PENDING', 'MONITORING_RECOVERY', 'RECOVERED', 'REOPENED', 'CLOSED')),
    ADD COLUMN IF NOT EXISTS closure_reason TEXT;

CREATE TABLE IF NOT EXISTS incident_entities (
    incident_id UUID        NOT NULL REFERENCES incidents(incident_id) ON DELETE CASCADE,
    entity_id   UUID        NOT NULL REFERENCES entities(entity_id) ON DELETE CASCADE,
    role        VARCHAR(32) NOT NULL CHECK (role IN ('ORIGIN', 'AFFECTED', 'SYMPTOM', 'SHARED_DEPENDENCY', 'NODE')),
    impact      VARCHAR(32) NOT NULL DEFAULT 'DEGRADED',
    PRIMARY KEY (incident_id, entity_id)
);

CREATE TABLE IF NOT EXISTS incident_links (
    link_id            UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    source_incident_id UUID        NOT NULL REFERENCES incidents(incident_id),
    target_incident_id UUID        NOT NULL REFERENCES incidents(incident_id),
    link_type          VARCHAR(24) NOT NULL CHECK (link_type IN ('RECURRENCE', 'DUPLICATE', 'PARENT_CHILD', 'CASCADE')),
    created_at_utc     TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT uq_incident_link UNIQUE (source_incident_id, target_incident_id, link_type)
);

CREATE TABLE IF NOT EXISTS incident_timeline (
    event_id        UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    incident_id     UUID        NOT NULL REFERENCES incidents(incident_id),
    event_type      VARCHAR(64) NOT NULL,
    actor_identity  VARCHAR(128) NOT NULL,
    occurred_at_utc TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    payload_json    JSONB       NOT NULL DEFAULT '{}',
    schema_version  VARCHAR(16) NOT NULL DEFAULT 'v2.0'
);
DROP TRIGGER IF EXISTS trg_incident_timeline_immutable ON incident_timeline;
CREATE TRIGGER trg_incident_timeline_immutable
    BEFORE UPDATE OR DELETE ON incident_timeline
    FOR EACH ROW EXECUTE FUNCTION fn_guard_immutable_ledger();

CREATE TABLE IF NOT EXISTS state_transitions (
    transition_id        UUID         PRIMARY KEY DEFAULT gen_random_uuid(),
    aggregate            VARCHAR(32)  NOT NULL,
    aggregate_id         VARCHAR(128) NOT NULL,
    previous_state       VARCHAR(64)  NOT NULL,
    next_state           VARCHAR(64)  NOT NULL,
    event                VARCHAR(64)  NOT NULL,
    actor_identity       VARCHAR(128) NOT NULL,
    guard_name           VARCHAR(96)  NOT NULL,
    guard_decision       BOOLEAN      NOT NULL,
    transaction_owner    VARCHAR(32)  NOT NULL,
    policy_version       INT,
    permit_id            UUID,
    evidence_snapshot_id VARCHAR(128),
    occurred_at_utc      TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    metadata_json        JSONB        NOT NULL DEFAULT '{}'
);
CREATE INDEX IF NOT EXISTS idx_state_transitions_agg ON state_transitions (aggregate, aggregate_id, occurred_at_utc DESC);
DROP TRIGGER IF EXISTS trg_state_transitions_immutable ON state_transitions;
CREATE TRIGGER trg_state_transitions_immutable
    BEFORE UPDATE OR DELETE ON state_transitions
    FOR EACH ROW EXECUTE FUNCTION fn_guard_immutable_ledger();

CREATE TABLE IF NOT EXISTS evidence_snapshots (
    snapshot_id            VARCHAR(128) PRIMARY KEY,
    incident_id            UUID         NOT NULL REFERENCES incidents(incident_id),
    analysis_cutoff_utc    TIMESTAMPTZ  NOT NULL,
    window_start_utc       TIMESTAMPTZ  NOT NULL,
    window_end_utc         TIMESTAMPTZ  NOT NULL,
    manifest_uri           TEXT,
    manifest_sha256        CHAR(64)     NOT NULL,
    replay_class           VARCHAR(32)  NOT NULL
                           CHECK (replay_class IN ('REFERENCE_ONLY', 'EVIDENCE_REPLAYABLE', 'FEATURE_REPLAYABLE', 'INFERENCE_REPLAYABLE', 'BIT_IDENTICAL_NOT_GUARANTEED')),
    materialization_status VARCHAR(24)  NOT NULL
                           CHECK (materialization_status IN ('PENDING', 'COMPLETE', 'DEGRADED_LOCAL_ONLY', 'FAILED')),
    source_health_json     JSONB        NOT NULL,
    redaction_version      VARCHAR(32)  NOT NULL DEFAULT 'redaction-v2',
    clock_skew_ms          INT          NOT NULL DEFAULT 0 CHECK (clock_skew_ms >= 0),
    created_at_utc         TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    CONSTRAINT chk_snapshot_cutoff CHECK (window_end_utc <= analysis_cutoff_utc)
);

CREATE TABLE IF NOT EXISTS evidence_conflicts (
    conflict_id  VARCHAR(128) PRIMARY KEY,
    snapshot_id  VARCHAR(128) NOT NULL REFERENCES evidence_snapshots(snapshot_id) ON DELETE CASCADE,
    evidence_ids TEXT[]       NOT NULL,
    explanation  TEXT         NOT NULL,
    severity     VARCHAR(16)  NOT NULL DEFAULT 'MEDIUM'
);

CREATE TABLE IF NOT EXISTS feature_artifacts (
    artifact_id       UUID         PRIMARY KEY DEFAULT gen_random_uuid(),
    snapshot_id       VARCHAR(128) NOT NULL REFERENCES evidence_snapshots(snapshot_id) ON DELETE CASCADE,
    feature_schema    VARCHAR(32)  NOT NULL,
    generator_version VARCHAR(32)  NOT NULL,
    artifact_uri      TEXT         NOT NULL,
    artifact_sha256   CHAR(64)     NOT NULL,
    created_at_utc    TIMESTAMPTZ  NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS graph_artifacts (
    artifact_id     UUID         PRIMARY KEY DEFAULT gen_random_uuid(),
    snapshot_id     VARCHAR(128) NOT NULL REFERENCES evidence_snapshots(snapshot_id) ON DELETE CASCADE,
    graph_schema    VARCHAR(32)  NOT NULL,
    builder_version VARCHAR(32)  NOT NULL,
    artifact_uri    TEXT         NOT NULL,
    artifact_sha256 CHAR(64)     NOT NULL,
    created_at_utc  TIMESTAMPTZ  NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS mechanism_registry (
    catalogue_id          VARCHAR(16) PRIMARY KEY,
    taxonomy              VARCHAR(32) NOT NULL,
    default_authorities   TEXT[]      NOT NULL,
    summary               TEXT        NOT NULL,
    required_evidence_json JSONB      NOT NULL DEFAULT '[]',
    qualification_status  VARCHAR(64) NOT NULL DEFAULT 'PENDING independent evidence'
);

CREATE TABLE IF NOT EXISTS capability_registry (
    capability_key      VARCHAR(96) PRIMARY KEY,
    priority            VARCHAR(8)  NOT NULL DEFAULT 'P0',
    capability_level    VARCHAR(8)  NOT NULL CHECK (capability_level IN ('L0', 'L1', 'L2', 'L3', 'L4', 'L5')),
    prerequisite_status VARCHAR(24) NOT NULL CHECK (prerequisite_status IN ('MET', 'PARTIAL', 'MISSING')),
    action_authority    VARCHAR(16) NOT NULL CHECK (action_authority IN ('NATIVE', 'OBSERVE', 'BOUNDED', 'APPROVAL', 'ESCALATE')),
    evaluation_status   VARCHAR(24) NOT NULL DEFAULT 'UNTESTED'
                        CHECK (evaluation_status IN ('UNTESTED', 'PARTIAL', 'VERIFIED-IN-TEST', 'VERIFIED-PORTABLE')),
    updated_at_utc      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS hypotheses (
    hypothesis_id           UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    analysis_id             UUID        NOT NULL REFERENCES analysis_runs(analysis_id) ON DELETE CASCADE,
    entity_id               UUID        REFERENCES entities(entity_id),
    entity_name             VARCHAR(128) NOT NULL,
    catalogue_id            VARCHAR(16) NOT NULL REFERENCES mechanism_registry(catalogue_id),
    submechanism            VARCHAR(96) NOT NULL,
    rank                    INT         NOT NULL CHECK (rank >= 1),
    ranking_score           NUMERIC(6,4) NOT NULL CHECK (ranking_score >= 0 AND ranking_score <= 1),
    calibrated_probability  NUMERIC(6,4) CHECK (calibrated_probability >= 0 AND calibrated_probability <= 1),
    calibration_version_id  VARCHAR(64),
    support_state           VARCHAR(16) NOT NULL CHECK (support_state IN ('SUPPORTED', 'WEAK', 'UNSUPPORTED', 'CONTRADICTED')),
    unsupported_reason      TEXT,
    supporting_evidence_ids TEXT[]      NOT NULL DEFAULT '{}',
    counter_evidence_ids    TEXT[]      NOT NULL DEFAULT '{}',
    missing_evidence        TEXT[]      NOT NULL DEFAULT '{}',
    conflict_ids            TEXT[]      NOT NULL DEFAULT '{}'
);

-- 4. Policy Generations, Approvals, Permits, Target Locks, Broker Dispatch & Reconciliation (Stage 6/9)
CREATE TABLE IF NOT EXISTS policy_generations (
    policy_gen_id  UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    scope_type     VARCHAR(24) NOT NULL CHECK (scope_type IN ('GLOBAL', 'TENANT', 'CLUSTER', 'APPLICATION', 'TARGET')),
    scope_id       VARCHAR(128) NOT NULL,
    action_type    VARCHAR(32),
    generation     BIGINT      NOT NULL DEFAULT 1 CHECK (generation >= 1),
    mode           VARCHAR(24) NOT NULL DEFAULT 'OBSERVE_ONLY'
                   CHECK (mode IN ('OBSERVE_ONLY', 'RECOMMEND', 'APPROVAL', 'BOUNDED', 'TEST_ONLY')),
    kill_switch    BOOLEAN     NOT NULL DEFAULT FALSE,
    updated_at_utc TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_by     VARCHAR(64) NOT NULL,
    CONSTRAINT uq_policy_gen_scope UNIQUE NULLS NOT DISTINCT (scope_type, scope_id, action_type)
);

CREATE TABLE IF NOT EXISTS action_contract_versions (
    contract_id                VARCHAR(24) NOT NULL,
    version                    VARCHAR(24) NOT NULL,
    schema_hash                CHAR(64)    NOT NULL,
    default_authority          VARCHAR(16) NOT NULL CHECK (default_authority IN ('NATIVE', 'OBSERVE', 'BOUNDED', 'APPROVAL', 'ESCALATE')),
    disposition                VARCHAR(40) NOT NULL,
    executable                 BOOLEAN     NOT NULL DEFAULT FALSE,
    parameter_schema_json      JSONB       NOT NULL DEFAULT '{}',
    diff_allowlist_json        JSONB       NOT NULL DEFAULT '[]',
    verification_contract_json JSONB       NOT NULL DEFAULT '{}',
    published_at_utc           TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (contract_id, version)
);

CREATE TABLE IF NOT EXISTS recommendations (
    recommendation_id  UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    incident_id        UUID        NOT NULL REFERENCES incidents(incident_id),
    analysis_id        UUID        NOT NULL REFERENCES analysis_runs(analysis_id),
    hypothesis_id      UUID        REFERENCES hypotheses(hypothesis_id),
    action_id          VARCHAR(24) NOT NULL,
    contract_version   VARCHAR(24) NOT NULL,
    target_entity_id   UUID        REFERENCES entities(entity_id),
    proposed_diff_json JSONB       NOT NULL DEFAULT '{}',
    risks              TEXT        NOT NULL DEFAULT '',
    status             VARCHAR(24) NOT NULL DEFAULT 'PROPOSED'
                       CHECK (status IN ('PROPOSED', 'POLICY_PENDING', 'ELIGIBLE', 'BLOCKED', 'EXPIRED', 'SUPERSEDED')),
    version            INT         NOT NULL DEFAULT 1,
    created_at_utc     TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    FOREIGN KEY (action_id, contract_version) REFERENCES action_contract_versions(contract_id, version)
);

CREATE TABLE IF NOT EXISTS policy_decisions (
    decision_id       UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    recommendation_id UUID        NOT NULL REFERENCES recommendations(recommendation_id),
    contract_hash     CHAR(64)    NOT NULL,
    policy_generation BIGINT      NOT NULL,
    decision          VARCHAR(24) NOT NULL CHECK (decision IN ('ELIGIBLE', 'BLOCKED', 'ESCALATED')),
    reasons           TEXT[]      NOT NULL DEFAULT '{}',
    evaluated_at_utc  TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS approval_bindings (
    approval_id           UUID         PRIMARY KEY DEFAULT gen_random_uuid(),
    incident_id           UUID         NOT NULL REFERENCES incidents(incident_id),
    recommendation_id     UUID         NOT NULL REFERENCES recommendations(recommendation_id),
    action_id             VARCHAR(24)  NOT NULL,
    contract_hash         CHAR(64)     NOT NULL,
    normalized_param_hash CHAR(64)     NOT NULL,
    target_uid            VARCHAR(64)  NOT NULL,
    policy_generation     BIGINT       NOT NULL,
    actor                 VARCHAR(64)  NOT NULL,
    status                VARCHAR(24)  NOT NULL DEFAULT 'PENDING'
                          CHECK (status IN ('NOT_REQUIRED', 'PENDING', 'APPROVED', 'REJECTED', 'REVOKED', 'EXPIRED')),
    issued_at_utc         TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    expires_at_utc        TIMESTAMPTZ  NOT NULL,
    revoked_at_utc        TIMESTAMPTZ,
    version               INT          NOT NULL DEFAULT 1
);

CREATE TABLE IF NOT EXISTS authorization_reservations (
    permit_id                    UUID         PRIMARY KEY DEFAULT gen_random_uuid(),
    action_attempt_id            UUID         NOT NULL UNIQUE,
    action_id                    VARCHAR(24)  NOT NULL,
    contract_version             VARCHAR(24)  NOT NULL,
    broker_principal             VARCHAR(128) NOT NULL DEFAULT 'system:serviceaccount:aiops-platform:aiops-broker-sa',
    approval_id                  UUID         REFERENCES approval_bindings(approval_id),
    target_uid                   VARCHAR(64)  NOT NULL,
    target_rv                    VARCHAR(64)  NOT NULL,
    policy_generation_vector_json JSONB       NOT NULL,
    old_object_sha256            CHAR(64)     NOT NULL,
    new_object_sha256            CHAR(64)     NOT NULL,
    semantic_diff_sha256         CHAR(64)     NOT NULL,
    admission_request_uid        VARCHAR(64),
    dispatch_nonce               VARCHAR(64)  NOT NULL,
    operational_dispatch         VARCHAR(16)  NOT NULL DEFAULT 'DISABLED' CHECK (operational_dispatch IN ('DISABLED', 'TEST_ONLY')),
    state                        VARCHAR(32)  NOT NULL DEFAULT 'RESERVED'
                                 CHECK (state IN ('RESERVED', 'AUTHORIZED_FOR_DISPATCH', 'CONSUMED', 'EXPIRED', 'CANCELED', 'INVALIDATED', 'RECONCILING')),
    expires_at_utc               TIMESTAMPTZ  NOT NULL,
    created_at_utc               TIMESTAMPTZ  NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS target_locks (
    lock_id                 UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id               VARCHAR(64) NOT NULL REFERENCES tenants(tenant_id),
    cluster_id              VARCHAR(64) NOT NULL REFERENCES clusters(cluster_id),
    target_uid              VARCHAR(64) NOT NULL,
    conflict_class          VARCHAR(64) NOT NULL DEFAULT 'workload-mutation',
    action_attempt_id       UUID        NOT NULL,
    lease_generation        BIGINT      NOT NULL DEFAULT 1,
    held_for_reconciliation BOOLEAN     NOT NULL DEFAULT FALSE,
    expires_at_utc          TIMESTAMPTZ NOT NULL,
    released_at_utc         TIMESTAMPTZ
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_active_target_lock
    ON target_locks (tenant_id, cluster_id, target_uid, conflict_class)
    WHERE released_at_utc IS NULL;

CREATE TABLE IF NOT EXISTS dispatch_attempts (
    dispatch_id             UUID         PRIMARY KEY DEFAULT gen_random_uuid(),
    permit_id               UUID         NOT NULL REFERENCES authorization_reservations(permit_id),
    broker_principal        VARCHAR(128) NOT NULL,
    request_sha256          CHAR(64)     NOT NULL,
    api_group               VARCHAR(64)  NOT NULL DEFAULT '',
    api_version             VARCHAR(24)  NOT NULL DEFAULT 'v1',
    resource                VARCHAR(64)  NOT NULL,
    subresource             VARCHAR(64),
    started_at_utc          TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    ended_at_utc            TIMESTAMPTZ,
    response_classification VARCHAR(32)  NOT NULL DEFAULT 'PENDING'
                            CHECK (response_classification IN ('PENDING', 'SUCCEEDED', 'FAILED', 'OUTCOME_UNKNOWN', 'BLOCKED_DISABLED'))
);

CREATE TABLE IF NOT EXISTS action_receipts (
    receipt_id       UUID         PRIMARY KEY DEFAULT gen_random_uuid(),
    permit_id        UUID         NOT NULL REFERENCES authorization_reservations(permit_id),
    dispatch_id      UUID         REFERENCES dispatch_attempts(dispatch_id),
    phase            VARCHAR(16)  NOT NULL CHECK (phase IN ('INTENT', 'REQUEST', 'RESPONSE', 'READBACK')),
    broker_identity  VARCHAR(128) NOT NULL,
    immutable_sha256 CHAR(64)     NOT NULL,
    payload_json     JSONB        NOT NULL,
    recorded_at_utc  TIMESTAMPTZ  NOT NULL DEFAULT NOW()
);
DROP TRIGGER IF EXISTS trg_action_receipts_immutable ON action_receipts;
CREATE TRIGGER trg_action_receipts_immutable
    BEFORE UPDATE OR DELETE ON action_receipts
    FOR EACH ROW EXECUTE FUNCTION fn_guard_immutable_ledger();

CREATE TABLE IF NOT EXISTS action_reconciliations (
    reconciliation_id UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    action_attempt_id UUID        NOT NULL,
    permit_id         UUID        NOT NULL REFERENCES authorization_reservations(permit_id),
    state             VARCHAR(24) NOT NULL DEFAULT 'PENDING'
                      CHECK (state IN ('PENDING', 'RUNNING', 'EFFECT_CONFIRMED', 'NO_EFFECT_CONFIRMED', 'STILL_UNKNOWN')),
    evidence_json     JSONB       NOT NULL DEFAULT '{}',
    resolved_at_utc   TIMESTAMPTZ
);

CREATE TABLE IF NOT EXISTS verification_contracts (
    contract_id                UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    action_id                  VARCHAR(24) NOT NULL,
    criteria_json              JSONB       NOT NULL,
    relapse_window_seconds     INT         NOT NULL DEFAULT 90,
    min_fresh_windows          INT         NOT NULL DEFAULT 3,
    created_at_utc             TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS evaluation_runs (
    eval_id             UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    model_version_id    VARCHAR(64) REFERENCES model_versions(model_version_id),
    benchmark_version   VARCHAR(64) NOT NULL,
    dataset_provenance  TEXT        NOT NULL,
    split_manifest_sha  CHAR(64)    NOT NULL,
    environment_profile VARCHAR(64) NOT NULL,
    status              VARCHAR(24) NOT NULL CHECK (status IN ('PENDING', 'RUNNING', 'COMPLETED', 'FAILED', 'INCONCLUSIVE')),
    metrics_json        JSONB       NOT NULL DEFAULT '{}',
    created_at_utc      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS recovery_attributions (
    attribution_id          UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    incident_id             UUID        NOT NULL REFERENCES incidents(incident_id),
    verification_id         UUID        REFERENCES action_verifications(verification_id),
    attribution_class       VARCHAR(64) NOT NULL
                            CHECK (attribution_class IN (
                                'NATIVE_RECOVERY',
                                'SPONTANEOUS_RECOVERY',
                                'FAULT_EXPIRED_OR_TEST_CLEANUP',
                                'AIOPS_ACTION_ASSOCIATED_RECOVERY',
                                'AIOPS_ACTION_CAUSALLY_SUPPORTED_IN_EXPERIMENT',
                                'MANUAL_RECOVERY',
                                'UNKNOWN_ATTRIBUTION'
                            )),
    experiment_run_id       UUID        REFERENCES evaluation_runs(eval_id),
    supporting_records_json JSONB       NOT NULL DEFAULT '{}',
    created_at_utc          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT chk_causal_exp_requires_run_id CHECK (
        attribution_class != 'AIOPS_ACTION_CAUSALLY_SUPPORTED_IN_EXPERIMENT' OR experiment_run_id IS NOT NULL
    )
);

-- 5. Transactional Outbox, Durable Leased Queue v2, Notifications, Calibrations & Functional Heartbeats
CREATE TABLE IF NOT EXISTS durable_jobs (
    job_id           UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    dedupe_key       VARCHAR(128) NOT NULL UNIQUE,
    job_type         VARCHAR(48) NOT NULL,
    aggregate_type   VARCHAR(32) NOT NULL,
    aggregate_id     VARCHAR(128) NOT NULL,
    payload_version  VARCHAR(16) NOT NULL DEFAULT 'v2.0',
    payload_json     JSONB       NOT NULL,
    priority         INT         NOT NULL DEFAULT 50,
    state            VARCHAR(20) NOT NULL DEFAULT 'QUEUED'
                     CHECK (state IN ('QUEUED', 'RUNNING', 'SUCCEEDED', 'RETRY_PENDING', 'DEAD_LETTER', 'RECONCILING')),
    scheduled_at_utc TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    lease_owner      VARCHAR(128),
    lease_generation BIGINT      NOT NULL DEFAULT 0,
    lease_until_utc  TIMESTAMPTZ,
    attempts         INT         NOT NULL DEFAULT 0,
    max_attempts     INT         NOT NULL DEFAULT 3,
    error_class      VARCHAR(32) CHECK (error_class IS NULL OR error_class IN ('TRANSIENT', 'DEPENDENCY_UNAVAILABLE', 'RATE_LIMITED', 'PERMANENT', 'AMBIGUOUS_EXTERNAL_OUTCOME')),
    error_message    TEXT,
    created_at_utc   TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at_utc   TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_durable_jobs_poll
    ON durable_jobs (state, priority DESC, scheduled_at_utc ASC)
    WHERE state IN ('QUEUED', 'RETRY_PENDING', 'RUNNING');

CREATE TABLE IF NOT EXISTS outbox_events (
    event_id       UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    aggregate_type VARCHAR(32) NOT NULL,
    aggregate_id   VARCHAR(128) NOT NULL,
    event_type     VARCHAR(64) NOT NULL,
    payload_json   JSONB       NOT NULL,
    status         VARCHAR(20) NOT NULL DEFAULT 'PENDING' CHECK (status IN ('PENDING', 'DISPATCHED', 'FAILED', 'DEAD_LETTER')),
    attempts       INT         NOT NULL DEFAULT 0,
    created_at_utc TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    dispatched_utc TIMESTAMPTZ
);

CREATE TABLE IF NOT EXISTS consumer_receipts (
    event_id        UUID        NOT NULL REFERENCES outbox_events(event_id),
    consumer_name   VARCHAR(64) NOT NULL,
    processed_at_utc TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (event_id, consumer_name)
);

CREATE TABLE IF NOT EXISTS notification_channels (
    channel_id   VARCHAR(64) PRIMARY KEY,
    tenant_id    VARCHAR(64) NOT NULL REFERENCES tenants(tenant_id),
    channel_type VARCHAR(24) NOT NULL CHECK (channel_type IN ('WEBHOOK', 'EMAIL_LOCAL', 'SLACK_WEBHOOK')),
    target_ref   TEXT        NOT NULL,
    secret_ref   VARCHAR(128),
    enabled      BOOLEAN     NOT NULL DEFAULT TRUE,
    created_at_utc TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS notification_deliveries (
    delivery_id      UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    event_id         UUID        NOT NULL REFERENCES outbox_events(event_id),
    channel_id       VARCHAR(64) NOT NULL REFERENCES notification_channels(channel_id),
    incident_id      UUID        REFERENCES incidents(incident_id),
    status           VARCHAR(20) NOT NULL DEFAULT 'QUEUED'
                     CHECK (status IN ('QUEUED', 'SENT', 'RETRY_PENDING', 'FAILED', 'DEAD_LETTER')),
    attempts         INT         NOT NULL DEFAULT 0,
    error_class      VARCHAR(32),
    last_response    TEXT,
    acknowledged_at_utc TIMESTAMPTZ,
    created_at_utc   TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at_utc   TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS calibration_versions (
    calibration_id   VARCHAR(64) PRIMARY KEY,
    model_version_id VARCHAR(64) NOT NULL REFERENCES model_versions(model_version_id),
    method           VARCHAR(32) NOT NULL CHECK (method IN ('platt_sigmoid', 'isotonic', 'none_uncalibrated')),
    artifact_uri     TEXT        NOT NULL,
    artifact_sha256  CHAR(64)    NOT NULL,
    brier_score      NUMERIC(6,4),
    ece              NUMERIC(6,4),
    created_at_utc   TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS release_manifests (
    manifest_id      VARCHAR(64) PRIMARY KEY,
    manifest_json    JSONB       NOT NULL,
    manifest_sha256  CHAR(64)    NOT NULL,
    activated_at_utc TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS service_heartbeats (
    service_name        VARCHAR(64) PRIMARY KEY,
    status              VARCHAR(24) NOT NULL DEFAULT 'HEALTHY',
    details_json        JSONB       NOT NULL DEFAULT '{}',
    last_heartbeat_utc  TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

ALTER TABLE service_heartbeats
    ADD COLUMN IF NOT EXISTS instance_id VARCHAR(128),
    ADD COLUMN IF NOT EXISTS build_id VARCHAR(64),
    ADD COLUMN IF NOT EXISTS started_at_utc TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    ADD COLUMN IF NOT EXISTS current_job_id VARCHAR(64),
    ADD COLUMN IF NOT EXISTS current_phase VARCHAR(64),
    ADD COLUMN IF NOT EXISTS oldest_queue_age_s NUMERIC(10,2),
    ADD COLUMN IF NOT EXISTS dependency_health_json JSONB NOT NULL DEFAULT '{}',
    ADD COLUMN IF NOT EXISTS last_successful_k8s_read_utc TIMESTAMPTZ,
    ADD COLUMN IF NOT EXISTS last_successful_db_tx_utc TIMESTAMPTZ,
    ADD COLUMN IF NOT EXISTS last_successful_artifact_io_utc TIMESTAMPTZ,
    ADD COLUMN IF NOT EXISTS readiness_state VARCHAR(24) NOT NULL DEFAULT 'READY';

-- 6. Complete 10 Least-Privilege PostgreSQL Roles (Stage 5 p12 / FND-06)
DO $$
DECLARE
    rname TEXT;
BEGIN
    FOREACH rname IN ARRAY ARRAY[
        'ops_migrator',
        'ops_worker',
        'ops_executor',
        'ops_broker',
        'ops_notifier',
        'ops_audit_writer',
        'ops_readonly',
        'ops_backup'
    ]
    LOOP
        IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = rname) THEN
            EXECUTE format(
                'CREATE ROLE %I LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS PASSWORD %L',
                rname,
                'dev_' || rname || '_change_me'
            );
        ELSE
            EXECUTE format(
                'ALTER ROLE %I WITH LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS',
                rname
            );
        END IF;
        EXECUTE format('GRANT CONNECT ON DATABASE %I TO %I', current_database(), rname);
        EXECUTE format('REVOKE ALL ON SCHEMA public FROM %I', rname);
        EXECUTE format('GRANT USAGE ON SCHEMA public TO %I', rname);
    END LOOP;
END $$;

REVOKE ALL ON ALL TABLES IN SCHEMA public FROM ops_worker, ops_executor, ops_broker, ops_notifier, ops_audit_writer, ops_readonly, ops_backup;

-- ops_readonly: SELECT across reporting/control-plane tables
GRANT SELECT ON ALL TABLES IN SCHEMA public TO ops_readonly;
-- ops_backup: SELECT on schema metadata + tables for pg_dump verification
GRANT SELECT ON ALL TABLES IN SCHEMA public TO ops_backup;
-- ops_audit_writer: append-only audit events & outbox writes
GRANT SELECT, INSERT ON TABLE audit_events, outbox_events, incident_timeline, state_transitions TO ops_audit_writer;
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO ops_audit_writer;

-- ops_worker: discovery, SLI, snapshots, diagnosis, hypotheses, jobs (NO permits/approvals/receipts/verifications)
GRANT SELECT, INSERT, UPDATE ON TABLE
    clusters, cluster_namespaces, entities, entity_versions, telemetry_sources, source_capabilities,
    metric_family_ownership, incidents, incident_entities, incident_links, analysis_jobs, durable_jobs,
    outbox_events, evidence_snapshots, evidence_conflicts, feature_artifacts, graph_artifacts,
    analysis_runs, candidate_rankings, evidence_items, hypotheses, agent_investigations,
    knowledge_documents, knowledge_chunks, service_heartbeats, recommendations, policy_generations
TO ops_worker;
GRANT SELECT, INSERT ON TABLE incident_timeline, state_transitions, audit_events TO ops_worker;
GRANT SELECT ON TABLE applications, application_scopes, sli_definitions, workload_contracts, mechanism_registry, capability_registry, model_versions, calibration_versions TO ops_worker;
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO ops_worker;

-- ops_executor: validate proposals, acquire target_locks, reserve permits, orchestrate reconciliation (NO hypotheses, NO verifications, NO action_receipts)
GRANT SELECT, INSERT, UPDATE ON TABLE
    recommendations, policy_decisions, authorization_reservations, target_locks, action_reconciliations,
    remediation_actions, durable_jobs, outbox_events, service_heartbeats
TO ops_executor;
GRANT SELECT, INSERT ON TABLE state_transitions, audit_events TO ops_executor;
GRANT SELECT ON TABLE applications, clusters, entities, action_contract_versions, policy_generations, approval_bindings, action_receipts, verification_contracts TO ops_executor;
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO ops_executor;

-- ops_broker: solely permitted to write dispatch_attempts & append-only action_receipts (NO hypotheses, NO verifications)
GRANT SELECT, UPDATE ON TABLE authorization_reservations, target_locks TO ops_broker;
GRANT SELECT, INSERT, UPDATE ON TABLE dispatch_attempts, outbox_events, service_heartbeats TO ops_broker;
GRANT SELECT, INSERT ON TABLE action_receipts, action_reconciliations, state_transitions, audit_events TO ops_broker;
GRANT SELECT ON TABLE policy_generations, action_contract_versions, approval_bindings TO ops_broker;
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO ops_broker;

-- ops_verifier: independent verification & orthogonal recovery attributions (NO action attempts/permits/approvals writes)
GRANT SELECT, INSERT, UPDATE ON TABLE recovery_attributions, durable_jobs, outbox_events, service_heartbeats TO ops_verifier;
GRANT SELECT, INSERT ON TABLE action_verifications, state_transitions, incident_timeline, audit_events TO ops_verifier;
GRANT SELECT ON TABLE incidents, evidence_snapshots, verification_contracts, action_receipts, authorization_reservations, dispatch_attempts, evaluation_runs TO ops_verifier;
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO ops_verifier;

-- ops_notifier: outbox consumer + notification deliveries only
GRANT SELECT, INSERT, UPDATE ON TABLE notification_deliveries, outbox_events, consumer_receipts TO ops_notifier;
GRANT SELECT ON TABLE notification_channels, incidents TO ops_notifier;

-- Keep ops_runtime synchronized cleanly with existing operations-api routes + new generalized tables (zero receipt/verification tamper!)
GRANT SELECT, INSERT, UPDATE ON TABLE
    tenants, clusters, cluster_namespaces, applications, application_scopes, entities, entity_versions,
    sli_definitions, workload_contracts, telemetry_sources, source_capabilities, metric_family_ownership,
    incident_entities, incident_links, evidence_snapshots, evidence_conflicts, feature_artifacts, graph_artifacts,
    mechanism_registry, capability_registry, hypotheses, policy_generations, action_contract_versions,
    recommendations, policy_decisions, approval_bindings, durable_jobs, outbox_events, consumer_receipts,
    notification_channels, notification_deliveries, calibration_versions, release_manifests, evaluation_runs
TO ops_runtime;
GRANT SELECT, INSERT ON TABLE incident_timeline, state_transitions TO ops_runtime;
GRANT SELECT ON TABLE authorization_reservations, target_locks, dispatch_attempts, action_receipts, action_reconciliations, verification_contracts, recovery_attributions TO ops_runtime;
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO ops_runtime;
