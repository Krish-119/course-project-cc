# 10. Database Design & Executable PostgreSQL 16 + `pgvector` Schemas

**Project:** AIOps Root Cause Analysis Using Metrics, Logs and Distributed Traces  
**Isolation Principle:** Two physically separate PostgreSQL 16 instances with separate PVCs, credentials, and network policies:
1. **`app-postgres` (`app_db`):** Monitored Seat Reservation workload database (solely workload data + read-only diagnostic/integrity views).
2. **`ops-postgres` (`ops_db`):** AIOps platform database (`pgvector` enabled) owning incidents, durable jobs, immutable analyses, evidence metadata, RAG knowledge chunks, actions, verifications, policies, and audit logs. **Raw telemetry is never duplicated into relational tables.**

---

## 10.1 Entity-Relationship Diagram (`ops_db`)

```mermaid
erDiagram
  USERS ||--o{ AUDIT_EVENTS : performs
  MONITORED_APPS ||--o{ SERVICES : contains
  MONITORED_APPS ||--o{ REMEDIATION_POLICIES : governed_by
  MONITORED_APPS ||--o{ INCIDENTS : experiences
  SERVICES ||--o{ SERVICE_REVISIONS : deploys
  SERVICES ||--o{ POOL_PROFILES : configures
  SERVICES ||--o{ TOPOLOGY_EDGES : connects
  INCIDENTS ||--o{ ANALYSIS_JOBS : schedules
  INCIDENTS ||--o{ ANALYSIS_RUNS : evaluated_by
  MODEL_VERSIONS ||--o{ ANALYSIS_RUNS : scores
  ANALYSIS_RUNS ||--o{ CANDIDATE_RANKINGS : ranks
  ANALYSIS_RUNS ||--o{ EVIDENCE_ITEMS : cites
  ANALYSIS_RUNS ||--o| AGENT_INVESTIGATIONS : enriched_by
  ANALYSIS_RUNS ||--o{ REMEDIATION_ACTIONS : proposes
  REMEDIATION_POLICIES ||--o{ REMEDIATION_ACTIONS : authorizes
  REMEDIATION_ACTIONS ||--o{ ACTION_VERIFICATIONS : validated_by
  KNOWLEDGE_DOCUMENTS ||--o{ KNOWLEDGE_CHUNKS : chunked_into
```

---

## 10.2 Application Workload Database DDL (`app_db` in `app-workload`)

```sql
-- Workload Database: app_db (PostgreSQL 16)
CREATE EXTENSION IF NOT EXISTS pgcrypto;

CREATE TABLE seats (
    event_id        VARCHAR(64)  NOT NULL,
    seat_id         VARCHAR(32)  NOT NULL,
    status          VARCHAR(16)  NOT NULL DEFAULT 'AVAILABLE'
                    CHECK (status IN ('AVAILABLE', 'RESERVED')),
    updated_at_utc  TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    PRIMARY KEY (event_id, seat_id)
);

CREATE TABLE reservations (
    reservation_id  UUID         PRIMARY KEY DEFAULT gen_random_uuid(),
    event_id        VARCHAR(64)  NOT NULL,
    seat_id         VARCHAR(32)  NOT NULL,
    operation_key   VARCHAR(128) NOT NULL,
    payload_hash    CHAR(64)     NOT NULL,
    customer_ref    VARCHAR(64)  NOT NULL,
    created_at_utc  TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    CONSTRAINT uq_reservations_event_seat UNIQUE (event_id, seat_id),
    CONSTRAINT uq_reservations_op_key     UNIQUE (operation_key),
    CONSTRAINT fk_reservations_seat FOREIGN KEY (event_id, seat_id)
        REFERENCES seats (event_id, seat_id) ON DELETE RESTRICT
);

CREATE INDEX idx_reservations_created ON reservations (created_at_utc DESC);

-- Read-only view granted ONLY to recovery-verifier (zero raw customer PII)
CREATE VIEW vw_seat_integrity AS
SELECT
    COUNT(*) AS total_reservations,
    COUNT(DISTINCT (event_id, seat_id)) AS unique_seats_reserved,
    (COUNT(*) - COUNT(DISTINCT (event_id, seat_id))) AS duplicate_seat_count,
    (SELECT COUNT(*) FROM seats s
      WHERE s.status = 'RESERVED'
        AND NOT EXISTS (
            SELECT 1 FROM reservations r
            WHERE r.event_id = s.event_id AND r.seat_id = s.seat_id
        )) AS orphan_reserved_seats
FROM reservations;

-- Read-only aggregate DB wait view granted ONLY to intelligence-worker (no SQL query literals!)
CREATE VIEW vw_db_waits AS
SELECT
    NOW() AS observed_at_utc,
    (SELECT setting::INT FROM pg_settings WHERE name = 'max_connections') AS max_connections,
    COUNT(*) FILTER (WHERE state = 'active') AS active_connections,
    COUNT(*) FILTER (WHERE state IN ('active', 'idle in transaction')) AS busy_connections,
    COUNT(*) FILTER (WHERE wait_event_type = 'Lock') AS lock_waiting_sessions,
    COALESCE(MAX(EXTRACT(EPOCH FROM (NOW() - query_start)) * 1000)
             FILTER (WHERE wait_event_type = 'Lock'), 0)::BIGINT AS max_lock_wait_ms,
    COUNT(*) FILTER (WHERE cardinality(pg_blocking_pids(pid)) > 0) AS blocked_sessions
FROM pg_stat_activity
WHERE datname = current_database();
```

---

## 10.3 AIOps Platform Database DDL (`ops_db` in `aiops-platform`)

```sql
-- Platform Database: ops_db (PostgreSQL 16 + pgvector)
CREATE EXTENSION IF NOT EXISTS pgcrypto;
CREATE EXTENSION IF NOT EXISTS vector;

-- 1. Identity & Global Controls
CREATE TABLE users (
    user_id         UUID         PRIMARY KEY DEFAULT gen_random_uuid(),
    username        VARCHAR(64)  NOT NULL UNIQUE,
    password_hash   TEXT         NOT NULL,
    role            VARCHAR(16)  NOT NULL CHECK (role IN ('VIEWER', 'OPERATOR', 'ADMIN')),
    is_active       BOOLEAN      NOT NULL DEFAULT TRUE,
    created_at_utc  TIMESTAMPTZ  NOT NULL DEFAULT NOW()
);

CREATE TABLE system_controls (
    control_key     VARCHAR(64)  PRIMARY KEY,
    automation_paused BOOLEAN    NOT NULL DEFAULT FALSE,
    paused_by       UUID         REFERENCES users(user_id),
    pause_reason    TEXT,
    updated_at_utc  TIMESTAMPTZ  NOT NULL DEFAULT NOW()
);
INSERT INTO system_controls (control_key, automation_paused) VALUES ('global', FALSE);

-- 2. Application Registry, Topology & Trusted Release/Profile Catalogues
CREATE TABLE monitored_apps (
    app_id          VARCHAR(64)  PRIMARY KEY,
    display_name    VARCHAR(128) NOT NULL,
    cluster_name    VARCHAR(64)  NOT NULL,
    namespace       VARCHAR(64)  NOT NULL,
    adapter_version VARCHAR(32)  NOT NULL,
    sli_config_json JSONB        NOT NULL,
    is_active       BOOLEAN      NOT NULL DEFAULT TRUE,
    created_at_utc  TIMESTAMPTZ  NOT NULL DEFAULT NOW()
);

CREATE TABLE services (
    service_id      UUID         PRIMARY KEY DEFAULT gen_random_uuid(),
    app_id          VARCHAR(64)  NOT NULL REFERENCES monitored_apps(app_id),
    namespace       VARCHAR(64)  NOT NULL,
    logical_name    VARCHAR(64)  NOT NULL,
    component_type  VARCHAR(16)  NOT NULL CHECK (component_type IN ('service', 'database')),
    k8s_uid         VARCHAR(64),
    current_image_digest VARCHAR(128),
    current_pool_profile VARCHAR(64),
    replicas_desired INT         NOT NULL DEFAULT 1,
    replicas_ready   INT         NOT NULL DEFAULT 1,
    last_seen_utc   TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    CONSTRAINT uq_services_identity UNIQUE (app_id, namespace, logical_name)
);

CREATE TABLE service_revisions (
    revision_id     UUID         PRIMARY KEY DEFAULT gen_random_uuid(),
    service_id      UUID         NOT NULL REFERENCES services(service_id),
    image_digest    VARCHAR(128) NOT NULL,
    schema_compat   VARCHAR(32)  NOT NULL,
    is_known_good   BOOLEAN      NOT NULL DEFAULT FALSE,
    verified_at_utc TIMESTAMPTZ,
    deployed_at_utc TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    CONSTRAINT uq_service_digest UNIQUE (service_id, image_digest)
);

CREATE TABLE pool_profiles (
    profile_id      VARCHAR(64)  PRIMARY KEY,
    service_id      UUID         NOT NULL REFERENCES services(service_id),
    configmap_name  VARCHAR(64)  NOT NULL,
    pool_size       INT          NOT NULL CHECK (pool_size BETWEEN 1 AND 100),
    max_overflow    INT          NOT NULL CHECK (max_overflow BETWEEN 0 AND 50),
    pool_timeout_s  NUMERIC(6,2) NOT NULL CHECK (pool_timeout_s > 0),
    is_approved     BOOLEAN      NOT NULL DEFAULT FALSE,
    created_at_utc  TIMESTAMPTZ  NOT NULL DEFAULT NOW()
);

CREATE TABLE topology_edges (
    edge_id         BIGSERIAL    PRIMARY KEY,
    app_id          VARCHAR(64)  NOT NULL REFERENCES monitored_apps(app_id),
    source_service  VARCHAR(64)  NOT NULL,
    target_service  VARCHAR(64)  NOT NULL,
    relation_type   VARCHAR(32)  NOT NULL CHECK (relation_type IN ('HTTP', 'SQL')),
    observed_count  BIGINT       NOT NULL DEFAULT 0,
    last_seen_utc   TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    CONSTRAINT uq_topology_edge UNIQUE (app_id, source_service, target_service, relation_type)
);

-- 3. Policies & Incidents
CREATE TABLE remediation_policies (
    policy_id       UUID         PRIMARY KEY DEFAULT gen_random_uuid(),
    app_id          VARCHAR(64)  NOT NULL REFERENCES monitored_apps(app_id),
    version         INT          NOT NULL,
    mode            VARCHAR(24)  NOT NULL
                    CHECK (mode IN ('OBSERVE_ONLY', 'RECOMMEND', 'HUMAN_APPROVAL', 'AUTO_POLICY')),
    allowed_targets TEXT[]       NOT NULL,
    allowed_actions TEXT[]       NOT NULL,
    max_actions_per_incident INT NOT NULL DEFAULT 1 CHECK (max_actions_per_incident = 1),
    cooldown_seconds INT         NOT NULL DEFAULT 600,
    expires_at_utc  TIMESTAMPTZ  NOT NULL,
    policy_digest   CHAR(64)     NOT NULL,
    updated_by      UUID         NOT NULL REFERENCES users(user_id),
    is_active       BOOLEAN      NOT NULL DEFAULT TRUE,
    created_at_utc  TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    CONSTRAINT uq_policy_app_version UNIQUE (app_id, version)
);
CREATE UNIQUE INDEX uq_one_active_policy_per_app
    ON remediation_policies (app_id) WHERE is_active = TRUE;

CREATE TABLE incidents (
    incident_id     UUID         PRIMARY KEY DEFAULT gen_random_uuid(),
    app_id          VARCHAR(64)  NOT NULL REFERENCES monitored_apps(app_id),
    fingerprint     VARCHAR(128) NOT NULL,
    incident_type   VARCHAR(24)  NOT NULL CHECK (incident_type IN ('APPLICATION', 'MONITORING_DEGRADED')),
    operation       VARCHAR(128) NOT NULL,
    trigger_symptom TEXT         NOT NULL,
    severity        VARCHAR(16)  NOT NULL CHECK (severity IN ('INFO', 'MEDIUM', 'HIGH', 'CRITICAL')),
    status          VARCHAR(24)  NOT NULL
                    CHECK (status IN (
                        'OPEN', 'INVESTIGATING', 'ACTION_PENDING', 'VERIFYING',
                        'RESOLVED_VERIFIED', 'RESOLVED_MANUAL', 'ESCALATED', 'REOPENED', 'CLOSED'
                    )),
    breach_count    INT          NOT NULL DEFAULT 1,
    reopen_count    INT          NOT NULL DEFAULT 0,
    is_blind_eval   BOOLEAN      NOT NULL DEFAULT FALSE,
    first_impact_utc TIMESTAMPTZ NOT NULL,
    last_impact_utc  TIMESTAMPTZ NOT NULL,
    acknowledged_by UUID         REFERENCES users(user_id),
    acknowledged_at_utc TIMESTAMPTZ,
    resolved_at_utc TIMESTAMPTZ,
    state_version   INT          NOT NULL DEFAULT 1,
    created_at_utc  TIMESTAMPTZ  NOT NULL DEFAULT NOW()
);
-- BR-08: Exactly one active open episode per fingerprint
CREATE UNIQUE INDEX uq_active_incident_fingerprint
    ON incidents (app_id, fingerprint)
    WHERE status NOT IN ('RESOLVED_VERIFIED', 'RESOLVED_MANUAL', 'CLOSED');
CREATE INDEX idx_incidents_status_created ON incidents (status, created_at_utc DESC);

-- 4. Durable Job Queue, Model Registry, Immutable Analyses & Evidence
CREATE TABLE analysis_jobs (
    job_id          UUID         PRIMARY KEY DEFAULT gen_random_uuid(),
    incident_id     UUID         NOT NULL REFERENCES incidents(incident_id),
    idempotency_key VARCHAR(128) NOT NULL UNIQUE,
    request_hash    CHAR(64)     NOT NULL,
    window_start_utc TIMESTAMPTZ NOT NULL,
    window_end_utc   TIMESTAMPTZ NOT NULL,
    analysis_cutoff_utc TIMESTAMPTZ NOT NULL,
    state           VARCHAR(16)  NOT NULL
                    CHECK (state IN ('QUEUED', 'RUNNING', 'SUCCEEDED', 'FAILED', 'DEAD_LETTER')),
    attempts        INT          NOT NULL DEFAULT 0,
    max_attempts    INT          NOT NULL DEFAULT 3,
    lease_owner     VARCHAR(64),
    lease_until_utc TIMESTAMPTZ,
    error_code      VARCHAR(64),
    created_at_utc  TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    updated_at_utc  TIMESTAMPTZ  NOT NULL DEFAULT NOW()
);
CREATE INDEX idx_jobs_claimable
    ON analysis_jobs (state, lease_until_utc) WHERE state IN ('QUEUED', 'RUNNING');

CREATE TABLE model_versions (
    model_version_id VARCHAR(64) PRIMARY KEY,
    algorithm        VARCHAR(64) NOT NULL,
    feature_schema   VARCHAR(32) NOT NULL,
    training_manifest_uri TEXT   NOT NULL,
    artifact_uri     TEXT        NOT NULL,
    artifact_sha256  CHAR(64)    NOT NULL,
    hyperparams_json JSONB       NOT NULL,
    val_metrics_json JSONB       NOT NULL,
    is_active        BOOLEAN     NOT NULL DEFAULT FALSE,
    created_at_utc   TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE analysis_runs (
    analysis_id      UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    incident_id      UUID        NOT NULL REFERENCES incidents(incident_id),
    job_id           UUID        NOT NULL UNIQUE REFERENCES analysis_jobs(job_id),
    model_version_id VARCHAR(64) NOT NULL REFERENCES model_versions(model_version_id),
    decision         VARCHAR(24) NOT NULL CHECK (decision IN ('DIAGNOSED', 'INSUFFICIENT_EVIDENCE')),
    affected_component VARCHAR(64) NOT NULL,
    originating_component VARCHAR(64),
    failure_mechanism VARCHAR(64) NOT NULL,
    probable_cause   TEXT        NOT NULL,
    abstention_reasons TEXT[]    NOT NULL DEFAULT '{}',
    context_digest   CHAR(71)    NOT NULL,
    bundle_s3_uri    TEXT        NOT NULL,
    bundle_export_state VARCHAR(16) NOT NULL CHECK (bundle_export_state IN ('PENDING', 'EXPORTED', 'FAILED')),
    coverage_summary JSONB       NOT NULL,
    contradictions_json JSONB    NOT NULL DEFAULT '[]',
    analysis_cutoff_utc TIMESTAMPTZ NOT NULL,
    duration_ms      INT         NOT NULL,
    created_at_utc   TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX idx_analysis_incident_created ON analysis_runs (incident_id, created_at_utc DESC);

CREATE TABLE candidate_rankings (
    analysis_id      UUID        NOT NULL REFERENCES analysis_runs(analysis_id) ON DELETE CASCADE,
    component_uid    VARCHAR(64) NOT NULL,
    mechanism_id     VARCHAR(64) NOT NULL,
    rank_pos         INT         NOT NULL CHECK (rank_pos >= 1),
    ranking_score    NUMERIC(5,4) NOT NULL CHECK (ranking_score BETWEEN 0 AND 1),
    rule_score       NUMERIC(5,4),
    coverage         NUMERIC(4,3) NOT NULL,
    corroborating_modalities INT NOT NULL,
    contradiction_score NUMERIC(4,3) NOT NULL,
    feature_attributions JSONB   NOT NULL,
    supporting_evidence_ids TEXT[] NOT NULL DEFAULT '{}',
    contradicting_evidence_ids TEXT[] NOT NULL DEFAULT '{}',
    PRIMARY KEY (analysis_id, component_uid, mechanism_id)
);

CREATE TABLE evidence_items (
    analysis_id      UUID        NOT NULL REFERENCES analysis_runs(analysis_id) ON DELETE CASCADE,
    evidence_id      VARCHAR(64) NOT NULL,
    group_id         VARCHAR(64) NOT NULL,
    modality         VARCHAR(16) NOT NULL CHECK (modality IN ('metric', 'log', 'trace', 'k8s_event', 'db_stat')),
    component_uid    VARCHAR(64) NOT NULL,
    measure          VARCHAR(64) NOT NULL,
    unit             VARCHAR(32) NOT NULL,
    value_text       TEXT,
    event_utc        TIMESTAMPTZ NOT NULL,
    first_seen_utc   TIMESTAMPTZ NOT NULL,
    source_ref       TEXT        NOT NULL,
    trace_id         VARCHAR(64),
    PRIMARY KEY (analysis_id, evidence_id)
);

CREATE TABLE agent_investigations (
    analysis_id      UUID        PRIMARY KEY REFERENCES analysis_runs(analysis_id) ON DELETE CASCADE,
    agent_status     VARCHAR(24) NOT NULL
                     CHECK (agent_status IN ('COMPLETED', 'UNAVAILABLE_FALLBACK', 'TIMEOUT_FALLBACK', 'DISABLED')),
    model_name       VARCHAR(64),
    hypotheses_json  JSONB       NOT NULL DEFAULT '[]',
    cited_chunk_ids  TEXT[]      NOT NULL DEFAULT '{}',
    operator_summary TEXT,
    citations_valid  BOOLEAN     NOT NULL DEFAULT FALSE,
    tool_calls_used  INT         NOT NULL DEFAULT 0,
    elapsed_ms       INT         NOT NULL DEFAULT 0,
    created_at_utc   TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 5. Remediation Actions & Independent Verifications
CREATE TABLE remediation_actions (
    action_id        UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    incident_id      UUID        NOT NULL REFERENCES incidents(incident_id),
    analysis_id      UUID        NOT NULL REFERENCES analysis_runs(analysis_id),
    policy_id        UUID        NOT NULL REFERENCES remediation_policies(policy_id),
    idempotency_key  VARCHAR(128) NOT NULL UNIQUE,
    action_type      VARCHAR(40) NOT NULL
                     CHECK (action_type IN (
                         'RESTORE_POOL_PROFILE', 'ROLLBACK_IMAGE_DIGEST',
                         'CONTROLLED_ROLLING_RESTART', 'COMPENSATING_REVERT', 'ESCALATE'
                     )),
    target_namespace VARCHAR(64) NOT NULL,
    target_workload  VARCHAR(64) NOT NULL,
    expected_k8s_uid VARCHAR(64) NOT NULL,
    expected_resource_version VARCHAR(64) NOT NULL,
    pre_image_json   JSONB       NOT NULL,
    proposed_change_json JSONB   NOT NULL,
    pool_budget_json JSONB,
    action_digest    CHAR(64)    NOT NULL,
    state            VARCHAR(28) NOT NULL
                     CHECK (state IN (
                         'PROPOSED_AWAITING_APPROVAL', 'AUTHORIZED', 'CLAIMED', 'SUBMITTED',
                         'OBSERVED', 'VERIFIED_RECOVERY', 'MITIGATED_TRANSIENT',
                         'FAILED', 'REJECTED_BY_POLICY', 'SUPERSEDED', 'VERIFICATION_INCONCLUSIVE'
                     )),
    approved_by      UUID        REFERENCES users(user_id),
    approved_at_utc  TIMESTAMPTZ,
    lease_owner      VARCHAR(64),
    lease_until_utc  TIMESTAMPTZ,
    k8s_receipt_json JSONB,
    expires_at_utc   TIMESTAMPTZ NOT NULL,
    created_at_utc   TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at_utc   TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
-- BR-16: At most ONE active in-flight action per target workload cluster-wide
CREATE UNIQUE INDEX uq_active_action_per_target
    ON remediation_actions (target_namespace, target_workload)
    WHERE state IN ('AUTHORIZED', 'CLAIMED', 'SUBMITTED', 'OBSERVED');
CREATE INDEX idx_actions_incident ON remediation_actions (incident_id, created_at_utc DESC);

CREATE TABLE action_verifications (
    verification_id  UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    action_id        UUID        NOT NULL REFERENCES remediation_actions(action_id),
    receipt_id       VARCHAR(64) NOT NULL UNIQUE,
    verdict          VARCHAR(28) NOT NULL
                     CHECK (verdict IN ('VERIFIED_RECOVERY', 'MITIGATED_TRANSIENT', 'FAILED', 'INCONCLUSIVE')),
    windows_passed   INT         NOT NULL,
    probe_attempts   INT         NOT NULL,
    probe_successes  INT         NOT NULL,
    probe_p95_ms     NUMERIC(8,2) NOT NULL,
    duplicate_seats  INT         NOT NULL,
    mechanism_cleared BOOLEAN    NOT NULL,
    guard_metrics_json JSONB     NOT NULL,
    hmac_signature   CHAR(64)    NOT NULL,
    verified_at_utc  TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 6. Hybrid RAG Knowledge Store (PostgreSQL FTS + pgvector)
CREATE TABLE knowledge_documents (
    doc_id           VARCHAR(64) PRIMARY KEY,
    doc_type         VARCHAR(32) NOT NULL
                     CHECK (doc_type IN ('MECHANISM_CATALOGUE', 'APPROVED_RUNBOOK', 'INFRA_POLICY_DOC', 'VERIFIED_INCIDENT_SUMMARY')),
    title            VARCHAR(200) NOT NULL,
    version          VARCHAR(32) NOT NULL,
    status           VARCHAR(16) NOT NULL CHECK (status IN ('draft', 'approved', 'deprecated')),
    trust_level      VARCHAR(16) NOT NULL CHECK (trust_level IN ('authoritative', 'operational_memory')),
    applicable_mechanisms TEXT[] NOT NULL DEFAULT '{}',
    applicable_components TEXT[] NOT NULL DEFAULT '{}',
    content_sha256   CHAR(64)    NOT NULL,
    is_active        BOOLEAN     NOT NULL DEFAULT TRUE,
    effective_utc    TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE knowledge_chunks (
    chunk_id         VARCHAR(128) PRIMARY KEY,
    doc_id           VARCHAR(64)  NOT NULL REFERENCES knowledge_documents(doc_id) ON DELETE CASCADE,
    chunk_index      INT          NOT NULL,
    heading          VARCHAR(200) NOT NULL,
    content          TEXT         NOT NULL,
    fts_tsv          TSVECTOR     GENERATED ALWAYS AS (to_tsvector('english', heading || ' ' || content)) STORED,
    embedding        VECTOR(384)  NOT NULL,
    created_at_utc   TIMESTAMPTZ  NOT NULL DEFAULT NOW()
);
CREATE INDEX idx_kc_fts_gin ON knowledge_chunks USING gin (fts_tsv);
CREATE INDEX idx_kc_embedding_hnsw
    ON knowledge_chunks USING hnsw (embedding vector_cosine_ops)
    WITH (m = 16, ef_construction = 64);

-- 7. Append-Only Audit Log (REVOKE UPDATE, DELETE from app DB role!)
CREATE TABLE audit_events (
    audit_id         BIGSERIAL    PRIMARY KEY,
    actor_id         VARCHAR(64)  NOT NULL,
    actor_role       VARCHAR(24)  NOT NULL,
    action           VARCHAR(64)  NOT NULL,
    target_type      VARCHAR(32)  NOT NULL,
    target_id        VARCHAR(128) NOT NULL,
    outcome          VARCHAR(16)  NOT NULL CHECK (outcome IN ('SUCCESS', 'DENIED', 'FAILED')),
    request_id       VARCHAR(64)  NOT NULL,
    metadata_json    JSONB        NOT NULL DEFAULT '{}',
    created_at_utc   TIMESTAMPTZ  NOT NULL DEFAULT NOW()
);
CREATE INDEX idx_audit_target_time ON audit_events (target_id, created_at_utc DESC);
```

---

## 10.4 Durable Job Claim Transaction Pattern (`SKIP LOCKED`)

Both `intelligence-worker` (`analysis_jobs`) and `recovery-executor` (`remediation_actions`) claim work transactionally without Kafka/Redis:

```sql
WITH next_job AS (
    SELECT job_id
    FROM analysis_jobs
    WHERE (state = 'QUEUED')
       OR (state = 'RUNNING' AND lease_until_utc < NOW() AND attempts < max_attempts)
    ORDER BY created_at_utc ASC
    FOR UPDATE SKIP LOCKED
    LIMIT 1
)
UPDATE analysis_jobs j
SET state = 'RUNNING',
    attempts = j.attempts + 1,
    lease_owner = $1,
    lease_until_utc = NOW() + INTERVAL '60 seconds',
    updated_at_utc = NOW()
FROM next_job
WHERE j.job_id = next_job.job_id
RETURNING j.*;
```

---

## 10.5 Retention, Backup & Restore Policy

- **Raw Telemetry (Prometheus, Loki, Tempo):** 24-hour rolling retention (`--storage.tsdb.retention.time=24h`, Loki `retention_period: 24h`, Tempo `block_retention: 24h`) to keep laptop SSD footprint `< 4 GB`.
- **Operations DB & MinIO Evidence Bundles:** 30-day retention (covers entire grading period).
- **Backup & Restore:** `scripts/backup_dbs.ps1` runs `pg_dump --format=custom` on `app_db` and `ops_db`, computes SHA-256 checksums, and uploads to `s3://aiops-backups/{timestamp}/`. `scripts/restore_verify.ps1` restores into a fresh PostgreSQL volume and verifies row counts, `vw_seat_integrity`, and `analysis_runs` checksums within RTO ≤15 min.
