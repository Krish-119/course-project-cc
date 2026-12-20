# 11. REST API Specification (`/api/v1`)

**Project:** AIOps Root Cause Analysis Using Metrics, Logs and Distributed Traces  
**Owner:** `operations-api` (FastAPI + Pydantic v2 + OpenAPI 3.1 auto-generated at `/api/v1/openapi.json`).

---

## 11.1 Global API Conventions

- **Authentication:** `POST /api/v1/auth/login` issues an `HttpOnly`, `SameSite=Strict`, `Secure` (under TLS Ingress) session JWT cookie (plus Bearer token support for CLI/verifier). Mutations via cookies enforce `X-CSRF-Token`.
- **Pagination:** All collection `GET` endpoints use opaque cursor pagination (`?cursor=<opaque>&limit=25`, max `limit=100`).
- **Idempotency:** All non-idempotent mutations (`POST /incidents/{id}/analyses`, `POST /actions/{id}/approval`, `POST /internal/verifications`) require `Idempotency-Key` header. Matching `(key, payload_hash)` replays the original status/body; differing payload with same key returns `409 Conflict`.
- **Standard Error Envelope:**
  ```json
  {
    "error": {
      "code": "STALE_RESOURCE_VERSION",
      "message": "Target deployment revision changed since action was proposed.",
      "request_id": "req_01JXYZ99",
      "retryable": false
    }
  }
  ```
- **HTTP Status Codes:** `200 OK`, `201 Created`, `202 Accepted` (async jobs), `401 Unauthorized`, `403 Forbidden`, `404 Not Found`, `409 Conflict` (stale state / active target lock / idempotency mismatch), `422 Unprocessable Entity`, `429 Too Many Requests`.
- **Hard Security Rule:** No endpoint accepts arbitrary SQL, PromQL, LogQL, shell commands, or raw Kubernetes YAML patches.

---

## 11.2 Complete Endpoint Inventory & Rule/DB Traceability

| Method | Route | Min Role | Business Rules | Owned DB Tables | Summary |
|---|---|---|---|---|---|
| `GET` | `/health/live` | Public | — | None | Liveness probe (event loop only) |
| `GET` | `/health/ready` | Public | — | `ops_db` (`SELECT 1`) | Readiness probe |
| `POST` | `/api/v1/auth/login` | Public | `BR-22` | `users`, `audit_events` | Rate-limited (10/min/IP) login |
| `POST` | `/api/v1/auth/logout` | `VIEWER` | `BR-22` | `audit_events` | Clear session cookie |
| `GET` | `/api/v1/me` | `VIEWER` | — | `users` | Current authenticated actor & role |
| `POST` | `/api/v1/apps` | `ADMIN` | `BR-01` | `monitored_apps`, `remediation_policies` | Register workload app (defaults `OBSERVE_ONLY`) |
| `GET` | `/api/v1/services` | `VIEWER` | `BR-02`, `BR-04` | `services` | Discovered services, replicas, health, freshness |
| `GET` | `/api/v1/topology` | `VIEWER` | `BR-02` | `topology_edges`, `services` | Observed dependency graph + staleness flags |
| `GET` | `/api/v1/incidents` | `VIEWER` | `BR-06`–`BR-08` | `incidents` | Cursor-paginated incident inbox (`status`, `severity`, `type`) |
| `GET` | `/api/v1/incidents/{incident_id}` | `VIEWER` | `BR-06`–`BR-21` | `incidents`, `analysis_runs`, `remediation_actions` | Full incident workspace summary + latest analysis/action |
| `POST` | `/api/v1/incidents/{incident_id}/analyses` | `OPERATOR` | `BR-10` | `analysis_jobs` | Enqueue bounded re-analysis (`202 Accepted` + `job_id`) |
| `GET` | `/api/v1/jobs/{job_id}` | `VIEWER` | `BR-10` | `analysis_jobs` | Poll job status (`QUEUED`/`RUNNING`/`SUCCEEDED`/`FAILED`) |
| `GET` | `/api/v1/analyses/{analysis_id}` | `VIEWER` | `BR-11`, `BR-12` | `analysis_runs`, `candidate_rankings`, `evidence_items`, `agent_investigations` | Full ranked mechanisms, feature attributions, contradictions, RAG/Agent report |
| `GET` | `/api/v1/analyses/{analysis_id}/bundle` | `VIEWER` | `BR-11` | `analysis_runs` + MinIO S3 | Download redacted immutable Context Bundle JSON |
| `POST` | `/api/v1/incidents/{incident_id}/ack` | `OPERATOR` | `BR-09`, `BR-22` | `incidents`, `audit_events` | Acknowledge incident (requires `expected_state_version`) |
| `POST` | `/api/v1/incidents/{incident_id}/review` | `OPERATOR` | `BR-21`, `BR-22` | `incidents`, `audit_events` | Record manual escalation review or `RESOLVED_MANUAL` |
| `GET` | `/api/v1/incidents/{incident_id}/actions` | `VIEWER` | `BR-13`–`BR-19` | `remediation_actions`, `action_verifications` | Proposed/executed actions, diffs, pool budget & verification receipts |
| `POST` | `/api/v1/actions/{action_id}/approval` | `ADMIN` to approve, `OPERATOR` or above to reject | `BR-14`, `BR-16`, `BR-22` | `remediation_actions`, `audit_events` | Review the exact digest and resource version against current evidence |
| `POST` | `/api/v1/recommendations/{rec_id}/decide` | `ADMIN` to approve, `OPERATOR` or above to reject or revoke | `FR-15`, `FR-16` | `recommendations`, `approval_bindings` | Approval requires the current version and a digest of action, namespace, workload and proposed diff. Older diff-only bindings require a new proposal. Approval alone does not dispatch a repair. |
| `PUT` | `/api/v1/policies/{app_id}` | `ADMIN` | `BR-15`, `BR-17`, `BR-22` | `remediation_policies`, `audit_events` | Versioned update of mode, allowlist & expiry |
| `POST` | `/api/v1/automation/pause` | `OPERATOR` | `BR-18`, `BR-22` | `system_controls`, `audit_events` | Immediate global emergency kill switch |
| `POST` | `/api/v1/automation/resume` | `ADMIN` | `BR-18`, `BR-22` | `system_controls`, `audit_events` | Re-enable automation (ADMIN only) |
| `GET` | `/api/v1/models` | `VIEWER` | — | `model_versions` | Active & archived ML model manifests + CV metrics |
| `GET` | `/api/v1/knowledge/documents` | `VIEWER` | `BR-23` | `knowledge_documents` | List approved runbooks, catalogue & verified incident summaries |
| `POST` | `/api/v1/knowledge/documents` | `ADMIN` | `BR-23`, `BR-22` | `knowledge_documents`, `knowledge_chunks`, `audit_events` | Ingest/version approved Markdown document & compute `bge-small` embeddings |
| `GET` | `/api/v1/reports/{trial_set}` | `VIEWER` | `BR-24` | `incidents`, `analysis_runs`, `action_verifications` | Sanitized evaluation scorecard (hides active blind-trial truth) |
| `GET` | `/api/v1/audit-events` | `ADMIN` | `BR-22` | `audit_events` | Cursor-paginated immutable audit log |
| `POST` | `/api/v1/internal/verifications` | `VERIFIER_SERVICE` | `BR-19`, `BR-21`, `BR-22` | `action_verifications`, `remediation_actions`, `incidents`, `audit_events` | Submit HMAC-SHA256 signed verification receipt |

---

## 11.3 Representative Request & Response Schemas

### 1. `GET /api/v1/analyses/{analysis_id}` (Response `200 OK`)
```json
{
  "analysis_id": "a7f2c1b0-...",
  "incident_id": "inc_01JXYZ0001",
  "decision": "DIAGNOSED",
  "causal_chain": {
    "symptom": "POST /reservations p95=2410ms (>500ms), success_rate=0.71",
    "affected_component": "booking-gateway",
    "originating_component": "reservation-service",
    "failure_mechanism": "M1_CLIENT_POOL_EXHAUSTION",
    "probable_underlying_cause": "SQLAlchemy pool saturated (1.00) with 2.1s db.pool.acquire waits while PostgreSQL retains 84% headroom and 0 blocked sessions."
  },
  "model_version_id": "logreg_v1_sha256_4a19e",
  "context_digest": "sha256:9f82a1...c4d",
  "analysis_cutoff_utc": "2026-12-18T10:02:15Z",
  "coverage_summary": {"metrics": "AVAILABLE", "logs": "AVAILABLE", "traces": "AVAILABLE", "db_stat": "AVAILABLE"},
  "ranked_candidates": [
    {
      "rank_pos": 1,
      "component_uid": "reservation-service",
      "mechanism_id": "M1_CLIENT_POOL_EXHAUSTION",
      "ranking_score": 0.9142,
      "score_semantics": "uncalibrated_ranking_score",
      "rule_score": 0.9000,
      "coverage": 1.0,
      "corroborating_modalities": 4,
      "contradiction_score": 0.0,
      "supporting_evidence_ids": ["ev_span_pool_01", "ev_prom_pool_02", "ev_log_pool_03", "ev_db_headroom_04"],
      "contradicting_evidence_ids": []
    }
  ],
  "agent_investigation": {
    "agent_status": "COMPLETED",
    "model_name": "qwen2.5:3b-instruct",
    "citations_valid": true,
    "cited_chunk_ids": ["rb-m1-pool-restore:v1.0.0:c0"],
    "operator_summary": "Verified pool checkout saturation in reservation-service (ev_span_pool_01) and ruled out DB lock contention (ev_db_headroom_04)."
  }
}
```

### 2. `POST /api/v1/actions/{action_id}/approval` (Request & `202 Accepted`)
**Request Headers:** `Idempotency-Key: appr-9812a`, `X-CSRF-Token: <token>`
```json
{
  "decision": "APPROVE",
  "action_digest": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
  "expected_resource_version": "48291",
  "reason": "Verified pool-budget headroom and zero DB lock waiters."
}
```
**Response (`202 Accepted`):**
```json
{
  "action_id": "act_01JXYZ0009",
  "state": "AUTHORIZED",
  "approved_by": "op_user_01",
  "approved_at_utc": "2026-12-18T10:03:02Z"
}
```

### 3. `POST /api/v1/internal/verifications` (Signed Verifier Receipt)
**Request Headers:** `Authorization: Bearer <verifier_svc_token>`, `X-AIOps-Signature: hmac-sha256=<hex>`
```json
{
  "receipt_id": "rcpt_01JXYZ0099",
  "action_id": "act_01JXYZ0009",
  "verdict": "VERIFIED_RECOVERY",
  "windows_passed": 3,
  "probe_attempts": 36,
  "probe_successes": 36,
  "probe_p95_ms": 112.4,
  "duplicate_seats": 0,
  "mechanism_cleared": true,
  "guard_metrics_json": {
    "pool_acquire_p95_ms": 3.1,
    "db_blocked_sessions": 0,
    "db_conn_headroom_ratio": 0.72
  },
  "verified_at_utc": "2026-12-18T10:05:10Z"
}
```
