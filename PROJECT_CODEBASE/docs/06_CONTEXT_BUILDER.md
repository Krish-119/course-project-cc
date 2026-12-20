# 06. Context Builder Technical Specification

**Project:** AIOps Root Cause Analysis Using Metrics, Logs and Distributed Traces  
**Role:** The Context Builder (`intelligence-worker/context`) is the single deterministic telemetry normalization and evidence-assembly boundary. Neither the ML Ranker nor the optional LLM Agent ever queries raw telemetry stores directly for primary diagnosis—every decision consumes an **immutable, SHA-256 content-addressed Context Bundle**.

---

## 6.1 Temporal Semantics & Strict Anti-Future Cutoff

To guarantee reproducible offline replay and eliminate data leakage from post-hoc ingestion arrivals, every Context Bundle records four distinct UTC timestamps (ISO-8601, millisecond precision, synchronized against host/container NTP with skew check $\le 500\text{ ms}$):

1. **`event_onset_estimate_utc`:** Estimated timestamp when the earliest correlated SLI breach or change-point began (from Prometheus 30s bucket edge).
2. **`window_start_utc` / `window_end_utc`:** Bounded observation interval (default: 120 seconds ending at the triggering alert window, maximum 300 seconds to bound memory).
3. **`first_seen_utc` (per evidence item):** Timestamp at which the Context Builder actually retrieved the record from Prometheus/Loki/Tempo/K8s/AppDB.
4. **`analysis_cutoff_utc`:** Hard temporal barrier (`alert_time + 15s` ingestion buffer in live mode; `onset + 90s` in fixed-onset benchmark mode). All telemetry queries enforce `timestamp <= analysis_cutoff_utc`. Because raw query responses are compacted into the immutable bundle persisted in MinIO, replaying an incident days later—even after 24h raw telemetry expires—reproduces the **bit-identical** diagnosis.

---

## 6.2 Telemetry Input Schemas & Normalization Contracts

### A. Metrics Adapter (Prometheus HTTP API `/api/v1/query_range`)
- **Bounded Queries:** Fixed allowlisted PromQL templates (never arbitrary user PromQL), 15s step, max 4s timeout.
- **Collected Series per Logical Service:**
  - `http_requests_total{service, route, status_class}` → `rate(...[30s])` (Prometheus `rate()` handles container counter resets automatically).
  - `http_request_duration_seconds_bucket{service, route}` → `histogram_quantile(0.50 / 0.95 / 0.99, ...)`.
  - `db_pool_checked_out_connections{service}` & `db_pool_size_configured{service}`.
  - `db_pool_acquire_duration_seconds_bucket{service}`.
  - `container_cpu_usage_seconds_total` & `container_cpu_cfs_throttled_seconds_total` (cAdvisor).
  - `pg_stat_activity_blocked_sessions`, `pg_stat_activity_active_connections`, `pg_settings_max_connections` (`postgres_exporter` / read-only DB stats view).
- **High-Cardinality Prohibition:** `request_id`, `trace_id`, `seat_id`, and `operation_key` are **strictly forbidden** as Prometheus labels.

### B. Logs Adapter (Loki HTTP API `/loki/api/v1/query_range`)
- **Required Structured JSON Fields (emitted to stdout → OTel Collector → Loki):**
  ```json
  {
    "ts_utc": "2026-12-15T10:01:12.410Z",
    "service": "reservation-service",
    "namespace": "app-workload",
    "pod": "reservation-service-6d7f9-xk2p1",
    "level": "ERROR",
    "operation": "POST /reservations",
    "error_category": "POOL_ACQUIRE_TIMEOUT",
    "outcome": "FAILURE",
    "trace_id": "4bf92f3577b34da6a3ce929d0e0e4736",
    "span_id": "00f067aa0ba902b7",
    "request_id": "req_9a81f2",
    "message": "QueuePool limit of size 2 overflow 0 reached, connection timed out after 2.00s"
  }
  ```
- **Redaction Rule:** Before export, OTel processor strips `Authorization`, `Cookie`, SQL literal bind values, and customer strings.
- **Deduplication Rule:** Multiple log lines sharing `(trace_id, service, error_category)` within one request collapse into **one `event_group_id`**, preventing retry loops or verbose exception stacks from inflating log anomaly scores.
- **Sanitization (Anti-Leakage):** Fault-injection scenario names, fault IDs (`F1`–`F4`), and test-runner headers are strictly prohibited from appearing in application logs.

### C. Traces Adapter (Tempo HTTP API `/api/search` & `/api/traces/{traceID}`)
- **W3C Context Propagation:** `traceparent` header propagated across `booking-gateway → availability-service` and `booking-gateway → reservation-service`.
- **Mandatory Semantic Spans in `reservation-service`:**
  1. `HTTP POST /reservations` (`kind=SERVER`)
  2. `db.pool.acquire` (`kind=INTERNAL`, explicitly wrapping `engine.connect()` / pool checkout **before** SQL begins!)
  3. `db.sql.execute` (`kind=CLIENT`, `db.system=postgresql`, `db.operation=SELECT_FOR_UPDATE / INSERT`)
- **Sampling Cap:** Up to 200 traces per window (deterministic stratified sample: up to 100 errored/slow traces + up to 100 normal traces, preserving the true sampling ratio in `coverage`).

### D. Kubernetes & Release Metadata Adapter (Read-Only K8s API)
- Reads `Deployment`, `ReplicaSet`, `Pod`, `HorizontalPodAutoscaler`, and `Event` objects in `app-workload` only.
- Extracts logical service UID, active container image digest (`sha256:...`), active pool profile ConfigMap hash, replica count (`desired`/`ready`), pod restart delta, and `revision_age_seconds` (using opaque revision digests—never human-readable fault tags!).

---

## 6.3 Correlation, Graph Construction & Edge-Case Handling

1. **Trace-to-Log Join:** Exact join on `(trace_id, span_id)` with fallback join on `(trace_id, service)`.
2. **Metric-to-Component Join:** Join on `(namespace, logical_service, operation, 30s_bucket)`.
3. **Observed Dependency Graph (`NetworkX DiGraph`):**
   - For every pair of spans `(parent, child)` where `parent.service != child.service`, upsert directed edge `parent.service → child.service` with `sample_count`, `error_count`, and `mean_wait_ratio`.
   - For every `CLIENT` span with `db.system == "postgresql"`, upsert directed edge `span.service → app-postgres`.
   - **Missing Server Span Rule:** If a `CLIENT` span to `callee` times out or errors and **no corresponding `SERVER` span** exists in Tempo for that `trace_id`, mark `edge.missing_server_span_count += 1` and label the downstream state `UNKNOWN_SERVER_STATE` (never infer server failure without server-side evidence!).
4. **Freshness & Missing Data:**
   - Each `(component, modality)` records `{expected_samples, received_samples, ingestion_lag_ms, status: "AVAILABLE"|"PARTIAL"|"UNAVAILABLE"|"STALE"}`.
   - Any query exceeding 4s timeout or returning HTTP 5xx logs an entry in `query_failures[]` and sets `status = "UNAVAILABLE"` with `null` feature values (never silently zeroed as "healthy"!).
   - If Prometheus/Loki/Tempo are collectively unreachable (`available_modalities < 2`), emit a separate `MONITORING_DEGRADED` incident rather than an application root-cause diagnosis.
5. **Contradictory Evidence Preservation:**
   - Contradictions are explicitly stored in `contradictions[]` instead of overwritten (e.g., `"reservation-service pool at 100% cap, BUT app-postgres reports 4 active row-lock waiters — pool saturation may be downstream symptom of DB lock"`).

---

## 6.4 Complete Immutable Context Bundle JSON Schema (v1.0)

```json
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "title": "ContextBundleV1",
  "type": "object",
  "required": [
    "schema_version", "incident_id", "app_id", "operation",
    "window_start_utc", "window_end_utc", "analysis_cutoff_utc", "observed_at_utc",
    "trigger_symptom", "workload_context", "baseline_ref",
    "components", "edges", "evidence", "coverage", "contradictions", "query_failures", "context_digest"
  ],
  "properties": {
    "schema_version": { "const": "1.0" },
    "incident_id": { "type": "string" },
    "app_id": { "type": "string" },
    "operation": { "type": "string" },
    "event_onset_estimate_utc": { "type": ["string", "null"], "format": "date-time" },
    "window_start_utc": { "type": "string", "format": "date-time" },
    "window_end_utc": { "type": "string", "format": "date-time" },
    "analysis_cutoff_utc": { "type": "string", "format": "date-time" },
    "observed_at_utc": { "type": "string", "format": "date-time" },
    "clock_skew_ms": { "type": "number" },
    "trigger_symptom": { "type": "string" },
    "workload_context": {
      "type": "object",
      "required": ["offered_rps", "load_tier", "replicas_by_service"],
      "properties": {
        "offered_rps": { "type": "number", "minimum": 0 },
        "load_tier": { "enum": ["low", "med", "high", "out_of_distribution"] },
        "replicas_by_service": { "type": "object", "additionalProperties": { "type": "integer" } },
        "recent_hpa_events": { "type": "array", "items": { "type": "object" } }
      }
    },
    "baseline_ref": { "type": "string" },
    "components": {
      "type": "array",
      "items": {
        "type": "object",
        "required": ["component_uid", "component_type", "image_digest", "pool_profile_id", "revision_age_seconds"],
        "properties": {
          "component_uid": { "type": "string" },
          "component_type": { "enum": ["service", "database"] },
          "image_digest": { "type": ["string", "null"] },
          "pool_profile_id": { "type": ["string", "null"] },
          "revision_age_seconds": { "type": ["integer", "null"] },
          "pod_restarts_window": { "type": "integer" }
        }
      }
    },
    "edges": {
      "type": "array",
      "items": {
        "type": "object",
        "required": ["caller", "callee", "sample_count", "error_count", "mean_wait_ratio", "missing_server_span_rate"],
        "properties": {
          "caller": { "type": "string" },
          "callee": { "type": "string" },
          "sample_count": { "type": "integer" },
          "error_count": { "type": "integer" },
          "mean_wait_ratio": { "type": "number" },
          "missing_server_span_rate": { "type": "number" }
        }
      }
    },
    "evidence": {
      "type": "array",
      "items": {
        "type": "object",
        "required": ["evidence_id", "group_id", "modality", "component_uid", "measure", "unit", "value", "event_utc", "first_seen_utc", "source_ref"],
        "properties": {
          "evidence_id": { "type": "string" },
          "group_id": { "type": "string" },
          "modality": { "enum": ["metric", "log", "trace", "k8s_event", "db_stat"] },
          "component_uid": { "type": "string" },
          "measure": { "type": "string" },
          "unit": { "type": "string" },
          "value": { "type": ["number", "string", "null"] },
          "event_utc": { "type": "string", "format": "date-time" },
          "first_seen_utc": { "type": "string", "format": "date-time" },
          "source_ref": { "type": "string" },
          "trace_id": { "type": ["string", "null"] }
        }
      }
    },
    "coverage": {
      "type": "array",
      "items": {
        "type": "object",
        "required": ["component_uid", "modality", "expected_samples", "received_samples", "lag_ms", "status"],
        "properties": {
          "component_uid": { "type": "string" },
          "modality": { "enum": ["metric", "log", "trace", "db_stat"] },
          "expected_samples": { "type": "integer" },
          "received_samples": { "type": "integer" },
          "lag_ms": { "type": ["number", "null"] },
          "status": { "enum": ["AVAILABLE", "PARTIAL", "UNAVAILABLE", "STALE"] }
        }
      }
    },
    "contradictions": {
      "type": "array",
      "items": {
        "type": "object",
        "required": ["code", "description", "supporting_ids", "contradicting_ids"],
        "properties": {
          "code": { "type": "string" },
          "description": { "type": "string" },
          "supporting_ids": { "type": "array", "items": { "type": "string" } },
          "contradicting_ids": { "type": "array", "items": { "type": "string" } }
        }
      }
    },
    "query_failures": { "type": "array", "items": { "type": "object" } },
    "context_digest": { "type": "string", "pattern": "^sha256:[a-f0-9]{64}$" }
  }
}
```

---

## 6.5 Immutable Snapshot Storage & Reproducible Replay

- **Canonical Hashing:** Serialize the bundle (excluding `context_digest`) using RFC 8785 canonical JSON (`sort_keys=True, separators=(",", ":")`), compute `sha256`, attach as `context_digest`, gzip-compress, and upload to MinIO at `s3://aiops-evidence/bundles/{incident_id}/{context_digest}.json.gz`.
- **Retention:** Raw Prometheus/Loki/Tempo telemetry rotates at **24 hours** (protecting laptop disk); compact redacted Context Bundles (~15–60 KB gzipped) persist in MinIO + `ops_db` metadata for **30 days** (full grading period).
- **Replay Command:** `python -m platform.worker.replay --bundle-uri s3://... --model-version <id>` re-runs the exact feature extractor, NetworkX graph, and ranker offline without touching Prometheus/Loki/Tempo, asserting byte-identical `ranked_candidates` and `decision`.

---

## 6.6 Illustrative Walkthrough: Why Metrics Alone Misdiagnose vs. Multimodal Context

*(Explicitly illustrative scenario — NOT a measured experiment result)*

Suppose a long-running transaction holds an exclusive row lock on hot seat rows in `app-postgres` (**True Cause: F3 / `M4_DB_LOCK_CONTENTION`**):

1. **What Metrics Alone See:**
   - `booking-gateway` p95 latency jumps from 80ms → 2,400ms; 504 error rate spikes to 35%.
   - `reservation-service` p95 latency jumps to 2,350ms, AND its SQLAlchemy connection pool (`db_pool_checked_out_connections`) hits **100% saturation** because in-flight requests are stuck waiting on PostgreSQL!
   - **Metrics-Only Mistake:** A metrics-only detector sees `reservation-service` pool at 100% cap and high latency, misdiagnosing `M1_CLIENT_POOL_EXHAUSTION`. If acted upon, enlarging the client pool dumps *more* blocked connections onto the locked database—**making the outage worse**.
2. **What Multimodal Context (Traces + Logs + DB Wait Stats) Reveals:**
   - **Traces (early impaired requests):** `db.pool.acquire` completes in **2ms**, while `db.sql.execute` (`SELECT ... FOR UPDATE`) hangs for **2,280ms** (`pool_vs_sql_ratio = 0.001`).
   - **DB-Side Stats (`pg_stat_activity`):** Reports `pg_blocked_sessions = 8` with `wait_event_type = 'Lock'`, `wait_event = 'transactionid'`.
   - **Logs:** Correlated `DB_LOCK_WAIT_TIMEOUT` events linked to the exact stalled `trace_id`s.
   - **Context Builder Contradiction Entry:** Records `CONTRADICTION_POOL_FULL_UNDER_DB_LOCK`, triggering `contradiction_penalty = 1.0` on `M1_CLIENT_POOL_EXHAUSTION` and boosting `M4_DB_LOCK_CONTENTION` to Rank 1 → **Blocks unsafe pool enlargement and safely escalates DB lock contention**.
