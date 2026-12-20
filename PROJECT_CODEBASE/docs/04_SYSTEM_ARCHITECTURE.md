# 04. System Architecture & Microservice Specifications

**Project:** AIOps Root Cause Analysis Using Metrics, Logs and Distributed Traces  
**Architectural Principle:** Strict separation between **Monitored Test Workload** (`app-workload`), **Observability Backends** (`aiops-observability`), and **AIOps Platform Services** (`aiops-platform`), using the smallest practical set of deployable services with **zero message brokers** and **zero separate vector databases**.

---

## 4.1 Exact Deployable Service Inventory

We deploy **5 independent AIOps platform services** (distinct from internal logical modules), **3 monitored workload services + 1 App DB**, and **1 compact observability stack**.

### A. AIOps Platform Services (`aiops-platform` namespace) — 5 Deployables

| # | Service Name | Technology | Purpose & Internal Modules | DB Ownership | Scaling & Failure Isolation |
|---|---|---|---|---|---|
| 1 | **`operations-api`** | Python 3.12, FastAPI, SQLAlchemy 2.x async, `asyncpg`, Pydantic v2 | External & internal REST API (`/api/v1`), JWT/session RBAC auth, policy/mode CRUD, incident lifecycle state machine, manual analysis enqueue, approval endpoints, verified-receipt ingestion, Alembic schema migrations. | **Owner** of `ops_db` schema (PostgreSQL 16 + `pgvector`). | Stateless; 1 replica (scalable to 2). API crash leaves queued jobs & in-flight actions intact in `ops_db`. |
| 2 | **`intelligence-worker`** | Python 3.12, `scikit-learn`, `NetworkX`, `fastembed` (ONNX), `httpx`, `psycopg`/asyncpg | **Logical Modules:** (a) Continuous SLI & Anomaly Detector (MAD + Isolation Forest), (b) Context Builder (Prom/Loki/Tempo/K8s/AppDB-RO parallel fetch + MinIO bundle writer), (c) Dependency Graph Builder, (d) 18-Feature Mechanism Ranker (L2 Logistic + Expert Rules + Abstention Gate), (e) Hybrid RAG Retriever (`pgvector` + FTS), (f) Optional Bounded Ollama Investigation Agent, (g) Action Proposal Planner. | Read/Write jobs, analyses, candidates, evidence, knowledge_chunks, proposed actions in `ops_db`. **Strictly READ-ONLY** on K8s API, telemetry stores, and `app_db` wait views. | 1 replica (supports N via `SKIP LOCKED` leases). Crash mid-job triggers automatic lease expiry & idempotent retry after 60s. |
| 3 | **`recovery-executor`** | Python 3.12, `kubernetes` Python client, `asyncpg` | Isolated minimal actuator: polls `actions` table (`SKIP LOCKED`), re-validates live preconditions, policy expiry, emergency kill switch, and **Pool Connection Budget**, executes conditional K8s Deployment patch (`resourceVersion` check), reconciles rollout generation, handles compensating revert if DB pressure worsens. | Read/Write `actions` & `audit_events` in `ops_db`. **ONLY service with K8s write RBAC** (narrowly scoped + enforced by `ValidatingAdmissionPolicy`). | Strictly **1 replica** (single active writer + DB partial unique lock per target). Crash after K8s write reconciles live state via read-back on restart. |
| 4 | **`recovery-verifier`** | Python 3.12, `httpx`, `asyncpg` | Independent recovery oracle: polls `actions` in `OBSERVED` state, runs fresh synthetic seat reservations & durable read-backs against `booking-gateway` over 3 consecutive 30s windows (≥30 attempts), queries read-only seat-uniqueness ledger view in `app_db`, verifies mechanism metric clearance, submits HMAC-signed verification receipt to `operations-api`. | Writes via signed internal API (`POST /api/v1/internal/verifications`); Read-only `vw_seat_integrity` on `app_db`. **Zero access to evaluator ground-truth labels.** | 1 replica. Failure marks action `VERIFICATION_INCONCLUSIVE` rather than falsely declaring recovery. |
| 5 | **`operations-console`** | React 18, TypeScript 5, Vite, Tailwind CSS, Nginx static server | Professional SRE Operations UI: 3 core routes (`Overview`, `Incident Workspace`, `Evaluation Scorecard`). Communicates **exclusively** with `operations-api` via `/api/v1`. | None (stateless frontend). | Stateless; 1 replica. UI downtime has zero effect on detection, diagnosis, remediation, or verification. |

*(Optional Local LLM Sidecar/Host Service: **Ollama** serving `qwen2.5:3b-instruct` runs as a host-local process on `host.docker.internal:11434` or optional pod on 16 GB+ machines—never a hard dependency of any of the 5 core services.)*

### B. Monitored Test Workload (`app-workload` namespace) — 3 Services + App DB

| Service | Tech | Responsibility |
|---|---|---|
| **`booking-gateway`** | FastAPI + OTel | Public workload ingress (`POST /reservations`, `GET /reservations/{id}`, `GET /availability`). Calls `availability-service`, then `reservation-service`. Target of **Kubernetes HPA (1→3 replicas)**. |
| **`availability-service`** | FastAPI + OTel | Advisory seat check with **read-only** `app_db` credentials. Subject to F2 release regression tests. |
| **`reservation-service`** | FastAPI + OTel + SQLAlchemy pool instrumentation | Sole writer to `app_db` with explicit `db.pool.acquire` & `db.sql.execute` spans, row locking (`SELECT ... FOR UPDATE`), and idempotent `(event_id, seat_id)` + `operation_key` transactions. Subject to F1 (pool profile) & F2 (image regression). |
| **`app-postgres`** | PostgreSQL 16 (`StatefulSet` + PVC) | Dedicated workload database (seats & reservations). Completely separate process/PVC from `ops-postgres`. |

### C. Observability & Storage Infrastructure (`aiops-observability` namespace)

- **`otel-collector`** (OpenTelemetry Collector Contrib): Receives OTLP/gRPC (`4317`) & OTLP/HTTP (`4318`) traces and logs; exports traces → Tempo, logs → Loki; enforces memory limiter & batch processor.
- **`prometheus`**: Scrapes workload `/metrics`, `postgres_exporter` (for `app-postgres`), `kube-state-metrics`, kubelet/cAdvisor, and platform metrics (24h retention, 15s scrape interval).
- **`loki`** (Single-binary mode, native OTLP ingest, 24h retention, PVC).
- **`tempo`** (Monolithic mode, OTLP ingest, 24h retention, PVC).
- **`ops-postgres`** (PostgreSQL 16 + `pgvector` extension, dedicated PVC, owns all AIOps state + RAG vectors + durable job/action queues).
- **`minio`** (Single-node S3-compatible object storage, ₹0, dedicated PVC, stores versioned immutable SHA-256 incident context bundles, model artifacts, and `pg_dump` backups).
- **`metrics-server`** + **`kube-state-metrics`**: Standard cluster state & CPU metrics for HPA and K8s state monitoring.

---

## 4.2 Communication Protocols, Durability, Retries & Health Checks

| Link | Protocol | Auth | Timeout | Retry Policy | Justification |
|---|---|---|---|---|---|
| Console ↔ `operations-api` | HTTPS / REST JSON (`/api/v1`) | HttpOnly SameSite JWT cookie + CSRF header (or Bearer token) | Read 5s, Mutation 10s | GET: 1 retry on 503; Mutations: idempotency key (`Idempotency-Key` header) | Simple, debuggable, standard web SPA contract; polling every 5s avoids SSE complexity in v1. |
| `operations-api` ↔ `intelligence-worker` | **PostgreSQL Durable Queue** (`analysis_jobs` table) | Scoped DB role (`ops_worker`) | Lease: 60s (heartbeat every 20s) | Max 3 attempts with exponential backoff (15s, 45s, 90s) → `DEAD_LETTER` | Eliminates Kafka/Redis (~600 MB RAM saved) while guaranteeing crash recovery and ACID job creation. |
| `intelligence-worker` ↔ Telemetry (Prom/Loki/Tempo) | Internal HTTP/JSON (ClusterIP) | Private NetworkPolicy + read-only scoped endpoints | 4s per backend query (parallel `asyncio.gather`) | 1 fast retry (500ms backoff) on transport error; timeout marks modality `PARTIAL`/`UNAVAILABLE` | Bounded latency; never blocks Context Builder if one telemetry store is degraded. |
| `intelligence-worker` ↔ Ollama (Optional) | HTTP/JSON (`POST /api/chat`) | Local loopback / private network | Hard total budget: 25s (6s/turn) | 0 retries on timeout → immediate fallback to Core ML diagnosis (`UNAVAILABLE_FALLBACK`) | Preserves hard non-blocking guarantee. |
| `intelligence-worker` → `recovery-executor` | **PostgreSQL Durable Action Queue** (`remediation_actions` table) | Scoped DB role (`ops_executor`) | Action lease: 120s; K8s rollout timeout: 120s | Max 1 reconciled resubmission *only* after live K8s read-back proves prior write was not applied | Prevents duplicate mutations on lost acknowledgments (STRATUS TNR discipline). |
| `recovery-executor` → Kubernetes API | HTTPS (K8s REST API) | Dedicated ServiceAccount (`aiops-executor-sa`) + `ValidatingAdmissionPolicy` | 10s per API call | Re-read on HTTP `409 Conflict` (`resourceVersion` mismatch); abort if unrelated release changed | Enforces optimistic concurrency and field-level admission safety. |
| `recovery-verifier` → `operations-api` | Internal HTTPS REST (`POST /api/v1/internal/verifications`) | HMAC-SHA256 signed receipt + nonce + service token | 5s | Up to 3 retries with identical `receipt_id` (idempotent upsert) | Ensures tamper-evident, independent verification proof. |

### Standard Health Checks (All 5 Platform & 3 Workload Services)

- **`GET /health/live`:** Pure process liveness (returns `200 OK` if event loop responds; **never** checks downstream DB/network to prevent cascading restart storms).
- **`GET /health/ready`:** Readiness check verifying required local DB connection (`SELECT 1`) and critical schema compatibility (returns `503` until ready).
- **Resource Limits (Default Local K8s):** Explicitly bounded per pod in [12_CLOUD_INFRASTRUCTURE.md](12_CLOUD_INFRASTRUCTURE.md) so no single service can OOM-kill the cluster.

---

## 4.3 Complete Architecture Diagrams

### Diagram 1: System Context & Trust Boundary Architecture

```mermaid
flowchart LR
  subgraph External["External / Operator Boundary"]
    Op["SRE / Faculty Browser"]
    Load["External Load & Fault Runner\n(Private Ground-Truth Store)"]
  end

  subgraph IngressLayer["Ingress + TLS"]
    Ing["NGINX Ingress Controller"]
  end

  subgraph WorkloadNS["Namespace: app-workload"]
    GW["booking-gateway\n(HPA 1..3)"]
    AV["availability-service"]
    RS["reservation-service"]
    AppDB[("app-postgres\nPostgreSQL 16")]
  end

  subgraph ObsNS["Namespace: aiops-observability"]
    OTel["otel-collector"]
    Prom[("Prometheus")]
    Loki[("Loki")]
    Tempo[("Tempo")]
    MinIO[("MinIO S3\nBundles & Backups")]
  end

  subgraph PlatformNS["Namespace: aiops-platform"]
    UI["operations-console"]
    API["operations-api"]
    OpsDB[("ops-postgres\nPG 16 + pgvector")]
    Worker["intelligence-worker"]
    Exec["recovery-executor\n(Scoped K8s SA)"]
    Verif["recovery-verifier"]
    LLM["Optional Ollama\nqwen2.5:3b"]
  end

  K8s["Kubernetes API +\nValidatingAdmissionPolicy"]

  Op --> Ing --> UI --> API
  Load --> Ing --> GW
  GW --> AV --> AppDB
  GW --> RS --> AppDB
  GW -. OTLP .-> OTel
  AV -. OTLP .-> OTel
  RS -. OTLP .-> OTel
  OTel --> Loki
  OTel --> Tempo
  Prom -. scrape .-> GW
  Prom -. scrape .-> AV
  Prom -. scrape .-> RS
  Prom -. exporter .-> AppDB
  API <--> OpsDB
  Worker <--> OpsDB
  Worker --> Prom
  Worker --> Loki
  Worker --> Tempo
  Worker --> MinIO
  Worker -. Read-Only .-> K8s
  Worker -. Optional .-> LLM
  Exec <--> OpsDB
  Exec -->|Conditional Patch| K8s
  K8s -->|Rollout| WorkloadNS
  Verif -->|Synthetic Probe| GW
  Verif -. RO View .-> AppDB
  Verif -->|Signed Receipt| API
```

### Diagram 2: End-to-End Closed-Loop Sequence (Detect → Diagnose → Remediate → Verify)

```mermaid
sequenceDiagram
  participant Client as Load Driver / User
  participant App as Reservation Workload
  participant Obs as Prom / Loki / Tempo
  participant Worker as intelligence-worker
  participant DB as ops-postgres (pgvector)
  participant LLM as Optional Ollama Agent
  participant Exec as recovery-executor
  participant K8s as K8s API + Admission
  participant Verif as recovery-verifier

  Client->>App: POST /reservations (normal rate)
  App-->>Client: 504 Timeout (pool exhaustion)
  App->>Obs: Metrics, Logs, OTel Spans (db.pool.acquire)
  Worker->>Obs: Poll SLI & MAD/IF detector (30s window)
  Worker->>DB: Create/Coalesce Incident + Claim analysis_job
  Worker->>Obs: Parallel bounded fetch (strict analysis_cutoff)
  Worker->>Worker: Build Context + NetworkX Graph + 18-Feature Ranker
  Worker->>DB: Hybrid RAG Search (FTS + pgvector HNSW)
  opt Ollama Available (<25s budget)
    Worker->>LLM: Bounded 4-step Hypothesis Investigation (Read-Only Tools)
    LLM-->>Worker: Evidence-cited Hypothesis Report (JSON)
  end
  Worker->>DB: Commit immutable Analysis + Propose RESTORE_POOL_PROFILE
  Exec->>DB: Claim Action (SKIP LOCKED + target lock)
  Exec->>Exec: Verify Policy Expiry + Kill Switch + Pool Connection Budget
  Exec->>K8s: Conditional Patch (resourceVersion + allowed pool ConfigMap)
  K8s-->>Exec: ValidatingAdmissionPolicy PASS -> Rollout Observed
  Exec->>DB: Mark Action OBSERVED
  Verif->>App: 3x30s fresh synthetic reservations + durable read-back
  Verif->>App: Check seat-uniqueness ledger view + pool wait clearance
  Verif->>DB: Submit HMAC-signed VERIFIED_RECOVERY receipt
  Worker->>DB: Close Incident + Index Verified Incident Summary in RAG
```

### Diagram 3: Intelligence Worker Internal Component Architecture

```mermaid
flowchart TD
  Trigger["SLI Breach / Manual Job"] --> CB["Context Builder\n(Parallel Fetch + Normalization + Cutoff)"]
  CB --> Bundle["Immutable Snapshot\n(SHA-256 -> MinIO)"]
  CB --> Graph["NetworkX Dependency Graph\n(Child-Wait Dampening)"]
  CB --> Feat["18-Feature Extractor\n(Leak-Free per Component-Mechanism Pair)"]
  Graph --> Feat
  Feat --> Rules["Deterministic Expert Rules\n(Baseline)"]
  Feat --> ML["L2 Logistic Mechanism Ranker\n(Primary ML)"]
  ML --> Gate{"Abstention Gate\nCoverage & Margin Check"}
  Gate -->|Pass| RAG["Hybrid RAG Retriever\n(PG FTS + pgvector RRF)"]
  Gate -->|Fail| Abstain["INSUFFICIENT_EVIDENCE\n(No Write)"]
  RAG --> Agent{"Optional Ollama Agent\n(Bounded 4-Step Loop)"}
  Agent -->|Success| Enrich["Grounded Hypothesis Report\n(Validated evidence_ids)"]
  Agent -->|Offline/Timeout| Fallback["Deterministic Explanation\n(UNAVAILABLE_FALLBACK)"]
  Enrich --> Plan["Remediation Planner\n(Typed Action Intent)"]
  Fallback --> Plan
```

### Diagram 4: Local Cloud-Native Kubernetes Deployment Topology

```mermaid
flowchart TB
  subgraph Host["Student Workstation (Linux / WSL2 + Docker, 16 GB Rec / 8 GB Min)"]
    OllamaHost["Optional Ollama Process\n(qwen2.5:3b Q4_K_M, ~2.0 GB)"]
    RunnerHost["Experiment Runner & Private Oracle\n(Outside Cluster RBAC)"]
    subgraph KIND["KIND v1.31+ / K3s Cluster"]
      subgraph NS1["app-workload (NetworkPolicy Restricted)"]
        P1["booking-gateway (1..3 pods, HPA)"]
        P2["availability-service (1 pod)"]
        P3["reservation-service (1 pod)"]
        P4["app-postgres (StatefulSet + PVC)"]
      end
      subgraph NS2["aiops-observability"]
        P5["otel-collector + prometheus + loki + tempo + minio (PVCs)"]
      end
      subgraph NS3["aiops-platform"]
        P6["operations-api + operations-console"]
        P7["intelligence-worker + recovery-executor + recovery-verifier"]
        P8["ops-postgres + pgvector (StatefulSet + PVC)"]
      end
    end
  end
  RunnerHost -->|HTTP Load| P1
  P7 -. Optional HTTP .-> OllamaHost
```
