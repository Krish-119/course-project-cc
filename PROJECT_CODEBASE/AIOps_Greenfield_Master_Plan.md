# AIOps Root Cause Analysis Using Metrics, Logs and Distributed Traces

## Greenfield Master Plan Index & Executive Summary

**Version:** 2.0 (Supersedes 9 December 2026 Draft)  
**Date:** 10 December 2026  
**Confirmed Project Envelope:** 2 Students · **₹0 Budget** · Working Demo by **20 December 2026** · Final Delivery by **23 December 2026**  
**Status:** Specification Complete — Ready for User Verification before **Phase 0 (`FT-01`)** Implementation

---

## 1. Consolidated Engineering Decision Summary

This greenfield AIOps platform implements the complete **Observe → Detect → Investigate → Diagnose → Remediate → Verify** lifecycle on local Kubernetes (**KIND v1.31+ with Calico CNI + MinIO S3-compatible storage**) at **₹0 monetary cost**, evaluated on a minimal purpose-built **Seat Reservation** distributed workload (`booking-gateway → availability-service → reservation-service → app-postgres`).

| Pillar | Finalized Decision | Justification & Exclusion Note |
|---|---|---|
| **Telemetry & Context** | OTel Collector + Prometheus + Loki (OTLP) + Tempo (monolithic) + MinIO SHA-256 Context Bundles (24h raw / 30d bundle retention) | Full multimodal correlation (`db.pool.acquire` vs. `db.sql.execute`, W3C traces, deduped logs) within ~6.8 GiB peak RAM. Excludes ELK & default Grafana pod. |
| **AI / ML Core (CPU-Only)** | Robust Median/MAD + **Isolation Forest** (Layer 1) → **NetworkX** child-wait dampening (Layer 4) → **18-Feature L2 Logistic Regression** + Deterministic Expert Rules + Formal Abstention Gate (Layer 5) | Scale-invariant under HPA, trains cleanly on $N=24$ dev runs, 100% auditable. Excludes GNNs/Autoencoders/LSTMs (overfitting & HPA rigidity). |
| **Hybrid RAG & Local LLM** | **PostgreSQL 16 FTS + `pgvector` HNSW** (`BAAI/bge-small-en-v1.5`, 384-d ONNX CPU) + Optional Non-Blocking **Local Ollama `qwen2.5:3b-instruct`** bounded 4-step read-only agent | Mirrors Dynatrace/Datadog/Azure industry separation at ₹0 cost. Excludes separate vector DBs, paid LLM APIs, and multi-agent LLM bloat. Core loop runs 100% if Ollama is offline. |
| **Safe Remediation & Verification** | 2 auto-eligible actions (`RESTORE_POOL_PROFILE`, `ROLLBACK_IMAGE_DIGEST`) + 1 approval-only temporary mitigation (`CONTROLLED_ROLLING_RESTART`) + escalate `M4` + abstain `M5`; Pool Budget Check + K8s 1.30+ **CEL `ValidatingAdmissionPolicy`** + Independent **`recovery-verifier`** | Zero LLM write/shell permissions; prevents unsafe pool enlargement under DB locks and proves real seat-reservation recovery with 0 duplicate bookings. |
| **Platform Services** | **5 Deployables:** `operations-api`, `intelligence-worker`, `recovery-executor`, `recovery-verifier`, `operations-console` (React/TS, 3 routes) | Coordinated via PostgreSQL `SKIP LOCKED` durable queues. Excludes Kafka, RabbitMQ, Redis, Celery, and Istio/Linkerd service mesh. |

---

## 2. Complete Specification Document Map

Read [`AIOps_Greenfield_Final_Engineering_Plan.md`](AIOps_Greenfield_Final_Engineering_Plan.md) for the consolidated 26-section master specification and 13 executive answers, or inspect any detailed engineering contract below:

| File | Specification Contents |
|---|---|
| [`AIOps_Greenfield_Final_Engineering_Plan.md`](AIOps_Greenfield_Final_Engineering_Plan.md) | Consolidated 26-section implementation-ready final plan + 13 executive answers + Readiness Verdict |
| [`docs/01_PROJECT_SCOPE.md`](docs/01_PROJECT_SCOPE.md) | Confirmed constraints (2 students, ₹0, Dec 20–23), mandatory vs. simplified vs. excluded scope, prior plan audit resolution |
| [`docs/02_LITERATURE_REVIEW.md`](docs/02_LITERATURE_REVIEW.md) | Verified industry architecture analysis (Dynatrace Intelligence, Datadog Bits AI, Azure SRE Agent) + 15 verified research papers |
| [`docs/03_RESEARCH_GAP_MATRIX.md`](docs/03_RESEARCH_GAP_MATRIX.md) | 15-paper research-to-implementation traceability matrix, primary contribution, and null/alternative hypotheses ($H_0/H_1$) |
| [`docs/04_SYSTEM_ARCHITECTURE.md`](docs/04_SYSTEM_ARCHITECTURE.md) | Exact 5 platform services, protocols, retries, timeouts, health checks, and 4 Mermaid architecture/sequence/deployment diagrams |
| [`docs/05_AI_ML_ARCHITECTURE.md`](docs/05_AI_ML_ARCHITECTURE.md) | 10-component hybrid AI pipeline, algorithm comparisons, exact 18-d feature vector, ranking math, pseudocode, abstention gate, JSON examples |
| [`docs/06_CONTEXT_BUILDER.md`](docs/06_CONTEXT_BUILDER.md) | Temporal cutoffs, span math, log deduplication, complete `ContextBundleV1` JSON Schema, replay CLI, metrics-vs-multimodal walkthrough |
| [`docs/07_RAG_AND_AGENT_DESIGN.md`](docs/07_RAG_AND_AGENT_DESIGN.md) | Explicit RAG/LLM decisions, PG FTS + `pgvector` RRF design, Ollama `qwen2.5:3b` profile, bounded 4-step state machine, 7 read-only tools |
| [`docs/08_SOFTWARE_REQUIREMENTS.md`](docs/08_SOFTWARE_REQUIREMENTS.md) | RBAC actors, Functional Requirements (`FR-01`–`FR-20`), Non-Functional Requirements (`NFR-01`–`NFR-12`), 3-route Console UX |
| [`docs/09_BUSINESS_RULES.md`](docs/09_BUSINESS_RULES.md) | Formal Business Rules Register (`BR-01`–`BR-24`) with exact conditions, expected deterministic behaviors, and acceptance tests |
| [`docs/10_DATABASE_DESIGN.md`](docs/10_DATABASE_DESIGN.md) | Mermaid ER diagram, full executable PostgreSQL 16 + `pgvector` SQL DDL (`app_db` & `ops_db`), partial unique indexes, `SKIP LOCKED` claims |
| [`docs/11_API_SPECIFICATION.md`](docs/11_API_SPECIFICATION.md) | Complete `/api/v1` endpoint inventory (27 routes), RBAC map, idempotency/pagination/error contracts, JSON payloads |
| [`docs/12_CLOUD_INFRASTRUCTURE.md`](docs/12_CLOUD_INFRASTRUCTURE.md) | Honest IaaS/PaaS/SaaS classification, KIND v1.31+ (Calico), NetworkPolicy, HPA, MinIO, backup/restore, 8 GB/16 GB/32 GB capacity estimates |
| [`docs/13_REMEDIATION_AND_SECURITY.md`](docs/13_REMEDIATION_AND_SECURITY.md) | Mechanism catalogue (`M1`–`M5`), Pool Budget equation, executable K8s RBAC + CEL `ValidatingAdmissionPolicy`, verifier protocol, threat model |
| [`docs/14_EXPERIMENT_AND_TEST_PLAN.md`](docs/14_EXPERIMENT_AND_TEST_PLAN.md) | Seat Reservation workload contract, `F1`–`F4` & `C1`–`C5` scenarios, 10-day experiment matrix, ablations, Wilson CIs, acceptance criteria |
| [`docs/15_ARCHITECTURE_DECISIONS.md`](docs/15_ARCHITECTURE_DECISIONS.md) | Architecture Decision Register (`ADR-01`–`ADR-16`) + 4 Mandatory Feasibility Tests (`FT-01`–`FT-04`) with explicit PASS/FAIL gates |
| [`docs/16_IMPLEMENTATION_ROADMAP.md`](docs/16_IMPLEMENTATION_ROADMAP.md) | Greenfield repository layout, version-locking & CI policy, Day 1–13 two-student schedule, and exact Phase 0 First Implementation Task |
| [`docs/17_RISK_AND_ASSUMPTION_REGISTER.md`](docs/17_RISK_AND_ASSUMPTION_REGISTER.md) | 12-dimension adversarial review, reversible assumptions (`ASM-01`–`ASM-04`), and justified explicit exclusions ("What We Are NOT Using") |

---

## 3. Next Step After Verification

Once you have reviewed and verified these specifications, start **Phase 0 (`FT-01`)** only—implementing the 3-service Seat Reservation workload, OTel instrumentation, `app_db` idempotent schema, and F1/F3 separation test as defined in [`docs/16_IMPLEMENTATION_ROADMAP.md`](docs/16_IMPLEMENTATION_ROADMAP.md#164-exact-first-implementation-task-phase-0--ready-after-spec-verification).
