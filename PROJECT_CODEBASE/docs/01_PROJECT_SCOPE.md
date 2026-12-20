# 01. Project Scope, Constraints & Plan Review Resolution

**Project:** AIOps Root Cause Analysis Using Metrics, Logs and Distributed Traces  
**Document Status:** Finalized Specification (Pre-Implementation Verification)  
**Target Environment:** Greenfield Repository (`c:\Users\ariha\Desktop\cc lab\course project`)  
**Last Updated:** 10 December 2026

---

## 1.1 Mandatory Project Context & Constraints

This document defines the exact scope, non-negotiable constraints, and resolved engineering defects inherited from prior planning drafts. This is a **100% greenfield implementation**; no unrelated legacy applications, repositories, or external project archives are inspected, reused, or referenced.

| Constraint Dimension | Confirmed Value | Engineering Impact |
|---|---|---|
| **Academic Course** | Cloud Computing Course Project | Cloud-native orchestration, networking, storage, autoscaling, backup/restore, and security are first-class grading requirements alongside AI/ML. |
| **Team Size** | **2 Students** (with AI-assisted engineering via Antigravity & Codex) | Must avoid unnecessary microservices, message brokers, and bespoke distributed infrastructure. Every deployable unit must justify its operational cost. |
| **Monetary Budget** | **₹0 strictly** | Zero paid cloud VMs (no AWS EC2/EKS/RDS bills), zero paid LLM APIs, zero paid SaaS tools. 100% open-source, local-first stack. |
| **Working Demo Deadline** | **20 December 2026** (10 calendar days from 10 Dec 2026) | Replaces the unfeasible 6-week plan with a compressed, phase-gated 10-day sprint prioritizing the complete Observe → Detect → Investigate → Diagnose → Remediate → Verify loop. |
| **Final Delivery Window** | **21–23 December 2026** (3 calendar days) | Reserved exclusively for held-out blind evaluation experiments, ablation tables, report finalization, and live defense rehearsal. |
| **Infrastructure Target** | **Local Kubernetes (KIND v1.31+ or K3s)** on Docker/WSL2/Linux | Provides genuine Kubernetes API, DNS, Ingress, NetworkPolicy, RBAC, ValidatingAdmissionPolicy, Metrics Server, HPA, and PVCs at ₹0 cost. Free cloud hosts are considered *only* if zero-charge and risk-free without card overages. |
| **Product Boundary** | **AIOps Platform = Product**; Distributed Seat Reservation App = Monitored Test Workload | The AIOps platform core is workload-agnostic via an application adapter contract; the 3-service reservation workload exists solely to produce controllable, verifiable telemetry and mechanism-level failures. |

---

## 1.2 Mandatory Operational Lifecycle & Core Capabilities

The platform MUST execute and demonstrate the full six-stage closed operational loop:

```mermaid
flowchart LR
  O["1. Observe\n(OTel Metrics, Logs, Traces + K8s/DB)"] --> D["2. Detect\n(SLI Breach + MAD + Isolation Forest)"]
  D --> I["3. Investigate\n(Context Builder + Graph + Optional LLM/RAG)"]
  I --> DG["4. Diagnose\n(18-Feature Mechanism Ranker + Abstention Gate)"]
  DG --> R["5. Remediate\n(Typed Action + Policy + K8s Admission Guard)"]
  R --> V["6. Verify\n(Independent Synthetic Probe + Integrity Oracle)"]
```

### Mandatory Features (Must Ship by 20 December 2026)

1. **Real Multimodal Telemetry:** OpenTelemetry W3C distributed traces, structured JSON logs with `trace_id`/`span_id`, and Prometheus RED + DB + resource metrics (zero mocked telemetry).
2. **Dual AI/ML Anomaly Detection:** Workload-conditioned Robust Median/MAD statistical baseline *and* CPU-friendly **Isolation Forest** (`scikit-learn`) evaluated head-to-head.
3. **Context Builder & Immutable Snapshots:** Time-aligned telemetry retrieval with strict `analysis_cutoff`, explicit `db.pool.acquire` vs. `db.sql.execute` span math, log deduplication, missing-data/contradiction tracking, and SHA-256 content-addressed snapshots persisted to S3-compatible MinIO.
4. **Dependency & Fault Propagation Analysis:** Dynamic observed directed call graph (NetworkX) + parent-child self-time vs. child-wait decomposition to prevent blaming slow upstream callers.
5. **Failure-Mechanism-Level Diagnosis:** Distills incidents into `Symptom → Affected Component → Originating Component → Failure Mechanism → Probable Underlying Cause` using an L2-Regularized Logistic Regression ranker (18 leak-free features) benchmarked against a deterministic Expert Rule baseline, with honest abstention (`INSUFFICIENT_EVIDENCE`).
6. **Evidence-Based AI Investigation:** Bounded read-only investigation state machine testing 2–3 competing hypotheses against frozen telemetry and citing exact `evidence_id`s.
7. **Zero-Budget Hybrid RAG + Optional Local LLM:** PostgreSQL 16 native FTS + `pgvector` HNSW (`BAAI/bge-small-en-v1.5`, 384-d, ONNX CPU) over approved runbooks, failure-mechanism catalogue, and verified past incidents, paired with an optional non-blocking local **Ollama `qwen2.5:3b-instruct`** agent. Core RCA and remediation MUST operate at 100% capability when Ollama is offline.
8. **Safe Automated Remediation:** Two fully autonomous typed actions (`RESTORE_POOL_PROFILE`, `ROLLBACK_IMAGE_DIGEST`) + one approval-gated temporary mitigation (`CONTROLLED_ROLLING_RESTART`), enforced by least-privilege RBAC, Kubernetes 1.30+ native `ValidatingAdmissionPolicy` (CEL), deterministic pool-connection budget verification, and transactional action journaling.
9. **Independent Recovery Verification:** Dedicated Recovery Verification Worker executing real synthetic seat reservations, durable read-backs, seat-uniqueness ledger checks, and mechanism-clearance confirmation.
10. **Cloud-Native Kubernetes Engineering:** Multi-namespace topology, default-deny `NetworkPolicy`, Ingress/TLS, Metrics Server + HPA (Gateway 1→3 replicas), PVCs, MinIO object storage, `pg_dump` backup/restore to fresh volume, and GitHub Actions CI.
11. **Professional Operations Console:** React + TypeScript SPA with 3 focused routes (Operations Overview, Incident Workspace with unified timeline/evidence/agent trail/action controls, and Evaluation Scorecard).
12. **Research-Backed Evaluation:** 15 verified papers, traceability matrix, blinded held-out experiments, signal/model/LLM-RAG ablations, and Wilson confidence intervals.

---

## 1.3 Simplifications for the 10-Day Timeline vs. Explicit Exclusions

### Deliberate Simplifications (To Hit 20 Dec Safely Without Compromising Quality)

| Area | Original 6-Week Draft | Compressed 10-Day Decision | Rationale & Reversibility |
|---|---|---|---|
| **Cloud Provisioning** | Paid AWS EC2 `m6i.xlarge` + EBS + S3 (~$5–15) | Local **KIND v1.31+ / K3s + MinIO** (₹0) + Terraform/Kustomize overlay kept portable | Meets ₹0 hard constraint with zero card risk; identical Kubernetes/S3 APIs. |
| **Experiment Volume** | 76 runs (~15 cluster-hours) | **24 dev episodes + 16 blind held-out + 2 healthy hrs + 8 live policy triples** (~4–5 hrs total) | Fits comfortably in Dec 21–22 while preserving strict run-level splitting and Wilson CIs. |
| **External Benchmark** | Mandatory live/offline RCAEval RE2-OB | **P1 Stretch (Dec 22–23 only if core eval completes early)** | Offline RE2-OB has no remediation or business integrity oracle; core live closed loop takes priority. |
| **Grafana Dashboard UI** | Deployed alongside custom React UI | **Excluded from default local compose/K8s** (optional profile) | Saves ~400–600 MB RAM on student laptops; our custom React Operations Console directly visualizes timelines, spans, metrics, logs, and evidence. |
| **Vector Database** | Separate Qdrant/Chroma/Milvus debate | **PostgreSQL 16 + `pgvector` HNSW** in existing Operations DB | Zero extra container, transactional consistency with incident records, <50 MB RAM overhead. |
| **Async Messaging** | Kafka / RabbitMQ / Redis | **PostgreSQL `SELECT ... FOR UPDATE SKIP LOCKED`** durable job/action queue | Eliminates broker RAM/ops overhead while guaranteeing ACID leases, retries, and idempotency. |

### Explicitly Excluded (Never Built in This Release)

- Paid cloud accounts, paid LLM APIs (OpenAI/Anthropic/Gemini paid tiers), or SaaS monitoring tools.
- Training an LLM from scratch, fine-tuning LLMs, or deep learning RCA models (GNNs, Autoencoders, LSTMs) that overfit small-N incident counts and break under HPA dynamic scaling.
- Arbitrary free-form shell execution (`kubectl exec` / bash generation) or unrestricted Kubernetes-write permissions for any AI component.
- Multi-region, multi-cluster, multi-tenant commercial SaaS claims, or production HA claims on a single-node cluster.
- Service meshes (Istio/Linkerd), distributed tracing samplers with complex tail-sampling clusters, or simultaneous multi-root-cause resolution guarantees.
- Unrelated business features in the Seat Reservation test workload (no payments, user signup, email notifications, or seating charts).

---

## 1.4 Critical Audit & Resolution of Prior Plan Deficiencies

Every structural gap found in the earlier draft (`AIOps_Greenfield_Master_Plan.md`, 9 Dec 2026) and legacy plan (`AIOps_Master_Plan.md`, v1.1) is resolved below (full ADR detail in [15_ARCHITECTURE_DECISIONS.md](15_ARCHITECTURE_DECISIONS.md)):

| Issue ID | Prior Plan Gap / Flaw | Why It Matters | Resolved Decision | Requires Feasibility Test? |
|---|---|---|---|---|
| **REV-01** | **Unbudgeted Paid Cloud (EC2/EKS/S3) & 6-Week Schedule** | Violates ₹0 budget and 20 Dec 2026 deadline. | Local KIND v1.31+ / K3s + MinIO S3-compatible store + 10-day sprint + 3-day eval window. | No (Resolved) |
| **REV-02** | **No Explicit RAG / LLM Agent Architecture (pushed to P2)** | Leaves industry SRE-agent patterns (Dynatrace/Datadog/Azure) and RAG unexplored despite mandatory feature #6 & #7. | Include PostgreSQL FTS + `pgvector` (`bge-small-en-v1.5`) Hybrid RAG + optional non-blocking local Ollama `qwen2.5:3b-instruct` 4-step read-only agent. | Yes (FT-03: Latency/RAM & ablation check) |
| **REV-03** | **Isolation Forest Dropped from Draft Without Comparison** | Removes unsupervised ML anomaly detection required by Feature #2. | Reinstate CPU Isolation Forest alongside Robust MAD in Layer 1 and run head-to-head ablation. | Yes (FT-02: False-alarm check under HPA) |
| **REV-04** | **No Mathematical Specification or Feature Vector for Mechanism Ranking** | A developer could not implement the ranker without inventing features, normalization, or abstention math. | Specify exact 18-dimensional leak-free feature vector, L2 Logistic Regression training/scoring math, NetworkX dampening equation, and abstention gate in [05_AI_ML_ARCHITECTURE.md](05_AI_ML_ARCHITECTURE.md). | Yes (FT-01: F1 vs F3 separability) |
| **REV-05** | **Undefined SQL DDL, API JSON Contracts & Business Rule IDs** | Ambiguous state transitions, missing partial unique indexes, and unvalidated API payloads create race conditions in automated remediation. | Provide full PostgreSQL 16 + `pgvector` DDL ([10_DATABASE_DESIGN.md](10_DATABASE_DESIGN.md)), full `/api/v1` JSON contracts ([11_API_SPECIFICATION.md](11_API_SPECIFICATION.md)), and `BR-01`–`BR-24` ([09_BUSINESS_RULES.md](09_BUSINESS_RULES.md)). | No (Resolved) |
| **REV-06** | **Vague PaaS / IaaS Claims** | Claiming K3s on a VM is PaaS is factually wrong in a Cloud Computing course. | Clearly classify local KIND/K3s as self-managed orchestration, MinIO as S3-compatible object storage emulation, and Console as SaaS-style delivery; zero false PaaS claims. | No (Resolved) |
| **REV-07** | **Legacy App References in Older v1.1 Draft** | Earlier v1.1 draft referenced an unrelated prior application archive, violating the greenfield mandate. | Strictly purged; 100% greenfield Seat Reservation workload (`booking-gateway → availability-service → reservation-service + app-postgres`). | No (Resolved) |
| **REV-08** | **Missing Industry Architecture Benchmark** | Prior plan lacked analysis of Dynatrace Intelligence, Datadog Bits AI, and Azure SRE Agent. | Added verified primary-source industry analysis in [02_LITERATURE_REVIEW.md](02_LITERATURE_REVIEW.md) mapping directly to our design. | No (Resolved) |
| **REV-09** | **No Temporary-Mitigation vs Permanent-Fix Remediation Distinction** | Restarting a stalled/leaking pod differs fundamentally from rolling back a buggy image or restoring a pool profile. | Explicitly distinguish `RESTORE_POOL_PROFILE` & `ROLLBACK_IMAGE_DIGEST` (auto-eligible) vs `CONTROLLED_ROLLING_RESTART` (approval-only temporary mitigation) vs `ESCALATE_DB_CONTENTION`. | No (Resolved) |
| **REV-10** | **Unverified Hardware Footprint on Student Laptops** | Full observability + K8s + local LLM can OOM an 8 GB laptop. | Define explicit 8 GB (Core/No-LLM) vs 16 GB (Full + Ollama 3B) tiers with pod memory limits, 24h retention caps, and Phase 1 memory gate. | Yes (FT-04: Memory & CPU overhead pilot) |
