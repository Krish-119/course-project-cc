# AIOps Root Cause Analysis Using Metrics, Logs and Distributed Traces

## Final Greenfield Engineering Plan & Implementation-Ready Technical Specification

**Version:** 2.0 (Final Pre-Implementation Specification)  
**Date:** 10 December 2026  
**Team & Budget:** 2 Students · **₹0 Strictly** (100% Open-Source, Local-First)  
**Target Milestones:** Working End-to-End Demo by **20 December 2026** (10 Days) · Final Evaluation & Submission by **23 December 2026**  
**Readiness Verdict:** **APPROVED FOR FEASIBILITY PHASE 0 (`FT-01`) ONLY** — Full expansion gated on verified F1/F3 physical telemetry separation and transaction-oracle pass.

> **Verification & Audit Trail:** This master document consolidates all 26 mandated engineering specifications and cross-links the detailed modular contracts in [`docs/01_PROJECT_SCOPE.md`](docs/01_PROJECT_SCOPE.md) through [`docs/17_RISK_AND_ASSUMPTION_REGISTER.md`](docs/17_RISK_AND_ASSUMPTION_REGISTER.md). No application code has been written yet, no paid cloud infrastructure has been provisioned, and zero experimental results have been fabricated.

---

## 1. Verified Literature Review

Fifteen directly relevant publications (2020–2026) were verified against primary bibliographic records, conference proceedings, and Zenodo/arXiv archives. Complete per-paper breakdowns (exact venue, problem, methodology, dataset, environment, findings, author limitations, unresolved problems, system response, module, and test) are documented in [`docs/02_LITERATURE_REVIEW.md`](docs/02_LITERATURE_REVIEW.md).

| ID | Paper & Venue | Core Verified Finding / Limitation Driving Our Design |
|---|---|---|
| **P01** | **MicroRCA** (Wu et al., NOMS 2020) | Metrics-only service/host graph (89% Prec, 97% MAP on Sock Shop) cannot separate local pool exhaustion from DB row locks. |
| **P02** | **MicroHECL** (Liu et al., ICSE-SEIP 2021) | Alibaba dynamic call-graph pruning (68% Top-3, 76s rec time); degrades on broken traces and stops at localization without repair. |
| **P03** | **MicroRank** (Yu et al., WWW 2021) | Trace PageRank + Extended Spectrum (+6–22% recall); degrades under incomplete traces and natural workload shifts. |
| **P04** | **CloudRCA** (Zhang et al., CIKM 2021) | KPI+log+topology Hierarchical Bayesian Network (>20% MTTR reduction on Alibaba Cloud); requires rigid manual topology priors. |
| **P05** | **Eadro** (Lee et al., ICSE 2023) | Multi-task deep detection+localization (Train-Ticket/SocialNetwork); low static workloads and oracle-window evaluation mask live detection lag. |
| **P06** | **Nezha** (Yu et al., ESEC/FSE 2023) | Fine-grained code/resource RCA (89.77% Top-1); requires tight clock sync and heavy event-graph parsing. |
| **P07** | **DiagFusion** (Zhang et al., IEEE TSC 2023) | Multimodal GNN for instance + failure-type (F1 0.80–0.84); fixed output-node dimension **breaks under Kubernetes HPA scaling** and needs large labeled corpora. |
| **P08** | **AnoFusion** (Zhao et al., KDD 2023) | Unsupervised GTN+GAT+GRU instance failure detection (F1 0.857–0.922); heavy GPU cost and detects failure without isolating mechanism. |
| **P09** | **BARO** (Pham et al., FSE 2024) | Multivariate BOCPD + nonparametric robust stats (SIGSOFT Best Artifact); sets a high metrics-only bar we must benchmark against on identical cutoffs. |
| **P10** | **Causal Inference Survey** (Pham et al., ASE 2024) | Evaluated 9 causal-discovery & 21 RCA methods; no method dominates and synthetic-vs-real gap is severe → reject fragile causal discovery. |
| **P11** | **RCAEval** (Pham et al., WWW Companion 2025) | 735 offline failure cases (RE2-OB: 90 multimodal cases) & 15 baselines; lacks live closed-loop remediation & business integrity oracles. |
| **P12** | **OpenRCA** (Xu et al., ICLR 2025) | 335 enterprise failures (>68 GB telemetry); best LLM agent (Claude 3.5 Sonnet) solved only **11.34%** → **never feed raw telemetry directly to an LLM**. |
| **P13** | **AIOpsLab** (Chen et al., MLSys 2025) | Live K8s agent evaluation; GPT-4 shell (27.27%) & ReAct (36.36%) show shell-access agents are unreliable/unsafe → isolate writes in typed executor. |
| **P14** | **Gandalf** (Li et al., USENIX NSDI 2020) | Azure rollout correlation (99.2% bad rollouts blocked; data-plane 92.4% prec / 100% recall, control-plane 94.9% prec / 99.8% recall); threshold sensitivity risks false rollbacks on benign concurrent changes (tested via C3). |
| **P15** | **STRATUS** (NeurIPS 2025) & **Fang et al.** (FSE 2026) | STRATUS introduces **Transactional No-Regression (TNR)** state machines (≥1.5× mitigation gain); Fang et al. (1,430 SLI-validated failures) show 11 RCA methods average only **0.21 Top-1** once benchmark shortcuts are removed. |

---

## 2. Industry Architecture Analysis

Live browser inspection of official technical documentation (`dynatrace.com`, `docs.dynatrace.com`, `docs.datadoghq.com`, `learn.microsoft.com`) revealed five universal production engineering patterns (full breakdown in [`docs/02_LITERATURE_REVIEW.md`](docs/02_LITERATURE_REVIEW.md)):

1. **Dynatrace Intelligence:** Separates deterministic **Davis Fault Tree Analysis** + multi-dimensional baselining over **Smartscape on Grail** *before* triggering the MCP-tooled **SRE Agent** (≤100 calls) and 6-hour-indexed troubleshooting-guide RAG; validates SLOs post-change via **Site Reliability Guardian**. *(Internal forecasting equations undisclosed.)*
2. **Datadog Bits AI:** Separates algorithmic anomaly monitors (**Basic** quantile, **Agile** SARIMA, **Robust** STL) and deterministic 4-category **Watchdog RCA** from iterative hypothesis-driven **Bits Investigation** (runbooks + `bits.md` + past-incident memories), strict exact-tag **Bits Guardrails** (`Allow`/`Ask`/`Deny`, default-deny), and explicit **Verify Resolution**. *(Internal LLM/Watchdog weights undisclosed.)*
3. **Microsoft Azure SRE Agent:** Runs **Deep Investigation** (generates 2–4 hypotheses, branches subhypotheses, explicitly records *invalidated* hypotheses), parallel 3-source RAG (past incidents auto-indexed after 30m quiescence + user memories + runbooks), **3 independent safety layers** (`ReadOnly`/`Review`/`Autonomous` modes + Global-Deny-wins Tool Access Policies + RBAC/UAMI), isolated per-tool micro-VM execution, and explicit `verify the fix worked` checks. *(Underlying model weights undisclosed.)*

**Reproduced at ₹0 Course Scale:** Deterministic/ML core first (Layers 1–5) → bounded local LLM hypothesis agent with ruled-out trail (Layer 6) → 3-source PostgreSQL Hybrid RAG (Layer 7) → 4 operating modes + K8s CEL admission guardrails → independent transaction recovery verifier.

---

## 3. Research Traceability Matrix & Primary Contribution

Complete 15-paper traceability matrix and null/alternative hypotheses ($H_{0a..d}$ vs. $H_{1a..d}$) live in [`docs/03_RESEARCH_GAP_MATRIX.md`](docs/03_RESEARCH_GAP_MATRIX.md).

- **Focused Defensible Contribution:** An empirical end-to-end study of whether lightweight, leak-free multimodal mechanism ranking (augmented by non-blocking local Hybrid RAG and bounded hypothesis investigation) improves joint `(component, mechanism)` discrimination under overlapping symptoms and drives independently verified transaction recovery over single-signal and deterministic baselines at **₹0 cost**.
- **Anti-Overclaiming Rule:** No published limitation is claimed as solved until held-out experiments demonstrate it; negative/tied findings are published transparently.

---

## 4. Final Architecture Decision Register

Sixteen decisions (`ADR-01`–`ADR-16`) categorized into `FINALIZED`, `PROVISIONAL_FEASIBILITY`, `REQUIRES_CONFIRMATION`, and `EXPLICITLY_EXCLUDED` are detailed in [`docs/15_ARCHITECTURE_DECISIONS.md`](docs/15_ARCHITECTURE_DECISIONS.md):

- **FINALIZED:** Seat Reservation minimal workload (`ADR-01`), PostgreSQL 16 + `pgvector` Hybrid RAG (`ADR-05`), 5 compact platform services + PostgreSQL `SKIP LOCKED` queues (`ADR-07`), 2 auto + 1 approval-gated typed remediations with Pool Budget + K8s CEL `ValidatingAdmissionPolicy` (`ADR-08`), independent `recovery-verifier` (`ADR-09`), physically separate `app-postgres`/`ops-postgres` (`ADR-11`), 3-route React Console (`ADR-13`), 10-day-calibrated experiment matrix (`ADR-14`).
- **PROVISIONAL PENDING FEASIBILITY TEST (`FT-01`–`FT-04`):** Dual MAD + Isolation Forest detector (`ADR-02` / `FT-02`), 18-feature L2 Logistic Regression ranker vs. Expert Rules (`ADR-03` / `FT-01`, `FT-02`), optional non-blocking Ollama `qwen2.5:3b` bounded agent (`ADR-06` / `FT-03`), OTel+Prom+Loki+Tempo 24h RAM budget (`ADR-12` / `FT-04`).
- **REQUIRES FACULTY CONFIRMATION (Reversible Assumption):** Local KIND v1.31+ (Calico) + MinIO satisfies ₹0 cloud requirement (`ADR-10`; reversible via portable `deploy/k8s/overlays/cloud/`).
- **EXPLICITLY EXCLUDED:** Deep learning RCA / GNNs / Autoencoders (`ADR-04`), Kafka / RabbitMQ / Redis / Celery (`ADR-15`), Istio/Linkerd service mesh & tail-sampling clusters (`ADR-16`), separate vector DBs, paid cloud/APIs, Grafana default pod, unrestricted LLM shell tools.

---

## 5. Complete AI / ML Architecture (8 Layers, 10 Pipeline Components)

Detailed specifications, algorithm comparisons, compute budgets, and failure handling live in [`docs/05_AI_ML_ARCHITECTURE.md`](docs/05_AI_ML_ARCHITECTURE.md).

```mermaid
flowchart TD
  S["Telemetry: Prom + Loki + Tempo + K8s + DB Stats"] --> L1["Layer 1: Workload-Conditioned MAD + Isolation Forest (30s)"]
  L1 -->|SLI Breach| CB["Layer 2/3/4: Context Builder + Log Dedup + Span Self-Time + NetworkX Graph"]
  CB --> L5["Layer 5: 18-Feature L2 Logistic Mechanism Ranker + Expert Rule Baseline"]
  L5 --> Gate{"Abstention Gate\n(Coverage, Margin, Missing Spans, Contradictions)"}
  Gate -->|Abstain| M5["INSUFFICIENT_EVIDENCE -> Escalate (0 Writes)"]
  Gate -->|Diagnosed| L7["Layer 7: PostgreSQL FTS + pgvector Hybrid RAG (bge-small-en-v1.5)"]
  L7 --> L6["Layer 6: Optional Bounded Local Ollama Agent (qwen2.5:3b, 4 steps, <=25s)"]
  L6 -->|Grounded or Fallback| L8["Layer 8: Remediation Planner + Pool Budget + K8s CEL Guard + Verifier"]
```

---

## 6. Exact Model & Training Specifications

| Model | Library & Hyperparameters | Input & Output | Training Data & Split | Artifact & Lifecycle |
|---|---|---|---|---|
| **Anomaly Detector (Baseline + ML)** | Robust Median/MAD (`scale_floor`) + `IsolationForest(n_estimators=100, contamination=0.02, random_state=42)` | 8-d numeric window per service → `INCIDENT`/`WATCH`/`HEALTHY` | 60 min (120 windows) healthy dev across 3 load tiers (`low`/`med`/`high`) | `joblib` + SHA-256 + `model_versions` table in `ops_db` |
| **Mechanism Ranker (Primary ML)** | `LogisticRegression(penalty='l2', solver='lbfgs', class_weight='balanced')`; `C ∈ {0.01,0.1,0.5,1,5}` tuned via grouped 4-fold CV | 18-d leak-free vector per legal `(component, mechanism)` pair → uncalibrated `ranking_score ∈ [0,1]` + linear feature attributions | 24 independent dev episodes (~120–144 pair rows), strictly run-grouped; evaluated on 16 fresh blind held-out episodes | `joblib` + `feature_schema_v1.json` + SHA-256; shadow-mode fallback to Expert Rules if `<16` dev episodes |
| **Comparison Baselines** | Deterministic Expert Rules, `HistGradientBoostingClassifier`, Metrics-only (MAD & IF), Logs-only, Traces-only, Graph-off, Worst-Latency | Exact same 16 frozen held-out Context Bundles | Identical splits & `analysis_cutoff_utc` | Versioned git SHA + per-run output JSON |

---

## 7. Hybrid RAG & Bounded Agent Architecture

Full specification in [`docs/07_RAG_AND_AGENT_DESIGN.md`](docs/07_RAG_AND_AGENT_DESIGN.md):

- **RAG (INCLUDED — Core Lightweight Layer):** Runs natively inside `ops-postgres` (`pgvector` HNSW `m=16, ef_construction=64` + PostgreSQL `tsvector` GIN) fused via **Reciprocal Rank Fusion ($k=60$)** using CPU ONNX **`BAAI/bge-small-en-v1.5`** (384-d, ~130 MB RAM, <15ms/query). Indexes **only** versioned Markdown+YAML `MECHANISM_CATALOGUE`, `APPROVED_RUNBOOK`, `INFRA_POLICY_DOC`, and post-closure `VERIFIED_INCIDENT_SUMMARY` (disabled during blind trials to prevent leakage). Raw telemetry is **never** embedded.
- **LLM Agent (INCLUDED — Strictly Optional & Non-Blocking):** Single bounded read-only agent on **local Ollama `qwen2.5:3b-instruct` (`Q4_K_M`, ~2.0 GB weights, native JSON Schema enforcement, 15–35 tok/s CPU)**. Enforces **max 4 steps, max 6 tool calls across 7 typed read-only tools, max 4,096 tokens, 25s hard wall clock**, and a deterministic post-hook verifying 100% of cited `evidence_id`s and `chunk_id`s. When Ollama is offline/slow (e.g., 8 GB laptop), the system emits `agent_status = "UNAVAILABLE_FALLBACK"` and completes diagnosis, remediation, and verification at **100% capability**.

---

## 8. Context Builder Specifications

Full JSON Schema (`ContextBundleV1`) and illustrative metrics-vs-multimodal walkthrough in [`docs/06_CONTEXT_BUILDER.md`](docs/06_CONTEXT_BUILDER.md):

- Separates `event_onset_estimate_utc`, `window_start/end_utc`, `first_seen_utc`, and hard `analysis_cutoff_utc` (live: `alert + 15s`; fixed-onset: `onset + 90s`).
- Queries Prometheus, Loki, Tempo, K8s API, and `app_db.vw_db_waits` in parallel (4s timeout/source); tracks per-modality coverage (`AVAILABLE`/`PARTIAL`/`UNAVAILABLE`/`STALE`) and `query_failures[]` without silently zeroing missing signals.
- Computes clipped-union direct-child span subtraction (`self_time`), explicitly separates `db.pool.acquire` from `db.sql.execute`, deduplicates logs by `(trace_id, service, error_category)`, preserves contradictions in `contradictions[]`, hashes canonical JSON (`sha256`), and exports immutable bundles to MinIO (`s3://aiops-evidence/`) for bit-identical replay after 24h raw telemetry expires.

---

## 9. Root Cause Ranking Algorithm

Full equations and Python pseudocode in [`docs/05_AI_ML_ARCHITECTURE.md`](docs/05_AI_ML_ARCHITECTURE.md):

1. Produces strict 5-stage causal output: **`Symptom → Affected Component → Originating Component → Failure Mechanism → Probable Underlying Cause`**.
2. Applies NetworkX downstream-wait dampening $\gamma(c) \in [0.15, 1.0]$ so callers waiting on slow children (`booking-gateway`) are suppressed rather than blamed.
3. Scores every legal `(component, mechanism)` pair via 18 leak-free features (`f01`–`f18`, zero service names or release IDs):
   $$S(c,m) = \sigma(\mathbf{w}_m^\top \mathbf{x}_{c,m} + b_m)\cdot(0.5 + 0.5\cdot\text{cov})\cdot(1 - 0.5\cdot\text{contra})$$
4. **Formal Abstention Gate (`INSUFFICIENT_EVIDENCE`):** Triggers if coverage `< 0.60`, corroborating modalities `< 2`, `missing_server_span_rate > 0.40`, $S_1 < 0.55$, $(S_1 - S_2) < 0.12$, or `contradiction_score >= 0.70`.
5. Outputs are strictly labeled **uncalibrated `ranking_score`** (never `% probability`).

---

## 10. Remediation & Independent Verification Specifications

Full mechanism catalogue, Pool Budget formula, and CEL YAML in [`docs/13_REMEDIATION_AND_SECURITY.md`](docs/13_REMEDIATION_AND_SECURITY.md):

- **Auto-Eligible (in `AUTO_POLICY`):** `M1_CLIENT_POOL_EXHAUSTION` → `RESTORE_POOL_PROFILE` (requires `pg_blocked_sessions == 0` AND deterministic Pool Connection Budget $C_{\text{demand}} \le 0.85 \times \text{max\_connections}$); `M2_RELEASE_REGRESSION` → `ROLLBACK_IMAGE_DIGEST` (known-good compatible digest, healthy dependencies, never cycles).
- **Approval-Only Temporary Mitigation:** `M3_TRANSIENT_RESOURCE_STALL` → `CONTROLLED_ROLLING_RESTART` (explicitly marked temporary mitigation, never permanent fix).
- **Safe Escalation / Abstention (0 Writes):** `M4_DB_LOCK_CONTENTION` → `ESCALATE_DB_CONTENTION` (blocks pool enlargement); `M5_AMBIGUOUS_DEPENDENCY_PATH` → `ABSTAIN_INSUFFICIENT_EVIDENCE`.
- **Transactional Safety:** Pre-image journal before write, `resourceVersion` optimistic concurrency, max 1 action/incident, partial unique DB lock per target, global kill switch, K8s 1.30+ native `ValidatingAdmissionPolicy` (CEL), and crash read-back reconciliation.
- **Independent Verification (`recovery-verifier`):** 3 consecutive 30s windows (≥30 fresh synthetic reservations + durable read-back), `vw_seat_integrity` (`duplicate_seat_count == 0`), mechanism metric clearance, HMAC-SHA256 signed receipt. A `200 OK` from K8s API **never** proves recovery.

---

## 11. Cloud Deployment Architecture (₹0 Local Kubernetes)

Full topology and sizing in [`docs/12_CLOUD_INFRASTRUCTURE.md`](docs/12_CLOUD_INFRASTRUCTURE.md):

- **Primary Cluster:** Local **KIND v1.31+** with **Calico CNI** (`disableDefaultCNI: true` so `NetworkPolicy` is genuinely enforced), `ingress-nginx` TLS, `metrics-server` + `booking-gateway` HPA (`1..3` replicas at 65% CPU), `kube-state-metrics`, StatefulSet PVCs, and local **MinIO** (S3-compatible object storage).
- **Honest Service Model Classification:** Local KIND = self-managed container orchestration; MinIO = self-hosted S3-compatible storage; Console = SaaS-style delivery; GitHub Actions = managed free CI; **zero false PaaS or paid AWS/Azure claims**. Portable Terraform/Kustomize cloud overlays live in `deploy/terraform/` and `deploy/k8s/overlays/cloud/`.
- **Co-Located Failure Honesty:** Separate `app-postgres` & `ops-postgres` isolate DB failures; 24h retention caps isolate disk pressure; single-host hardware failure is explicitly disclosed as an untested single-node boundary.

---

## 12. Microservice Specifications (Exact 5 Platform Deployables)

Full interfaces, timeouts, retries, and Mermaid diagrams in [`docs/04_SYSTEM_ARCHITECTURE.md`](docs/04_SYSTEM_ARCHITECTURE.md):

1. **`operations-api`** (FastAPI, owns `ops_db` migrations & `/api/v1` + RBAC)
2. **`intelligence-worker`** (Python: Detector + Context Builder + NetworkX + 18-Feature Ranker + `pgvector` RAG + Optional Ollama Agent + Planner)
3. **`recovery-executor`** (Minimal isolated K8s actuator — **only** service with scoped K8s patch RBAC)
4. **`recovery-verifier`** (Independent synthetic transaction probe + `vw_seat_integrity` + HMAC receipt sender)
5. **`operations-console`** (React 18 + TypeScript + Vite SPA on Nginx — 3 routes)

*(Coordinated via PostgreSQL `FOR UPDATE SKIP LOCKED` leased queues — zero Kafka/RabbitMQ/Redis. Backend Python services share `platform/shared` for minimal maintenance overhead.)*

---

## 13. Database Schemas

Complete Mermaid ER diagram and executable PostgreSQL 16 + `pgvector` SQL DDL for both `app_db` (`seats`, `reservations`, `vw_seat_integrity`, `vw_db_waits`) and `ops_db` (18 tables including `incidents` partial unique active fingerprint, `remediation_actions` partial unique active target lock, `analysis_jobs` `SKIP LOCKED` queue, `knowledge_chunks` HNSW `vector(384)` + GIN `tsvector`, and append-only `audit_events`) are in [`docs/10_DATABASE_DESIGN.md`](docs/10_DATABASE_DESIGN.md).

---

## 14. API Contracts

Complete `/api/v1` endpoint inventory (27 routes), RBAC enforcement map, cursor pagination, `Idempotency-Key` semantics, standard error envelope, HMAC internal receipt route, and concrete JSON payloads are in [`docs/11_API_SPECIFICATION.md`](docs/11_API_SPECIFICATION.md).

---

## 15. Business Requirements & Rules (`BR-01` – `BR-24`)

Twenty-four formally specified, testable business rules covering app registration, discovery, eligibility, service health, SLO/SLI, incident creation/severity/dedup/ack, investigation, diagnosis acceptance, abstention, remediation eligibility, human approval, auto-execution, concurrency locks, policy expiry, emergency kill switch, partial recovery, reopening, closure, audit logging, post-incident RAG indexing, and evaluator isolation are in [`docs/09_BUSINESS_RULES.md`](docs/09_BUSINESS_RULES.md).

---

## 16. Functional & Non-Functional Requirements

Complete SRS (`FR-01`–`FR-20` and `NFR-01`–`NFR-12`) separating confirmed requirements from provisional targets, RBAC actor matrix, and 3-route Operations Console UX specification are in [`docs/08_SOFTWARE_REQUIREMENTS.md`](docs/08_SOFTWARE_REQUIREMENTS.md).

---

## 17. Security Architecture

Defense-in-depth controls in [`docs/13_REMEDIATION_AND_SECURITY.md`](docs/13_REMEDIATION_AND_SECURITY.md): server-side RBAC + HttpOnly/SameSite/CSRF auth, default-deny Calico `NetworkPolicy` across 3 namespaces, least-privilege K8s RBAC + CEL `ValidatingAdmissionPolicy`, OTel log/attribute redaction, aggregate-only `vw_db_waits`, prompt-injection containment (untrusted log data + zero LLM write tools + deterministic citation check), HMAC-signed verifier receipts, and automated negative security tests.

---

## 18. Test Workload Design

Purpose-built minimal 3-service **Seat Reservation Workload** (`booking-gateway → availability-service → reservation-service → app-postgres`) with atomic `UNIQUE(event_id, seat_id)` + `UNIQUE(operation_key)` transactions, physical pool-queueing (`pool_size=2`) and row-lock (`SELECT ... FOR UPDATE`) mechanics, explicit `db.pool.acquire` spans, and zero unrelated e-commerce bloat — detailed in [`docs/14_EXPERIMENT_AND_TEST_PLAN.md`](docs/14_EXPERIMENT_AND_TEST_PLAN.md).

---

## 19. Experiment Matrix

10-day-calibrated protocol in [`docs/14_EXPERIMENT_AND_TEST_PLAN.md`](docs/14_EXPERIMENT_AND_TEST_PLAN.md):
- **Baseline:** 60 min healthy (3 load tiers) → fit MAD & Isolation Forest.
- **Dev:** 24 independent fault runs (`6×F1`, `6×F2a/b`, `6×F3`, `6×F4` with C3 benign decoys) → train & grouped-CV tune L2 Logistic & HistGBDT → freeze.
- **Held-Out Blind Evaluation (~4.5 hrs total on Dec 21–22):** 16 fresh observe-only fault runs + 2 held-out healthy hours (with C1 HPA) + 8 matched live policy triples (`Observe-Only` vs `Deterministic Playbook` vs `AI-Guided` with native K8s controllers ON) + 4 active negative controls (`F3`/`F4`).
- **Ablations:** `M0–M8` (signals, MAD vs IF, Rules vs Logistic vs HistGBDT, Graph ON/OFF) + `A1–A3` (Core ML vs +RAG vs +RAG+Ollama Agent) + `L1–L3` (live recovery), reported with raw counts + 95% Wilson CIs + paired bootstrap.

---

## 20. Acceptance Criteria

Complete acceptance criteria table mapping Detection, False Incidents, Localization, Mechanism Identification, Evidence/Citation Fidelity, Unsafe Action Prevention (`0` hard gate), Verified Recovery (`0` duplicate seats), Recovery Latency, Overhead (`≤15%` p95), Cost (`₹0.00`), Security, and Reproducibility to automated tests lives in [`docs/14_EXPERIMENT_AND_TEST_PLAN.md`](docs/14_EXPERIMENT_AND_TEST_PLAN.md#145-business-success--acceptance-criteria-matrix).

---

## 21. Repository Structure

Exact greenfield monorepo layout (`workload/`, `platform/`, `console/`, `contracts/`, `knowledge/`, `deploy/`, `experiments/`, `scripts/`, `tests/`, `.github/workflows/ci.yml`, `release_manifest.json`) is defined in [`docs/16_IMPLEMENTATION_ROADMAP.md`](docs/16_IMPLEMENTATION_ROADMAP.md#161-final-greenfield-repository-structure).

---

## 22. Implementation Sequence (10-Day Demo + 3-Day Eval)

Two-student day-by-day execution plan in [`docs/16_IMPLEMENTATION_ROADMAP.md`](docs/16_IMPLEMENTATION_ROADMAP.md#163-day-by-day-phased-execution-plan-10-dec--23-dec-2026):
- **Days 1–3 (10–12 Dec):** Phase 0 Vertical Slice + `FT-01` (Workload, OTel spans, F1/F3 separation, C5 integrity).
- **Days 4–5 (13–14 Dec):** Phase 1 KIND+Calico+Observability + MinIO + Context Builder + `FT-04`.
- **Days 6–7 (15–16 Dec):** Phase 2 Intelligence Worker (MAD/IF, NetworkX, 18-d Ranker, `pgvector` RAG, Optional Ollama Agent) + `FT-02`/`FT-03`.
- **Day 8 (17 Dec):** Phase 3 Restricted Executor + CEL Admission + Independent Verifier (Closed Loop Live).
- **Days 9–10 (18–20 Dec):** Phase 4 Operations API + 3-Route Console + HPA + Backup/Restore + **Working Demo Freeze (20 Dec)**.
- **Days 11–13 (21–23 Dec):** Phase 5 Frozen Blind Held-Out Experiments, Ablations, Report & Viva Rehearsal.

---

## 23. Resource & Cost Estimates

- **Financial Spend:** **₹0.00** (100% open-source local execution + free GitHub Actions CI).
- **Compute Tiers** ([`docs/12_CLOUD_INFRASTRUCTURE.md`](docs/12_CLOUD_INFRASTRUCTURE.md#123-hardware-configurations--component-level-resource-estimates)):
  - **Minimum (8 GB RAM, 4 vCPU):** Full KIND core cluster (~3.6 GiB req / ~6.8 GiB peak, 15 GiB SSD) + `pgvector` RAG (**Ollama disabled** → demonstrates `UNAVAILABLE_FALLBACK`).
  - **Recommended (16 GB RAM, 6–8 vCPU):** Full KIND core cluster + Host Ollama `qwen2.5:3b-instruct` (~3.5–4.0 GiB additional RAM).
  - **Enhanced (32 GB RAM / 2-Worker KIND):** Adds 2nd KIND worker for `kubectl drain` pod-rescheduling demo + optional `qwen2.5:7b`.

---

## 24. Remaining Assumptions

Four reversible assumptions (`ASM-01`–`ASM-04`) documented in [`docs/17_RISK_AND_ASSUMPTION_REGISTER.md`](docs/17_RISK_AND_ASSUMPTION_REGISTER.md#172-remaining-assumptions--reversal-triggers): (1) ≥1 teammate has a 16 GB RAM laptop for optional Ollama, (2) faculty accepts local KIND + MinIO + Terraform IaC under ₹0 budget, (3) 10–15 RPS triggers clean physical pool queueing & Gateway HPA on local Docker, (4) exact grading rubric/template will map onto our modular `docs/01`–`docs/17` structure.

---

## 25. Explicit Exclusions

Fully justified in [`docs/17_RISK_AND_ASSUMPTION_REGISTER.md`](docs/17_RISK_AND_ASSUMPTION_REGISTER.md#173-explicit-exclusions-what-we-are-not-using--why): Paid cloud VMs/EKS/RDS/APIs, Kafka/RabbitMQ/Redis/Celery, Qdrant/Chroma/Milvus, Deep Learning RCA (GNNs/Autoencoders/LSTMs/LLM fine-tuning), multi-agent LLM frameworks, unrestricted LLM shell/kubectl tools, Istio/Linkerd service mesh, default Grafana pod, ELK/OpenSearch, live Online Boutique deployment, and unrelated reservation e-commerce features.

---

## 26. Final Implementation Readiness Verdict & 13 Executive Answers

### Verdict: **APPROVED FOR FEASIBILITY PHASE 0 (`FT-01`) ONLY**
Architectural ambiguity is eliminated and all database, API, ML, RAG/Agent, remediation, admission, and evaluation contracts are frozen. However, full platform buildout MUST gate on passing **Feasibility Test `FT-01`** (Days 1–3) proving that `booking-gateway → availability → reservation → app-postgres` physically separates F1 (`pool_vs_sql >= 0.70`, `blocked = 0`) from F3 (`pool_vs_sql <= 0.35`, `blocked >= 1`) with ≥95/100 trace-log correlation and 0 duplicate seats.

### Direct Answers to the 13 Mandatory Engineering Questions

1. **What exactly are we building?** A greenfield, cloud-native AIOps platform (`Observe → Detect → Investigate → Diagnose → Remediate → Verify`) deployed on local KIND Kubernetes that diagnoses microservice failures at the underlying **failure-mechanism** level, executes admission-guarded typed remediations, and independently verifies user transaction recovery on a minimal Seat Reservation test workload.
2. **Which AI techniques are we implementing?** Dual anomaly detection (Robust Median/MAD + **Isolation Forest**), structured log deduplication, clipped-union trace span decomposition, **NetworkX** dependency propagation dampening, **L2-Regularized Logistic Regression** mechanism ranking (benchmarked vs. Deterministic Expert Rules & `HistGradientBoostingClassifier`), **PostgreSQL FTS + `pgvector` Hybrid RAG** (`BAAI/bge-small-en-v1.5`), and an optional non-blocking **local Ollama bounded investigation agent**.
3. **Which model are we training?** (a) Unsupervised **Isolation Forest** + workload-conditioned MAD on 60 min of healthy telemetry across 3 load tiers; (b) Supervised **L2-Regularized Logistic Regression** (plus `HistGradientBoostingClassifier` comparator) on 24 independent run-grouped development fault episodes (~120–144 `(component, mechanism)` pair rows). No LLM or deep neural network is trained.
4. **What does the model receive and produce?** Receives an **18-dimensional leak-free numerical feature vector** per legal `(component, mechanism)` pair derived strictly from an immutable Context Bundle (zero service names, release IDs, or scenario labels). Produces ordered uncalibrated `ranking_score`s (`0.00–1.00`), exact linear feature attributions, supporting/contradicting `evidence_id`s, and a formal `DIAGNOSED` or `INSUFFICIENT_EVIDENCE` abstention decision.
5. **Is an LLM included?** **YES — strictly optional, local (`Ollama qwen2.5:3b-instruct`, ₹0), read-only, and non-blocking** (4 steps, 6 tool calls, 25s cap, enforced JSON schema + citation existence audit). Core ML diagnosis, remediation, and verification work 100% if Ollama is offline.
6. **Is RAG included?** **YES — lightweight Hybrid RAG inside existing `ops-postgres` (`pgvector` HNSW + FTS RRF, `BAAI/bge-small-en-v1.5`)** indexing *only* approved runbooks, the failure-mechanism catalogue, infra policies, and post-closure verified incident summaries (never raw telemetry).
7. **How does the system identify the underlying cause?** By fusing Prometheus RED/resource metrics, deduplicated Loki structured logs, Tempo W3C spans (`db.pool.acquire` vs. `db.sql.execute` and clipped-child `self_time`), NetworkX downstream-wait dampening, and independent PostgreSQL `vw_db_waits` lock statistics into the 18-feature mechanism ranker + abstention gate, then enriching with RAG runbooks and optional bounded hypothesis testing.
8. **How does the system select and execute a correction?** A deterministic Remediation Planner maps eligible mechanisms (`M1` → `RESTORE_POOL_PROFILE`, `M2` → `ROLLBACK_IMAGE_DIGEST`, P1 `M3` → approval-only `CONTROLLED_ROLLING_RESTART`; `M4` → escalate; `M5` → abstain) into a typed `remediation_actions` row. The isolated `recovery-executor` claims it via `SKIP LOCKED`, validates policy expiry, kill switch, live `resourceVersion`, and the **Pool Connection Budget Equation**, and submits a conditional K8s patch hard-enforced by Kubernetes 1.30+ native `ValidatingAdmissionPolicy` (CEL).
9. **How does the system verify recovery?** An independent `recovery-verifier` executes 3 consecutive 30s windows (≥30 fresh synthetic seat reservations + durable read-backs), audits `app_db.vw_seat_integrity` for **0 duplicate seats**, confirms mechanism metric clearance (e.g., pool wait normalized without DB lock growth), and posts an HMAC-SHA256 signed receipt to `operations-api`.
10. **Which cloud services are used?** At **₹0 budget**: Local **KIND v1.31+ (Calico CNI)** Kubernetes cluster (Ingress TLS, NetworkPolicy, RBAC, CEL Admission, Metrics Server HPA, PVCs), local **MinIO** (S3-compatible object storage), and **GitHub Actions** (free CI). Portable Terraform/Kustomize cloud overlays are included as IaC without provisioning paid AWS/Azure resources.
11. **Which microservices are deployed?** **5 platform deployables** (`operations-api`, `intelligence-worker`, `recovery-executor`, `recovery-verifier`, `operations-console`), **3 monitored workload services** (`booking-gateway`, `availability-service`, `reservation-service`) + `app-postgres`, and the observability/storage tier (`otel-collector`, `prometheus`, `loki`, `tempo`, `minio`, `ops-postgres`).
12. **What remains uncertain?** (1) Laptop RAM ceiling for simultaneous KIND + Ollama (`FT-03`/`FT-04`), (2) whether L2 Logistic beats Expert Rules and whether Isolation Forest beats MAD on $N=16$ held-out runs (`FT-02` & Phase 5 eval), (3) whether faculty strictly requires a public hosted IP beyond ₹0 local KIND (`ASM-02`), and (4) empirical citation fidelity of `qwen2.5:3b` on our Context Bundles (`FT-03`).
13. **What is the exact first implementation task?** **Phase 0 Vertical Slice (`FT-01`)** in [`docs/16_IMPLEMENTATION_ROADMAP.md`](docs/16_IMPLEMENTATION_ROADMAP.md#164-exact-first-implementation-task-phase-0--ready-after-spec-verification): build `workload/` (`booking-gateway`, `availability-service`, `reservation-service`, `app_db`) + Compose OTel/Prom/Loki/Tempo + synthetic C5/F1/F3 scripts, and verify physical F1-vs-F3 span separation and 0 duplicate seats before building any ML, RAG, or UI code.
