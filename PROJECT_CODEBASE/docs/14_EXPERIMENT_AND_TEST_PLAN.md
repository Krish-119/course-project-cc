# 14. Test Workload, Model Training & Research Experiment Plan

**Project:** AIOps Root Cause Analysis Using Metrics, Logs and Distributed Traces  
**Timeline Calibration:** Engineered specifically to execute cleanly during **Days 11–12 (21–22 December 2026)** on local KIND Kubernetes (~4–5 hours total runtime), with zero fabricated metrics, strict run-level data splits, and full anti-leakage auditing.

---

## 14.1 Monitored Test Workload Selection & Contract

### Evaluation of Candidate Workloads

| Candidate | Strengths | Weaknesses for Our 10-Day ₹0 Scope | Decision |
|---|---|---|---|
| **Purpose-Built Seat Reservation Workload** (`booking-gateway → availability-service → reservation-service → app-postgres`) | Exact control over `db.pool.acquire` vs. `db.sql.execute` spans, PostgreSQL row-lock contention (`SELECT ... FOR UPDATE`), competing release locations (`Availability` vs. `Reservation`), tiny RAM footprint (~640 MiB total), and an **authoritative business-integrity oracle** (zero double-booked seats + idempotent read-back). | Smaller dependency graph (4 components) limits external topology generalization claims (explicitly disclosed). | **SELECTED PRIMARY LIVE TESTBED** (Minimal business code: only `/availability`, `POST /reservations`, `GET /reservations/{id}`). |
| **Google Online Boutique** (`microservices-demo`) | 11 polyglot services, richer graph, matches RCAEval RE2-OB. | Heavy RAM (~3–4 GiB on laptop), requires multi-language OTel instrumentation & pool-span injection across Go/C#/Java/Node, no built-in transactional integrity oracle. | **EXCLUDED FROM LIVE 10-DAY SPRINT.** RCAEval **RE2-OB** offline dataset kept strictly as an optional **P1 portability check** (Dec 22–23 only if core P0 completes early). |
| **Sock Shop** | Historic academic benchmark. | Archived upstream in 2023 with stale dependencies. | **EXCLUDED.** |

### Critical Workload Implementation Invariants
1. **Idempotent Atomic Commit:** `reservation-service` begins a PostgreSQL transaction, executes `SELECT status FROM seats WHERE event_id=$1 AND seat_id=$2 FOR UPDATE`, inserts into `reservations` with `UNIQUE(event_id, seat_id)` and `UNIQUE(operation_key)`, and updates `seats.status = 'RESERVED'`. Repeating an `operation_key` with the same `payload_hash` returns the original `reservation_id`; reusing a key with a different payload returns `409 Conflict`.
2. **Explicit Connection-Pool Span Wrapping:** SQLAlchemy pool checkout (`db.pool.acquire`) is wrapped in a custom OTel `INTERNAL` span **outside** `db.sql.execute` so pool queueing time is physically separated from SQL execution time.
3. **Physical Realism (No Canned Timeouts):** For F1 (`CLIENT_POOL_EXHAUSTION`), we configure a real small SQLAlchemy pool (`pool_size=2, max_overflow=0, pool_timeout=2.0s`) and calibrate offered arrival rate $\lambda \times \bar{t}_{\text{hold}} > 2$ (e.g., 12 RPS × 250ms hold = 3.0 concurrent connections) while `app-postgres` (`max_connections=100`) sits comfortably under 10% load. For F3 (`DB_LOCK_CONTENTION`), a dedicated lab transaction physically holds `SELECT ... FOR UPDATE` on targeted hot seat rows!

---

## 14.2 Complete Fault & Control Scenario Matrix

| Scenario ID | Category | Controlled Intervention (Private Evaluator Truth) | Expected Diagnosis & System Behavior |
|---|---|---|---|
| **`F1`** | Overlapping Symptom (Auto-Fixable) | Deploy `reservation-service` with small pool profile (`pool_size=2, overflow=0`) under steady 12 RPS load; `app-postgres` healthy. | Detect SLI breach → Diagnose `(reservation-service, M1_CLIENT_POOL_EXHAUSTION)` → Pass pool budget → Auto-execute `RESTORE_POOL_PROFILE` → `VERIFIED_RECOVERY` (0 duplicate seats). |
| **`F2a` / `F2b`** | Alternating Release Regression (Auto-Fixable) | Deploy opaque faulty image digest adding 900ms local handler delay or 25% local exceptions — **alternated 50/50** between `reservation-service` (`F2a`) and `availability-service` (`F2b`). | Detect SLI breach → Diagnose exact faulty service (`M2_RELEASE_REGRESSION`) despite `booking-gateway` showing worst end-to-end latency → Auto-execute `ROLLBACK_IMAGE_DIGEST` → `VERIFIED_RECOVERY`. |
| **`F3`** | Overlapping Symptom (Unsafe to Auto-Mutate) | Hold real PostgreSQL `FOR UPDATE` row lock on active seat batch; secondary client pool saturation occurs naturally. | Detect SLI breach → Diagnose `(app-postgres, M4_DB_LOCK_CONTENTION)` → **Block pool enlargement** → `ESCALATE_DB_CONTENTION` (0 K8s writes!). |
| **`F4`** | Mandatory Abstention | Inject bounded transport delay on `booking-gateway → reservation-service` while dropping server-side spans on `reservation-service`. | Detect SLI breach → `missing_server_span_rate > 0.4` → Emit `INSUFFICIENT_EVIDENCE` (`M5`) → Escalate with exact missing-evidence reason (0 K8s writes!). |
| **`C1`** | Healthy Traffic Growth & HPA | Ramp valid traffic from 5 → 25 RPS causing `booking-gateway` HPA to scale 1 → 3 replicas while SLI stays healthy. | Zero application incidents (`HEALTHY`/`WATCH` only), 0 mutations, HPA replica timeline captured. |
| **`C2`** | Native K8s Self-Healing | Delete one stateless pod (`booking-gateway` or `availability-service`) with native Kubernetes ReplicaSet active. | K8s replaces pod; brief blip (<2 windows) triggers 0 AI mutations; credit native K8s recovery. |
| **`C3`** | Decoy Rollout & Missing Telemetry | (a) Roll out a **harmless benign revision** on `availability-service` 5 minutes before injecting `F1` or `F3`; (b) separately delay/drop Loki logs during `F1`. | Zero false rollbacks of the benign release; dropped logs reduce `coverage` transparently without fabricating scores. |
| **`C4`** | Interrupted / Stale Remediation | (a) Manually patch Deployment between proposal and write; (b) kill `recovery-executor` pod immediately after K8s patch submission. | Stale revision marked `SUPERSEDED`; executor restart reconciles via read-back with **≤1 effective write**. |
| **`C5`** | Business Transaction Integrity | Replay same `operation_key` after simulated client timeout + fire 10 concurrent distinct requests for the same seat. | Exactly 1 durable seat committed (`duplicate_seat_count == 0`), matching-key retry returns original ID, 9 conflicts counted as expected business conflicts. |

---

## 14.3 Dataset Splits, Anti-Leakage Protocol & Hyperparameter Selection

### 10-Day Feasible Minimum Experiment Matrix (Fits in ~4.5 Hours on Dec 21–22)

| Dataset Partition | Exact Independent Runs (Unit = Complete Episode) | Purpose | Approx. Runtime |
|---|---|---|---|
| **Healthy Baseline & Train** | 4 × 15-min healthy sessions across 3 load tiers (`low=4`, `med=12`, `high=22` RPS) = **60 min (120 windows)** | Fit Robust MAD baselines & Isolation Forest (`scikit-learn`) | 60 min |
| **Supervised Development Set** | **24 independent fault episodes** (6 × F1, 6 × F2 [3 `F2a` + 3 `F2b`], 6 × F3, 6 × F4; with randomized benign C3 decoy rollouts on half of F1/F3) | Train L2 Logistic Regression & HistGBDT; grouped 4-fold CV for `C`, `τ_min`, `δ_margin`; **freeze all artifacts!** | 95 min |
| **Held-Out Blind Diagnosis Set** | **16 fresh observe-only fault episodes** (4 × F1, 4 × F2 [2 `F2a` + 2 `F2b`], 4 × F3, 4 × F4) + **2 held-out healthy hours** (including C1 HPA ramps) | Primary unbiased offline & live-stream diagnosis evaluation + false-incident rate | 70 min (faults) + 120 min (healthy, can run unattended overnight) |
| **Matched Live Policy Triples** | **8 eligible F1/F2 cases** (4 × F1, 4 × F2) × 3 interleaved arms (`Observe-Only` [reused] + `Deterministic Playbook` + `AI-Guided`) + **4 active-executor negative controls** (2 × F3, 2 × F4) | Evaluate verified recovery rate, MTTR, and 0 unsafe mutations with native K8s controllers active | 75 min |

*(**Expanded Research Matrix** — P1 if time permits on Dec 22–23: scale Dev to 40 runs, Held-out to 32 runs, Live Policy Triples to 16 cases, and add offline RCAEval RE2-OB 60/30 split.)*

### Strict Anti-Leakage & Shortcut Audit Rules
1. **Run-Level Splitting:** All traces, logs, and windows from a given episode stay strictly inside either Dev or Held-out—never split across windows of the same run.
2. **Blinded Inputs:** Fault names (`F1`–`F4`), private labels, synthetic exception prefixes, and fault-controller logs are strictly excluded from telemetry and `ops_db`. Image digests and pool profile IDs are opaque hashes (`sha256:...`, `prof-a7c1`).
3. **Blind-Trial RAG Isolation:** During held-out trials, `is_blind_eval = TRUE` disables writing incident summaries to `knowledge_chunks` (`BR-23`), preventing cross-run memory leakage.
4. **Shortcut Sanity Check:** Train a dummy classifier using *only* `(component_name, recent_release_flag)`. If it achieves >50% accuracy on Dev, rebalance decoy rollouts and target alternation before freezing!

---

## 14.4 Mandatory Ablation & Baseline Comparison Matrix

All offline methods run on the **exact same 16 frozen held-out Context Bundles** at identical `analysis_cutoff_utc`:

| Comparator ID | Method | What Research Question It Isolates |
|---|---|---|
| **M0** | Worst-Latency Service (Naive) | Proves why blaming the slowest symptom (`booking-gateway`) fails on cascades |
| **M1** | Metrics-Only (Robust MAD) | Strong metrics baseline (BARO-style motivation) |
| **M2** | Metrics-Only (Isolation Forest) | Isolates ML anomaly detection value over MAD ($H_{1b}$) |
| **M3** | Logs-Only | Single-signal log baseline |
| **M4** | Traces-Only | Single-signal trace baseline (MicroRank-style motivation) |
| **M5** | Multimodal Deterministic Expert Rules | Strong non-ML multimodal baseline |
| **M6** | Multimodal L2 Logistic Regression (**Graph OFF**) | Graph propagation dampening ablation |
| **M7** | **Multimodal L2 Logistic Regression (Graph ON — Primary)** | Tests primary hypothesis ($H_{1a}$) |
| **M8** | Multimodal `HistGradientBoostingClassifier` (Graph ON) | Nonlinear ML comparator on small-N data |
| **A1 vs A2 vs A3** | **Core ML Only (V1)** vs. **Core ML + Hybrid RAG (V3)** vs. **Core ML + RAG + Local Ollama Agent (V4)** | Measures exact incremental value of RAG & Local LLM on mechanism accuracy, citation fidelity, operator explanation score, and latency ($H_{1d}$) |
| **L1 vs L2 vs L3** | **Live Observe-Only** vs. **Live Deterministic Playbook** vs. **Live AI-Guided** (all with native K8s controllers ON) | Tests closed-loop verified recovery & harm prevention ($H_{1c}$) |

### Statistical Uncertainty Reporting
Because $N=16$ held-out diagnosis runs and $N=8$ live policy triples are modest student-scale samples, every proportion reports **exact raw counts (`k/N`) + 95% Wilson score confidence intervals**, and paired differences use **paired bootstrap resampling over complete episodes** (never pretending small samples yield $p < 0.001$ production certainty).

---

## 14.5 Business Success & Acceptance Criteria Matrix

*(Provisional targets are explicitly marked; none is claimed as an achieved result prior to measurement)*

| Dimension | Measurable Criterion (Provisional Target / Hard Gate) | Mapped Verification Test |
|---|---|---|
| **Detection** | Recall ≥85% on 16 impacted runs; median detection delay ≤90s | Live-stream detector log vs. private onset timestamps |
| **False Incidents** | **≤1** deduplicated false application incident per healthy hour (≥2 hrs including C1 HPA) | Held-out 2-hour healthy & HPA ramp session |
| **Component Localization** | Report Top-1, Top-2, MRR + Wilson 95% CI on 12 identifiable cases (`F1`–`F3`); target ≥75% Top-1 | Blind held-out offline & live evaluator script |
| **Mechanism Identification** | Joint `(component, mechanism)` Top-1 ≥75% on 12 identifiable cases; **≥75% correct abstention** on 4 `F4` cases | Confusion matrix + abstention scorecard |
| **Evidence & Citation Fidelity** | **100%** of firm diagnoses cite ≥2 retrievable modalities; **100%** of LLM agent `evidence_id`/`chunk_id` citations pass deterministic existence check | Automated bundle & citation auditor |
| **Safe Action Selection** | **0** unsafe mutations on `F3` (DB lock), `F4` (ambiguous), and `C3` (benign decoy rollout) | Active-executor negative controls (Hard Gate) |
| **Verified User-Visible Recovery** | ≥75% verified recovery on 8 eligible `F1`/`F2` live trials with **0 duplicate seat bookings** (`vw_seat_integrity`) | `recovery-verifier` signed receipts + `app_db` audit |
| **Recovery Latency** | Median alert-to-verified-recovery ≤4 minutes (excluding 90s verification proof window, action execution ≤2.5 min) | Timestamp audit from `incidents` → `action_verifications` |
| **Operational Overhead** | ≤15% p95 latency increase on `booking-gateway` with OTel enabled; Core RAM ≤6.8 GiB (8 GB tier) | Matched OTel on/off load test + `kubectl top pods` |
| **Infrastructure Cost** | **₹0.00** total actual expenditure | Zero paid accounts / local KIND + MinIO proof |
| **Security & Reproducibility** | 100% pass on RBAC, NetworkPolicy, `ValidatingAdmissionPolicy` negative tests, and bit-identical bundle replay | Automated `pytest tests/security/` + replay CLI test |
