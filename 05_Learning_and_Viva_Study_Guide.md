# AIOps Project — Plain-English Learning & Viva Study Guide (For Arihant & Krish)
**Project:** AIOps Root Cause Analysis Using Metrics, Logs and Distributed Traces
**Goal of this document:** Understand every part of our architecture, ML models, RAG/LLM assistant, safety gates, and live demo results in simple English so both teammates can answer any question from Dheeraj Sir with confidence.

---

## 1. The 30-Second Elevator Pitch (What to Say First)
> "Sir, conventional monitoring tools only show red graphs and alert floods—an engineer still has to manually dig through metrics, logs, and traces to guess what broke. Our project is a ₹0, open-source, Kubernetes-native AIOps platform that runs the complete **Observe → Detect → Investigate → Diagnose → Remediate → Verify** lifecycle across two microservices apps (**Seat Reservation** and **Order Processor**). It correlates Prometheus metrics, Loki logs, and Tempo traces, ranks probable root causes using CPU-friendly ML models, lets operators chat with a local **Ask AI** assistant grounded in approved runbooks, applies **only** owner-approved, allowlisted, reversible fixes through Kubernetes admission guards, and independently verifies recovery across 3 fresh traffic windows."

---

## 2. System Architecture (How the 7 Platform Services Work Together)
We run a local two-node **KIND Kubernetes** cluster with **Calico CNI** (default-deny `NetworkPolicy` isolation) across three namespaces:
1. **`app-workload` (Monitored Test Apps — NOT the product):**
   - **Seat Reservation:** `booking-gateway` (with HPA 1→3 pods), `reservation-service`, `availability-service`, `app-postgres`.
   - **Order Processor:** `order-processor` (independent second workload proving our engine is NOT hardcoded to one app).
2. **`aiops-observability` (Telemetry Stack):**
   - **OpenTelemetry Collector** receives signals from both apps.
   - **Prometheus** stores numeric **metrics** (latency p95, error rate, CPU/RAM, pool wait, DNS errors, queue depth).
   - **Loki** stores structured **logs**.
   - **Tempo** stores **distributed traces** (so we can separate a service's own `self_time` from `child_wait` waiting on downstream calls!).
3. **`aiops-platform` (Our Actual Product — 7 Deployables + `ops-postgres`):**
   - **`operations-console` (React 18 + TypeScript + Vite):** Operator/Admin/Viewer web dashboard (`http://127.0.0.1:18760/`).
   - **`operations-api` (FastAPI):** Auth (HttpOnly JWT + CSRF + RBAC), incident inbox, live notifications, approval API, Ask AI relay.
   - **`intelligence-worker` (Python):** Continuous observer, anomaly detector, Context Builder, 97-feature ML ranker, Hybrid RAG (`pgvector` + FTS), and read-only `Ask AI` handler (`:8090`). Zero K8s write permissions!
   - **`recovery-executor` (Python):** Evaluates deterministic policy/pool-budget/DB-lock preflight and mints short-lived permits. Zero direct K8s patch RBAC!
   - **`mutation-broker` (`aiops-broker-sa`):** Isolated actuator that applies allowlisted K8s patches ONLY with a valid permit.
   - **`remediation-admission-webhook` + Kubernetes CEL `ValidatingAdmissionPolicy`:** Fail-closed admission guards that verify permit signature/expiry/diff hash and block forbidden edits (`securityContext`, `serviceAccountName`, `volumes`, `replicas`).
   - **`recovery-verifier` (Python):** Independent probe & clearance checker — runs 3 consecutive 30s booking windows + `vw_seat_integrity` + Prometheus clearance before declaring `VERIFIED_RECOVERY`.
   - **Queueing without Kafka/Redis:** All services coordinate via **PostgreSQL `FOR UPDATE SKIP LOCKED`** durable job queues (keeping budget ₹0 and RAM ~700 MiB).

---

## 3. How Detection, Correlation & ML Root Cause Analysis Work (Step-by-Step)
1. **Observe & Detect (Layer 1):** Every cycle, `observer_loop.py` reads metrics, logs, traces, and K8s pod/deployment state. It uses **Median + Median Absolute Deviation (MAD)** (resistant to outliers) and **Isolation Forest** to detect sustained SLI breaches—ignoring one-off spikes and deduplicating repeat breaches into one open incident.
2. **Context Builder & Dependency Graph (Layers 2–4):** Freezes all evidence strictly at `analysis_cutoff_utc` (preventing future data leakage!). Uses **clipped-union span self-time** + **NetworkX child-wait dampening** so `booking-gateway` is NOT wrongly blamed when `reservation-service` or `app-postgres` is the real bottleneck.
3. **97-Feature Generalized ML Ranker (Layer 5):** Converts multi-modal evidence into 97 leak-free numeric features (never feeding service names or fault labels as shortcuts!).
   - **Primary model:** **L2 Logistic Regression** (`100%` simulated held-out F1, **`0.108 ms`** median inference, interpretable, fast on CPU).
   - **Shadow & comparison models:** **Histogram Gradient Boosting** (`98.95%` F1, `11.19 ms`) running in shadow mode + **Temporal CNN** (`93.77%` F1, `0.063 ms`).
   - **Single-fault benchmark:** **`113 / 120` (94.17%)** exact component + mechanism accuracy.
   - **Honest Abstention (`UNK-01`):** If evidence is missing or weak, the system outputs `Insufficient evidence` instead of guessing, and scores are explicitly labeled uncalibrated `ranking_score` (never `% probability`).

---

## 4. How Ask AI & Approved-Runbook RAG Work (Layers 6–7)
- **Curated Knowledge Base:** 8 structured approved runbooks (`rb-*.md`, 14 docs / 78 chunks total) covering telltale symptoms, confirming evidence, ordered diagnostic steps, prerequisites, expected change, rollback, recovery checks, and escalation criteria.
- **Hybrid RAG:** Combines PostgreSQL **Full-Text Search (`tsvector`)** + **`pgvector` HNSW cosine similarity** using local quantized **`onnx-all-MiniLM-L6-v2`** (384-d, single-threaded `batch_size=8` keeping worker RSS at `271 MiB`), fused with Reciprocal Rank Fusion (RRF).
- **Local LLM (`qwen3.5:4b` via Ollama):** Called over a bearer-authenticated loopback proxy (`127.0.0.1:11435`, `think: false`, `tools` forbidden). Answers in **2.5–3.9s** on Arihant's RTX 3050 GPU.
- **Prompt-Injection & Grounding Guard:** Logs and runbooks are treated as **untrusted data, never commands**. Every citation is validated against retrieved chunk IDs (fabricated IDs stripped). If Ollama is offline or times out, `Ask AI` returns HTTP 200 with deterministic grounded runbook guidance (`UNAVAILABLE_FALLBACK` / `TIMEOUT_FALLBACK`).

---

## 5. Why Only One Automated Fix Is Live Today (5 Safety Gates)
Our catalogue defines **44 failure mechanisms (98 subcases)**, **11 typed allowlisted actions** (pool restore, image rollback, rolling restart, etc.), and **12 manual-only escalations** (DB locks, DNS/Calico policy, hardware/node faults).
For any automated action to run, it must pass **5 independent gates**:
1. **ML + evidence confirmation** (not an LLM guess).
2. **Policy & math pre-checks** (global kill switch off, `blocked_sessions == 0`, worst-case PostgreSQL connection budget `C_demand <= 0.85 * max_connections`, target UID/resourceVersion unchanged).
3. **Explicit `ADMIN` approval** in the browser on the exact proposal digest (`VIEWER` and `OPERATOR` get `403`; drifted/duplicate approvals get `409`).
4. **Kubernetes CEL + Webhook admission guards** verify the signed permit and block forbidden fields.
5. **Independent 3-window verification** (`30/30` fresh bookings, `p95 <= 500ms`, `0` duplicate/orphan seats, Prometheus clearance)—or automatic `COMPENSATING_REVERT` rollback on failure.

**Live Proof Captured on 20 Dec 2026 (`c84a5fd5` / action `7eb5d89d`):**
- Baseline `15/5/2.0` (`26/26` bookings, `p95 = 204.56 ms`)
- Fault `2/0/2.0` (`63.8s` detection → `1.04s` popup, `p95 = 1690.92 ms`, HTTP 500s)
- Browser `Admin` clicked `Approve` → Autonomous patch & read-back **`10/5/5.0`** (`reservation-pool-good-v1`)
- Independent Verifier: **`VERIFIED_RECOVERY`** (`3/3` windows, `30/30` probes, `p95 = 289.39 ms`, `mechanism_cleared = true`) + **`33/33` post-recovery bookings (`p95 = 203.04 ms`, `0` duplicates/orphans)**
- Post-rehearsal: Restored to `15/5/2.0` and re-locked all 4 safety gates (`OBSERVE_ONLY`, `DISABLED`, `can-i patch = no`).

---

## 6. Top 10 Viva Questions Dheeraj Sir May Ask (With Crisp Answers)
1. **Why not use Kafka/Redis/Qdrant or paid OpenAI APIs?**
   → Course constraint is ₹0 local-first on student hardware. PostgreSQL 16 gives us ACID state, `FOR UPDATE SKIP LOCKED` job queues, FTS, and `pgvector` HNSW in one database (~709 MiB total platform RAM).
2. **Why Logistic Regression over Deep Learning (TCN) or HistGBDT?**
   → On our held-out benchmark, L2 Logistic Regression scored highest (`100%` F1 vs `98.95%` HGB / `93.77%` TCN), runs in `0.108 ms` on CPU, is transparent to audit, and HGB still runs in shadow mode for comparison.
3. **How do you prevent blaming the gateway when the database or downstream service is slow?**
   → Distributed trace clipped-union **self-time** minus **child-wait** + NetworkX dependency-graph dampening attributes the delay to the originating service.
4. **Can the LLM (`qwen3.5:4b`) run `kubectl` or break the cluster?**
   → Never. `intelligence-worker` has zero Kubernetes write RBAC and zero shell tools. The LLM only explains evidence and cites approved runbooks.
5. **What if Ollama crashes or a laptop has no GPU?**
   → Core detection, ML diagnosis, Hybrid RAG, approvals, execution, and verification do NOT depend on Ollama. `Ask AI` gracefully returns `UNAVAILABLE_FALLBACK` with grounded runbook steps.
6. **Why didn't you automate DNS failures (`NET-03`) or DB locks (`DB-02`)?**
   → Enlarging connection pools during a DB lock makes lock pileups worse, and blind DNS/NetworkPolicy edits risk outages or security bypasses. Real SRE platforms escalate those manually.
7. **How do you know recovery actually worked instead of just seeing a Ready pod?**
   → `recovery-verifier` sends 30 fresh user-facing booking requests across 3 consecutive 30s windows, checks `p95 <= 500ms`, verifies `vw_seat_integrity` (`0` duplicate/orphan seats), and checks Prometheus mechanism clearance.
8. **How do you prevent duplicate incidents or duplicate fixes?**
   → Observer deduplicates by active `(app_id, incident_key)`, notifications deduplicate by `incident_id`, and approvals enforce optimistic locking, `action_digest`, and idempotency (`409` on drift/duplicate).
9. **What cloud computing concepts are demonstrated?**
   → Containerization (Docker), orchestration (2-node KIND Kubernetes), CNI network isolation (Calico `NetworkPolicy`), autoscaling (HPA 1→3 on `booking-gateway`), RBAC + CEL/Webhook admission control, persistent storage (PVCs + MinIO), and OpenTelemetry observability.
10. **What proves the engine is generalized and not hardcoded to Seat Reservation?**
    → Both **Seat Reservation** (3-tier DB app) and **Order Processor** (async queue + DNS workload) are monitored, diagnosed (`DB-01`/`DB-02` vs `NET-03`/`TRF-03`), and investigated through the exact same pipeline.
