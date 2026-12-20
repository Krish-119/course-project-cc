# AGENTS.md — AIOps Platform Engineering Instructions

## 1. Project Objective & Constraints
- **Official Course Project:** *AIOps Root Cause Analysis Using Metrics, Logs and Distributed Traces* (100% greenfield; never reference or reuse unrelated external projects).
- **Operational Lifecycle:** `Observe → Detect → Investigate → Diagnose → Remediate → Verify`.
- **Product vs. Workload:** The **AIOps platform** (`platform/`, `console/`) is the product. The minimal 3-service **Seat Reservation** app (`workload/`) exists solely as a monitored test workload.
- **Hard Constraints:** 2 students · **₹0 budget** (100% open-source local-first; zero paid cloud VMs or paid LLM APIs) · **Working demo by 20 December 2026** · **Final evaluation & submission by 23 December 2026**.

## 2. Approved Architecture Summary
- **5 Platform Deployables (`aiops-platform`):** `operations-api` (FastAPI), `intelligence-worker` (Python), `recovery-executor` (isolated K8s actuator), `recovery-verifier` (independent synthetic probe), `operations-console` (React 18 + TypeScript + Vite). Coordinated via **PostgreSQL `FOR UPDATE SKIP LOCKED`** queues (no Kafka/RabbitMQ/Redis/Celery).
- **8-Layer CPU-Only Intelligence:** (L1) Workload-conditioned Robust MAD + Isolation Forest, (L2–L4) Context Builder + clipped-union trace self-time + log dedup + NetworkX child-wait dampening, (L5) 18-feature leak-free L2 Logistic Regression ranker vs. Deterministic Expert Rules + Abstention Gate, (L7) PostgreSQL 16 FTS + `pgvector` HNSW (`BAAI/bge-small-en-v1.5`) Hybrid RAG over curated docs only, (L6) Optional non-blocking local **Ollama `qwen2.5:3b-instruct`** bounded 4-step read-only agent (`UNAVAILABLE_FALLBACK` when offline), (L8) Typed remediation planner + Pool Budget check + K8s 1.30+ CEL `ValidatingAdmissionPolicy` + independent verification.
- **Infrastructure (₹0):** Local **KIND v1.31+ with Calico CNI** (enforced `NetworkPolicy`), `ingress-nginx` TLS, Metrics Server + `booking-gateway` HPA (`1..3`), separate `app-postgres` & `ops-postgres` (`pgvector`) PVCs, local **MinIO** S3-compatible store, OTel Collector + Prometheus + Loki + Tempo (24h raw retention).

## 3. Source-of-Truth Specifications
Read [`REPOSITORY_MAP.md`](REPOSITORY_MAP.md) first; open **only** the 1–3 specs needed for your assigned task:
- Consolidated 26-section spec: [`AIOps_Greenfield_Final_Engineering_Plan.md`](AIOps_Greenfield_Final_Engineering_Plan.md)
- Master index: [`AIOps_Greenfield_Master_Plan.md`](AIOps_Greenfield_Master_Plan.md)
- Modular specs (`docs/01`–`docs/17`): Scope (`01`), Literature & Industry (`02`), Research Gap Matrix (`03`), System Architecture (`04`), AI/ML & Ranking Math (`05`), Context Builder (`06`), RAG & Agent (`07`), SRS (`08`), Business Rules `BR-01..24` (`09`), DB SQL DDL (`10`), API `/api/v1` (`11`), Cloud Infra (`12`), Remediation & Security (`13`), Experiments (`14`), ADRs & Feasibility Gates `FT-01..04` (`15`), 10-Day Roadmap (`16`), Risks & Exclusions (`17`).
- Visual direction: `AIOps_16_UI_Images.zip` + `.agents/skills/aiops-frontend-design/SKILL.md` (functionality is governed by `docs/08` & `docs/11`).

## 4. Mandatory Engineering & Simplicity Rules
1. **Verify Before Completion:** Never claim tests pass, manifests work, or bugs are fixed without executing the real command and inspecting actual stdout/exit code.
2. **Ponytail Simplicity:** Implement the smallest complete change that satisfies all requirements. Never add Kafka, Redis, Qdrant/Chroma, PyTorch/GNNs/Autoencoders, Istio, Next.js, Vercel hosting, or unrequested abstractions—and never cut security, RBAC, validation, observability, or tests to save lines.
3. **No Fabricated Data:** Never fabricate telemetry, training runs, model accuracy, or live dashboard metrics. Keep ranking scores explicitly labeled as uncalibrated `ranking_score` (never `% probability`).
4. **No Silent Failures:** Propagate explicit error codes and mark missing/stale telemetry as `UNAVAILABLE`/`STALE` rather than zeroing it as healthy.

## 5. Requirements-Based Testing Policy
- Derive tests independently from `docs/08` (`FR`/`NFR`), `docs/09` (`BR`), `docs/10`, `docs/11`, and `docs/13`—never by mirroring buggy code.
- Cite originating IDs (`FR-xx`, `BR-xx`, `FT-xx`) in every mandatory test. Never weaken assertions to make incorrect code pass.
- Include negative tests for RBAC (`403`), idempotency (`409`), concurrency locks, CEL admission denials, kill switch, and `F3`/`F4`/`C3` zero-write safety.

## 6. Hard Security Restrictions
- **Zero LLM Write/Shell Power:** Neither the LLM agent nor `intelligence-worker` may hold K8s write RBAC, `app_db` write access, or shell tools.
- **Scoped Executor Only:** Only `recovery-executor` (`aiops-executor-sa`) may patch `reservation-service`/`availability-service` in `app-workload`, subject to Pool Budget math and CEL `ValidatingAdmissionPolicy`.
- **Leakage & Secret Hygiene:** Never commit secrets, expose raw telemetry stores via Ingress, log credentials/SQL bind values, or feed service names/fault labels/future timestamps into ML features.

## 7. Progressive Disclosure, Skill Activation & Swarm Coordination
- **Skill Registry:** Check [`.agents/SKILL_REGISTRY.md`](.agents/SKILL_REGISTRY.md) and activate only skills matching your task (`aiops-repository-navigation` first, then domain skills).
- **Coordinator Briefs:** Pass each specialist **only** its assigned objective, relevant `FR`/`BR` IDs, 1–3 spec links, target write paths, applicable skills, acceptance tests, and dependencies—never dump all 19 docs into every worker.
- **Required Specialist Handoff Format (Compact):**
  1. `Files changed`
  2. `Contracts affected` (API/DB/schema/K8s)
  3. `Tests executed` (exact commands)
  4. `Actual results` (pass/fail counts + key metrics)
  5. `Unresolved defects`
  6. `Next required action`
- Update `REPOSITORY_MAP.md` whenever modules, APIs, migrations, or boundaries change.

## 8. Desktop engineering workflow
- Only the primary thread (GPT-6.3 Astra) coordinates work. For authorized engineering work consult reports/ASTRA_RESUME_HANDOFF.md and the latest reports/NEXT_PHASE_EXECUTION_LEDGER.md entry. Respect pauses. Plan one acceptance condition, decide architecture, review scoped diffs and evidence, and record verified progress in the ledger.
- Use no worker for trivial checks or planning. Use at most one active worker across both tools. Wait for completion before switching. Workers must never delegate or invoke other agents.
- Prefer Antigravity for routine coding, Docker, Kubernetes, databases, frontend, training runs and tests. From the project root use `agy --model gemini-4-hydrogen-high --print $brief` with a single literal task brief. Include "No delegation, no other agents, preserve unrelated edits, respect permissions, report only the six handoff items in <=150 words." Include scope, paths, acceptance check and stop condition. Exclude secrets and full transcripts.
- For complex implementation reasoning use the project custom agent `sol` (gpt-6.2-sol) with a fresh scoped brief. Avoid duplicate reviews and automatic retries. If a model or quota is unavailable, report the blocker. Never use paid API fallbacks, permission bypasses or Ollama for development. Keep operational dispatch disabled.
