# 16. Implementation Roadmap (10-Day Demo + 3-Day Polish) & Repository Contract

**Project:** AIOps Root Cause Analysis Using Metrics, Logs and Distributed Traces  
**Timeline:** **10 December – 20 December 2026** (Working End-to-End Demo) + **21–23 December 2026** (Held-Out Evaluation, Ablations, Report & Defense Rehearsal)  
**Team Split:** **Student A** (Workload, Observability, Kubernetes/Infra, Executor, Verifier) & **Student B** (Ops DB, Context Builder, AI/ML Ranker, RAG/Agent, Operations API & Console), both accelerated by Antigravity & Codex.  
**Engineering Rule:** Never build frontend UI before telemetry correlation (`FT-01`), context replay, and mechanism separation are verified!

---

## 16.1 Final Greenfield Repository Structure

```text
course project/
├── AIOps_Greenfield_Master_Plan.md            # Executive entrypoint & index
├── AIOps_Greenfield_Final_Engineering_Plan.md # Consolidated 26-section master spec
├── docs/                                      # 01_PROJECT_SCOPE.md .. 17_RISK_AND_ASSUMPTION_REGISTER.md
├── contracts/                                 # JSON Schemas (context_bundle_v1, diagnosis_v1, action_v1, receipt_v1)
├── knowledge/                                 # Versioned Markdown+YAML runbooks & mechanism catalogue for RAG
│   ├── mechanisms/                            # M1..M5 catalogue docs
│   ├── runbooks/                              # rb-m1-pool-restore.md, rb-m2-image-rollback.md, rb-m3-restart.md, rb-m4-db-escalate.md
│   └── policies/                              # infra-guardrails.md
├── workload/                                  # Monitored Seat Reservation Test Workload (NOT the product)
│   ├── booking-gateway/
│   ├── availability-service/
│   ├── reservation-service/
│   └── db/init.sql                            # app_db schema + vw_seat_integrity + vw_db_waits
├── platform/                                  # AIOps Product Backend (4 Python services)
│   ├── shared/                                # Pydantic schemas, DB pool, OTel config, HMAC utils
│   ├── operations-api/                        # FastAPI /api/v1 + Alembic migrations (ops_db)
│   ├── intelligence-worker/                   # detector/, context/, graph/, features/, ranking/, rag/, agent/, planner/
│   ├── recovery-executor/                     # K8s conditional patcher, pool-budget checker, crash reconciler
│   └── recovery-verifier/                     # Synthetic reservation probe + vw_seat_integrity + HMAC receipt sender
├── console/                                   # 5th Deployable: React 18 + TypeScript + Tailwind SPA (3 routes)
├── deploy/
│   ├── compose/                               # Phase 0 local rapid dev Docker Compose
│   ├── k8s/
│   │   ├── kind-config.yaml                   # KIND v1.31+ (disableDefaultCNI: true for Calico)
│   │   ├── base/                              # workload/, observability/, platform/, policies/ (NetworkPolicy + CEL Admission)
│   │   └── overlays/                          # local/ (default ₹0), cloud/ (portable reference)
│   └── terraform/                             # Syntax-validated portable cloud IaC reference (unprovisioned at ₹0)
├── experiments/
│   ├── runner/                                # External load driver & bounded fault injector (F1..F4, C1..C5)
│   ├── evaluator/                             # Private ground-truth store (never mounted in cluster) + ablation & Wilson CI scripts
│   └── splits/                                # Pinned run manifests & checksums
├── scripts/                                   # bootstrap.ps1, backup_dbs.ps1, restore_verify.ps1, teardown.ps1
├── tests/                                     # unit/, contract/, integration/, security/, e2e/
├── .github/workflows/ci.yml                   # ₹0 GitHub Actions lint + typecheck + pytest + kustomize/terraform validate
└── release_manifest.json                      # Pinned Python/Node/K8s/container digests
```

---

## 16.2 Version-Locking & CI/CD Policy (₹0)

- **Runtime Pinning:** Python `3.12.x`, Node `20 LTS`, PostgreSQL `16.x` (`pgvector/pgvector:pg16` pinned by digest), KIND `v1.31.x`, Calico `v3.28.x`, OTel Collector Contrib `0.114+`, Prometheus `v2.55+`, Loki `3.2+`, Tempo `2.6+`, MinIO pinned release tag, Ollama `qwen2.5:3b-instruct` pinned digest. Exact SHAs recorded in `release_manifest.json` on Day 1.
- **Dependency Locking:** `uv.lock` (Python) and `package-lock.json` (Frontend) committed to Git. No unpinned `latest` container tags in Kubernetes manifests!
- **GitHub Actions CI (`.github/workflows/ci.yml` — ₹0 free tier):** Runs on every PR/push: (1) `ruff check` & `mypy`, (2) `pytest tests/unit tests/contract`, (3) `npm run typecheck && npm run build` in `console/`, (4) `kustomize build` + `kubeconform` validation of K8s/CEL manifests, (5) `terraform validate` on `deploy/terraform/`.

---

## 16.3 Day-by-Day Phased Execution Plan (10 Dec – 23 Dec 2026)

| Phase & Dates | Owner Split | Objective & Deliverables | Dependencies | Required Tests & Acceptance Gate | Failure Condition & Fallback Plan |
|---|---|---|---|---|---|
| **Phase 0 · Days 1–3** *(10–12 Dec)* **Vertical Slice & Telemetry Gate (`FT-01`)** | **A:** Seat Reservation services (`gateway`, `availability`, `reservation`), `app_db` DDL, Compose + OTel SDKs + F1/F3 scripts.<br>**B:** JSON schemas (`contracts/`), repo bootstrap, CI, `ops_db` Alembic DDL, synthetic client + C5 integrity test. | Prove real W3C traces, structured logs, Prometheus metrics, explicit `db.pool.acquire` vs. `db.sql.execute` spans, idempotent seats, and contrasting F1 vs. F3 telemetry. | Approved spec pack (this doc set). | **Gate (`FT-01`):** 100-request chain yields ≥95 correlated traces+logs; C5 concurrent test yields 0 duplicate seats; F1 shows `pool_vs_sql >= 0.70` & `blocked=0`; F3 shows `pool_vs_sql <= 0.35` & `blocked>=1`. | **Fail:** Pool wait hidden inside SQL span.<br>**Fallback:** Wrap `engine.connect()` explicitly in manual OTel span and tune RPS/hold time until physically separated before proceeding. |
| **Phase 1 · Days 4–5** *(13–14 Dec)* **KIND Cluster, Observability & Context Builder (`FT-04`)** | **A:** KIND v1.31+ + Calico CNI, `otel-collector`, Prom, Loki, Tempo, MinIO, `metrics-server`, `NetworkPolicy`, `app-workload` K8s manifests.<br>**B:** `ops-postgres` (`pgvector`), Context Builder parallel adapters, MinIO SHA-256 bundle export, deterministic replay CLI. | Running local K8s cluster with enforced `NetworkPolicy` and bit-identical offline replay of frozen Context Bundles. | Phase 0 (`FT-01` pass). | **Gate (`FT-04`):** Core cluster RAM ≤6.8 GiB; Calico blocks cross-namespace TCP; Context Bundle replays bit-identically after Prometheus/Loki stopped. | **Fail:** Laptop RAM exceeds 7.5 GiB.<br>**Fallback:** Reduce Prom/Loki/Tempo retention to 12h and cut scrape interval to 20s; keep all 3 telemetry modalities intact. |
| **Phase 2 · Days 6–7** *(15–16 Dec)* **Intelligence Worker: AI/ML + Hybrid RAG + Optional Agent (`FT-02`, `FT-03`)** | **A:** Fault/control runner scripts (`F1`, `F2a/b`, `F3`, `F4`, `C1`–`C3`), collect 60 min healthy + 24 dev episodes.<br>**B:** MAD + Isolation Forest detector, NetworkX graph dampening, 18-feature L2 Logistic + Expert Rules + HistGBDT + Abstention Gate, `pgvector` Hybrid RAG (`knowledge/`), Optional Ollama `qwen2.5:3b` 4-step agent. | Complete 8-layer intelligence pipeline trained on dev split, plus verified RAG retrieval and non-blocking Ollama fallback. | Phase 1 (`FT-04` pass). | **Gate (`FT-02` & `FT-03`):** C1 healthy ramp → 0 app incidents; shortcut check <50%; RAG Recall@5 ≥0.85; Ollama online ≤25s with 100% valid citations; Ollama offline → 100% core diagnosis pass. | **Fail:** Ollama >25s or RAM tight.<br>**Fallback:** Switch agent to single-turn V3 (~8s) or keep `AGENT_ENABLED=false` (Core ML + RAG) on 8 GB host. If Logistic loses to rules, keep Logistic in shadow mode. |
| **Phase 3 · Day 8** *(17 Dec)* **Restricted Executor, CEL Admission & Independent Verifier** | **A:** `recovery-executor`, Pool Budget Checker, K8s RBAC + `ValidatingAdmissionPolicy` (CEL), C4 crash-reconciliation test.<br>**B:** `recovery-verifier` synthetic probe + `vw_seat_integrity` + HMAC signed receipt + `operations-api` internal endpoint. | Full autonomous closed loop (`Detect → Diagnose → Remediate → Verify`) working unattended on F1 & F2, blocking F3 & F4. | Phase 2 (`FT-02` pass). | **Gate:** Unattended F1 & F2 achieve `VERIFIED_RECOVERY` (0 duplicate seats); F3 & F4 execute 0 writes; CEL denies disallowed patches (`403`); killed executor reconciles with ≤1 write. | **Fail:** Flaky K8s rollout or race conflict.<br>**Fallback:** Lock `AUTO_POLICY` strictly to verified `RESTORE_POOL_PROFILE` first, keeping `ROLLBACK_IMAGE_DIGEST` in `HUMAN_APPROVAL` until conflict test passes. |
| **Phase 4 · Days 9–10** *(18–20 Dec)* **Operations API, React Console, HPA, Backup/Restore & Working Demo Freeze** | **A:** Gateway HPA (1→3) load proof, `backup_dbs.ps1` / `restore_verify.ps1` drill, Ingress TLS, full end-to-end demo script.<br>**B:** Complete `/api/v1` RBAC + audit logs + 3-route React/TypeScript Console (`Overview`, `Incident Workspace`, `Evaluation`). | **20 DECEMBER WORKING DEMO MILESTONE:** Complete clickable professional console + live unattended F1/F2 fix + F3 escalate + F4 abstain + C1 HPA + backup/restore. | Phase 3 pass. | **Gate (Demo Freeze — 20 Dec):** End-to-end rehearsal passes all 6 live scenarios; `VIEWER` blocked from mutations (`403`); `ops_db` restores cleanly to fresh PVC in ≤15 min. | **Fail:** UI polish slipping on Dec 19.<br>**Fallback:** Keep Evaluation route as clean static JSON tables rendered from evaluator output; never cut Incident Workspace evidence/action controls. |
| **Phase 5 · Days 11–13** *(21–23 Dec)* **Held-Out Blind Experiments, Ablations, Report & Defense** | **Both A & B:** Freeze model/policy digests → execute 16 blind held-out runs + 2 healthy hours + 8 live policy triples + 4 active negative controls → compute ablations & Wilson 95% CIs → finalize academic report & viva deck. | Empirically verified research tables, negative findings disclosed honestly, clean teardown & reproducibility check by second teammate. | Frozen 20 Dec build. | **Gate (Final Submission — 23 Dec):** Reproducible per-run JSON artifacts, complete ablation matrix (M0–M8, A1–A3, L1–L3), 0 fabricated numbers, fresh-machine runbook tested. | **Fail:** Insufficient time for P1 RE2-OB.<br>**Fallback:** Drop P1 RE2-OB cleanly; ship rock-solid live closed-loop results with exact counts and Wilson CIs. |

---

## 16.4 Exact First Implementation Task (Phase 0 — Ready After Spec Verification)

> **Task 0 (Vertical Slice Feasibility Gate `FT-01`):**  
> Starting in this greenfield repository (`c:\Users\ariha\Desktop\cc lab\course project`), implement **Phase 0 only**:
> 1. Scaffold `workload/` (`booking-gateway`, `availability-service`, `reservation-service`, `workload/db/init.sql`) and `deploy/compose/docker-compose.phase0.yml` with PostgreSQL 16 + OTel Collector + Prometheus + Loki + Tempo.
> 2. Implement atomic, idempotent seat reservations (`UNIQUE(event_id, seat_id)` + `UNIQUE(operation_key)`) and `vw_seat_integrity` + `vw_db_waits` read-only views.
> 3. Instrument W3C `traceparent` spans, structured JSON logs with `trace_id`/`span_id`, Prometheus RED + pool metrics, and explicit `db.pool.acquire` vs. `db.sql.execute` spans.
> 4. Implement minimal external CLI scripts for: (a) 100-request healthy correlation check, (b) C5 concurrent same-seat + idempotent retry test, (c) bounded F1 small-pool run (`pool_size=2, overflow=0`), and (d) bounded F3 PostgreSQL `SELECT ... FOR UPDATE` row-lock run at the same offered rate.
> 5. Save redacted metric/log/trace evidence for F1 and F3 and run the `FT-01` pass/fail check verifying `pool_vs_sql_ratio` separation, `vw_db_waits.blocked_sessions`, and 0 duplicate seat bookings. Do **not** start UI, ML training, or LLM integration until `FT-01` passes.
