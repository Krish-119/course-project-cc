# 07. Hybrid RAG & Bounded Investigation Agent Specification

**Project:** AIOps Root Cause Analysis Using Metrics, Logs and Distributed Traces  
**Design Influence:** Directly grounded in verified architectures of **Dynatrace SRE Agent** (runs strictly *after* deterministic RCA), **Datadog Bits Investigation** (runbooks + environment context + past-incident memories), and **Microsoft Azure SRE Agent** (Deep Investigation testing 2–4 hypotheses + recording ruled-out hypotheses + 3-source parallel RAG), adapted to **₹0 budget** and **OpenRCA (ICLR 2025)** reliability lessons.

---

## 7.1 Explicit Inclusion Decisions & 4-Way Architecture Comparison

| Question | Explicit Decision | Engineering Justification |
|---|---|---|
| **Is RAG included?** | **YES (Core Lightweight Layer inside `ops-postgres` + `pgvector`)** | Adds ~130 MB RAM (ONNX `bge-small-en-v1.5`) and zero extra containers; grounds mechanism descriptions, remediation restrictions, and past verified incidents with exact citations. |
| **Is an LLM included?** | **YES — STRICTLY OPTIONAL & NON-BLOCKING (Local Ollama `qwen2.5:3b-instruct`)** | Fits ₹0 budget on 16 GB laptops (~2.0 GB weights, 15–35 tok/s CPU, native JSON schema constraint). Never required on the critical path; toggled off automatically on 8 GB laptops or timeout. |
| **Is an AI Investigation Agent included?** | **YES — SINGLE BOUNDED READ-ONLY AGENT (4 steps, 6 tool calls, 25s cap)** | One specialized agent matches our bounded workload; multi-agent orchestration (STRATUS-style) doubles/triples CPU latency and RAM with zero measurable gain on 4 components. |
| **What works when the LLM is unavailable?** | **100% of Core AIOps Lifecycle:** Telemetry collection, MAD + Isolation Forest detection, Context Builder, NetworkX graph, 18-feature L2 Logistic & Rule Mechanism Ranker, Abstention Gate, Hybrid RAG chunk attachment, Remediation Planner, Policy/Admission Guardrails, `recovery-executor`, `recovery-verifier`, and Operations Console. | Enforces the **Dynatrace Hypermodal Invariant**: deterministic/ML intelligence owns safety-critical ranking and action authority; generative AI enriches investigation and explanation without becoming a single point of failure. |

### 4-Way Architectural Evaluation Matrix (Evaluated Empirically in Phase 4 / Dec 21–22)

| Variant | Core Accuracy Risk | Explanation & Runbook Grounding | Remediation Safety | ₹0 Student Feasibility | Verdict |
|---|---|---|---|---|---|
| **V1: No LLM, No RAG** | High reliability (18-feature ML + rules) | Template-based strings only; no historical incident recall | Highest determinism | Trivial (8 GB RAM) | **Mandatory Core Fallback & Ablation Baseline** |
| **V2: Local LLM without RAG** | High hallucination risk on runbook preconditions & pool-budget rules (OpenRCA lesson) | Fluent text, prone to inventing nonexistent kubectl flags | Unsafe if ungrounded | Moderate (16 GB RAM) | **Ablation Comparator Only (Not Recommended)** |
| **V3: Local LLM + Hybrid RAG (Single-Turn)** | Grounded in runbooks & past incidents | Good citations, but cannot inspect specific outlier traces or DB waits on demand | Safe (read-only) | Good (16 GB RAM, ~8s) | **Fallback Mode if Multi-Step Exceeds Latency** |
| **V4: Core ML + Hybrid RAG + Bounded Read-Only Agent (4 steps)** | Core ML remains authoritative; Agent tests 2–3 hypotheses & documents ruled-out causes | **Best:** Evidence-cited hypothesis trail + runbook citations + ruled-out alternatives | **Safe:** Read-only typed tools, zero write permissions, strict JSON schema + citation validator | **Feasible on 16 GB RAM** (~15–25s CPU); cleanly degrades to V1 on 8 GB | **SELECTED PRIMARY ARCHITECTURE** |

---

## 7.2 Local vs. API LLM Evaluation (₹0 Constraint)

We **do not** train or fine-tune any LLM. Candidate models evaluated strictly for ₹0 cost, Apache/open weights, structured JSON adherence, and CPU speed:

| Model | Hosting & Cost | Disk / RAM (`Q4_K_M`) | CPU Speed | Native JSON Schema | Reasoning Quality | Decision |
|---|---|---|---|---|---|---|
| **`Qwen2.5-3B-Instruct` (Ollama)** | Local (Apache 2.0, **₹0**) | ~2.0 GB / ~3.5–4.0 GB | **15–35 tok/s** | **Yes** (Ollama `format` JSON Schema + strong native JSON alignment) | Solid for structured 2–3 hypothesis evaluation over curated evidence | **SELECTED DEFAULT (₹0, 16 GB laptop)** |
| **`Qwen2.5-7B-Instruct` (Ollama)** | Local (Apache 2.0, **₹0**) | ~4.7 GB / ~8–10 GB | 6–15 tok/s | Yes | Stronger multi-hop reasoning | **Optional Upgrade (32 GB RAM / GPU laptop)** |
| **`Llama-3.2-3B-Instruct` (Ollama)** | Local (Llama 3.2 license, **₹0**) | ~2.0 GB / ~3.8 GB | 15–30 tok/s | Yes | Slightly weaker strict JSON adherence than Qwen2.5-3B | Backup local model |
| **Paid APIs (OpenAI / Claude / Gemini Paid)** | Cloud API (**>₹0**) | 0 local RAM | Fast | Yes | Frontier | **EXCLUDED (Violates ₹0 hard rule)** |
| **Free-Tier Cloud APIs (Rate-Limited)** | External SaaS (unpredictable quota/privacy) | 0 local RAM | Fast | Varies | Strong | **EXCLUDED as primary** (rate limits break reproducible demos/evaluations) |

---

## 7.3 Lightweight Hybrid RAG Architecture (PostgreSQL FTS + `pgvector`)

### Why PostgreSQL 16 + `pgvector` Instead of a Separate Vector DB?
Our corpus contains **~50–300 high-signal operational chunks** (mechanism catalogue + runbooks + verified historical incidents). Deploying Qdrant, Chroma, or Milvus would waste 300–600 MB RAM, add network failure modes, and break transactional consistency with incident closure. PostgreSQL 16 (`pgvector` HNSW + native `tsvector` GIN) runs inside `ops-postgres` in **<5ms**, requires **<50 MB RAM**, and updates atomically inside SQL transactions.

### Approved Knowledge Sources ONLY (Strict Anti-Bloat Rule)
Raw metrics, raw logs, and raw traces are **NEVER** embedded into `pgvector` (they live in Prometheus, Loki, Tempo, and MinIO bundles). Only four curated, versioned document classes are indexed:

1. **`MECHANISM_CATALOGUE`:** Canonical definitions of `M1`–`M5` (expected metrics/spans/logs, distinguishing ratios, contradictory evidence, unsafe actions).
2. **`APPROVED_RUNBOOK`:** Typed operational playbooks for `RESTORE_POOL_PROFILE`, `ROLLBACK_IMAGE_DIGEST`, `CONTROLLED_ROLLING_RESTART`, and `ESCALATE_DB_CONTENTION` (preconditions, pool-budget formula, rollback steps, verification criteria).
3. **`INFRA_POLICY_DOC`:** Cluster topology, `app-workload` service contracts, HPA limits, and remediation restrictions.
4. **`VERIFIED_INCIDENT_SUMMARY`:** Auto-generated, redacted post-mortem records indexed **only after** an incident reaches `RESOLVED_VERIFIED` or `ESCALATED_REVIEWED` (inspired by Azure SRE Agent's past-incident memory, excluding unverified/blind-trial incidents to prevent evaluation leakage!).

### Document Format, Chunking & Embedding Specification
- **Runbook & Catalogue Format:** Structured Markdown with mandatory YAML frontmatter:
  ```yaml
  ---
  doc_id: rb-m1-pool-restore
  doc_type: APPROVED_RUNBOOK
  version: "1.0.0"
  status: approved
  applicable_mechanisms: ["M1_CLIENT_POOL_EXHAUSTION"]
  applicable_components: ["reservation-service", "availability-service"]
  trust_level: authoritative
  effective_utc: "2026-12-10T00:00:00Z"
  ---
  ```
- **Chunking Strategy:** Markdown heading-aware structural splitter (`##` / `###` boundaries), target **250–400 tokens/chunk**, 40-token overlap, preserving parent YAML metadata on every chunk (`chunk_id = "{doc_id}:v{ver}:c{idx}"`).
- **Embedding Model:** **`BAAI/bge-small-en-v1.5`** via **`fastembed`** (ONNX Runtime CPU, no PyTorch dependency): **384 dimensions**, `float32` (`vector(384)`), ~130 MB RAM, ~12ms per query on CPU.
- **Indexing:**
  - Semantic index: `CREATE INDEX idx_kc_embedding_hnsw ON knowledge_chunks USING hnsw (embedding vector_cosine_ops) WITH (m = 16, ef_construction = 64);`
  - Keyword index: `CREATE INDEX idx_kc_fts_gin ON knowledge_chunks USING gin (fts_tsv);` (`to_tsvector('english', title || ' ' || content)`).

### Hybrid Retrieval Formula (Reciprocal Rank Fusion)
1. Apply **hard metadata filters first**: `status = 'approved'`, `is_active = TRUE`, optional `doc_type` or `applicable_mechanisms && $filter` (and during blind evaluation trials, strictly exclude `VERIFIED_INCIDENT_SUMMARY` rows from the current holdout split!).
2. Fetch Top-10 candidates via PostgreSQL FTS (`ts_rank_cd`) → rank $r_{\text{fts}}(d)$, and Top-10 candidates via `pgvector` cosine distance (`1 - (embedding <=> query_vec)`) → rank $r_{\text{vec}}(d)$.
3. Fuse via **Reciprocal Rank Fusion** ($k = 60$):
   $$\text{RRF}(d) = \frac{1}{60 + r_{\text{fts}}(d)} + \frac{1}{60 + r_{\text{vec}}(d)}$$
4. Return **Top-5 chunks** with `chunk_id`, `version`, `trust_level`, and `rrf_score`. **Cross-encoder reranking is excluded** (unjustified CPU latency on <300 curated chunks; revisit only if Recall@5 < 0.85).
5. **Conflict & Irrelevance Handling:** Chunks with `rrf_score < 0.015` are discarded; if a `VERIFIED_INCIDENT_SUMMARY` contradicts an `APPROVED_RUNBOOK` or `INFRA_POLICY_DOC`, deterministic precedence (`INFRA_POLICY_DOC > APPROVED_RUNBOOK > MECHANISM_CATALOGUE > VERIFIED_INCIDENT_SUMMARY`) wins and the conflict is surfaced in `rag_conflicts[]`.
6. **Retrieval Evaluation:** Tested offline on a curated 20-query SRE diagnostic QA set measuring **Recall@5**, **MRR**, and **citation faithfulness** (every cited `chunk_id` verified against retrieved set).

---

## 7.4 Bounded Read-Only Investigation Agent Architecture

### Why One Bounded Agent (Not Multi-Agent)?
A single bounded agent running a strict state machine over 7 read-only tools achieves hypothesis comparison, evidence citation, and runbook grounding in **10–25 seconds on CPU**. Splitting into 3–4 LLM agents (planner/metric-agent/log-agent/verifier) would multiply token latency to 60–120s and propagate prompt errors without improving diagnostic accuracy on a 4-component workload.

### Bounded Investigation State Machine

```mermaid
stateDiagram-v2
  [*] --> GENERATE_HYPOTHESES
  GENERATE_HYPOTHESES --> REQUEST_EVIDENCE: Emit 2-3 competing hypotheses (Step 1)
  REQUEST_EVIDENCE --> EVALUATE_HYPOTHESES: Execute <=2 typed read-only tools/step
  EVALUATE_HYPOTHESES --> REQUEST_EVIDENCE: Need disambiguating evidence\n[steps < 4 AND calls < 6 AND elapsed < 20s]
  EVALUATE_HYPOTHESES --> COMPARE_ALTERNATIVES: Sufficient evidence OR budget reached
  COMPARE_ALTERNATIVES --> EMIT_REPORT: Valid JSON + verified evidence_ids
  COMPARE_ALTERNATIVES --> ABSTAIN_OR_FALLBACK: Timeout / invalid JSON / insufficient evidence
  EMIT_REPORT --> [*]
  ABSTAIN_OR_FALLBACK --> [*]
```

### Hard Execution Budgets & Safety Invariants
- **Max reasoning steps:** `4`
- **Max total tool calls:** `6`
- **Max output tokens (cumulative):** `4,096`
- **Hard wall-clock deadline:** `25 seconds`
- **Zero-Write Invariant:** The agent has **zero shell tools, zero Kubernetes-write tools, and zero DB-write tools**. Every tool is strictly read-only and scoped to `incident_id` + `analysis_cutoff_utc` (preventing future leakage!).
- **Citation Verification Post-Hook (inspired by Azure SRE Agent `Stop` hook):** A deterministic Python validator parses the agent's JSON output and verifies that **100% of cited `evidence_id`s and `chunk_id`s exist** in the frozen Context Bundle or retrieved RAG set. Any hallucinated ID triggers automatic stripping + `citation_audit = "FAILED_STRIPPED"` (or fallback to deterministic report).

### Complete Typed Tool Registry (7 Read-Only Tools)

| Tool Name | Input Schema | Output Schema | Permissions & Scope | Timeout & Query Limits | Failure Handling |
|---|---|---|---|---|---|
| **`get_metrics_summary`** | `{component_uid, metric_names[]}` | `{measures: [{name, current, baseline_med, z_score, evidence_id}]}` | Reads frozen Context Bundle / Prom RO capped at `analysis_cutoff_utc` | 2s; max 8 metrics/call | Returns `{status:"UNAVAILABLE", reason}` |
| **`search_correlated_logs`** | `{component_uid, error_category?, limit<=10}` | `{event_groups: [{group_id, category, count, sample_msg, trace_id, evidence_id}]}` | Reads frozen bundle / Loki RO (`<= analysis_cutoff_utc`), redacted | 2s; max 10 event groups | Returns `{status:"UNAVAILABLE", groups:[]}` |
| **`get_trace_breakdown`** | `{component_uid, filter:"slowest"|"errored", limit<=5}` | `{traces: [{trace_id, total_ms, self_ms, pool_acq_ms, sql_ms, child_wait_ratio, missing_server_span, evidence_id}]}` | Reads frozen bundle / Tempo RO (`<= analysis_cutoff_utc`) | 2s; max 5 traces | Returns `{status:"UNAVAILABLE", traces:[]}` |
| **`get_dependency_graph`** | `{component_uid}` | `{upstream[], downstream[], dampening_factor, missing_edges[]}` | Reads frozen NetworkX snapshot | 0.5s; full 4-node graph | Never fails (in-memory) |
| **`get_deployment_history`** | `{component_uid, lookback_minutes<=60}` | `{current_digest, previous_digest, revision_age_s, pool_profile_id, recent_k8s_events[]}` | Reads frozen K8s snapshot + `service_revisions` RO | 1s; max 10 events | Returns `{status:"PARTIAL"}` |
| **`get_db_wait_snapshot`** | `{}` | `{blocked_sessions, active_conns, max_conns, headroom_ratio, top_wait_events[], evidence_id}` | Reads frozen DB wait snapshot (`vw_db_waits` RO, aggregate only—no raw SQL binds) | 1s; aggregate only | Returns `{status:"UNAVAILABLE"}` |
| **`search_knowledge_base`** | `{query_text, doc_types?, mechanism_filter?, top_k<=5}` | `{chunks: [{chunk_id, doc_type, version, rrf_score, excerpt}]}` | Reads `ops_db.knowledge_chunks` (`status='approved'`) | 2s; max 5 chunks, 400 tokens/chunk | Returns `{chunks:[]}` |

### Agent Structured Output Contract (Enforced via Ollama JSON Schema)
```json
{
  "agent_status": "COMPLETED",
  "leading_hypothesis": {
    "component_uid": "reservation-service",
    "mechanism_id": "M1_CLIENT_POOL_EXHAUSTION",
    "verdict": "SUPPORTED",
    "supporting_evidence_ids": ["ev_span_pool_01", "ev_prom_pool_02", "ev_db_headroom_04"],
    "cited_chunk_ids": ["rb-m1-pool-restore:v1.0.0:c0"]
  },
  "ruled_out_hypotheses": [
    {
      "component_uid": "app-postgres",
      "mechanism_id": "M4_DB_LOCK_CONTENTION",
      "verdict": "RULED_OUT",
      "contradicting_evidence_ids": ["ev_db_headroom_04", "ev_span_sql_fast_05"],
      "rationale": "SQL execution spans average 6ms and PostgreSQL reports 0 blocked lock waiters."
    }
  ],
  "operator_summary": "Reservation timeouts originate from SQLAlchemy pool exhaustion in reservation-service (ev_span_pool_01), not database lock contention (ev_db_headroom_04). Runbook rb-m1-pool-restore:v1.0.0:c0 permits restoring the approved pool profile after connection-budget verification.",
  "tool_calls_used": 3,
  "elapsed_ms": 11420
}
```
