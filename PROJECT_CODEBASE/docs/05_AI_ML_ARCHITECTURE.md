# 05. AI / ML Architecture & Mechanism-Ranking Algorithm

**Project:** AIOps Root Cause Analysis Using Metrics, Logs and Distributed Traces  
**Design Principle:** Select the simplest, most transparent, CPU-only ML architecture justified by our real sample size (~24 development episodes) and zero-budget constraints. Deep learning (GNNs, Autoencoders, LSTMs) is **explicitly rejected** due to small-N overfitting and dynamic-scaling rigidity (DiagFusion limitation). Ranking outputs are strictly **uncalibrated scores**, never misrepresented as calibrated probabilities.

---

## 5.1 Algorithm Trade-Off Comparison & Engineering Selection

| Candidate Method | Role Evaluated | Pros | Cons / Failure Modes | Final Engineering Decision |
|---|---|---|---|---|
| **Robust Median/MAD Statistical Baseline** | Layer 1 (Detection) & Single-Signal Baseline | Zero training labels, CPU-trivial ($O(W)$), immune to outlier distortion, interpretable scale floors. | Univariate per metric; cannot capture subtle multivariate correlations alone. | **SELECTED (Primary Operational Gate + Baseline A)** |
| **Isolation Forest (`scikit-learn`)** | Layer 1 (ML Anomaly Detection) | Unsupervised (trains only on healthy windows), captures multivariate feature interactions, ~2ms CPU inference, fixed seed reproducible. | Measures statistical rarity, not root cause; sensitive to out-of-distribution healthy traffic spikes if unconditioned. | **SELECTED (Primary ML Detector + Baseline B, evaluated head-to-head vs MAD)** |
| **Autoencoders / LSTMs** | Layer 1/5 (Deep Anomaly / Fusion) | Nonlinear temporal sequence modeling. | Requires thousands of healthy/fault windows + GPU training; opaque threshold tuning; overfits 20-min lab sessions. | **EXCLUDED** (Unjustified by data/compute) |
| **Observed Graph + Propagation Dampening (NetworkX)** | Layer 4 (Dependency Reasoning) | Zero training data, exact trace-derived topology, immune to HPA replica changes, $O(V+E)$ microseconds. | Cannot prove causality without intervention; degrades if server spans are absent (handled via explicit ambiguity check). | **SELECTED (Primary Layer 4)** |
| **Graph Neural Networks (DiagFusion-style)** | Layer 4/5 (Graph Classification) | Learns complex node/edge embeddings on large enterprise corpora. | Fixed output node dimension breaks under Kubernetes HPA scaling; requires hundreds of labeled incidents. | **EXCLUDED** |
| **L2-Regularized Logistic Regression (`scikit-learn`)** | Layer 5 (Mechanism Ranking) | Shared weights across `(component, mechanism)` pairs (scale-invariant!), strong L2 shrinkage prevents overfitting at $N=24$ runs, exact feature attribution (`w_i * x_i`), <1ms CPU inference. | Assumes linear decision boundary in engineered feature space (mitigated by mechanism-specific interaction features). | **SELECTED (Primary Learned Mechanism Ranker)** |
| **Gradient-Boosted Trees (`HistGradientBoostingClassifier`)** | Layer 5 (Nonlinear ML Comparator) | Captures nonlinear thresholds automatically. | Easily memorizes small-N ($N=24$) lab splits despite regularization; less smooth margins. | **SELECTED AS ABLATION BASELINE ONLY** (Compare against L2 Logistic & Expert Rules) |
| **Deterministic Expert Rule Table** | Layer 5 (Strong Non-ML Baseline) | Zero training data, 100% predictable, auditable by SREs. | Brittle hand-tuned cutoffs when signals are partially noisy or degraded. | **SELECTED AS MANDATORY COMPARISON BASELINE & SHADOW FALLBACK** |
| **Pretrained Local LLM (`qwen2.5:3b` via Ollama) + Hybrid RAG** | Layer 6/7 (Investigation & Explanation) | Hypothesis testing with ruled-out trails, natural-language explanation citing `evidence_id`s, runbook grounding. | Slow on CPU (~10–25s), hallucination risk if fed raw telemetry (OpenRCA 11.34%). | **SELECTED AS OPTIONAL, NON-BLOCKING ENRICHMENT LAYER ONLY** (Detailed in [07_RAG_AND_AGENT_DESIGN.md](07_RAG_AND_AGENT_DESIGN.md)) |

---

## 5.2 Exact Specifications of All 10 Hybrid Pipeline Components

| # | Component | Exact Algorithm | Input Dimensions & Types | Output Schema | Training / Config & Hyperparameters | Inference Freq & Complexity | Compute Footprint | Artifact Format & Failure Handling |
|---|---|---|---|---|---|---|---|---|
| **1** | **Statistical & ML Anomaly Detection** | (a) Workload-tiered Robust Median/MAD + SLI Gate; (b) `IsolationForest` (`n_estimators=100, max_samples='auto', contamination=0.02, random_state=42`) | 8-d numeric vector per service per 30s window: `[rps, err_rate, p50_ms, p95_ms, pool_wait_p95_ms, sql_p95_ms, cpu_util, db_lock_waiters]` (`float64`) | `{service, window_utc, sli_breach: bool, mad_max_z: float, if_score: float, event_kind: "INCIDENT"|"WATCH"|"HEALTHY"}` | Fit strictly on healthy dev windows stratified by load tier (`low <5 RPS`, `med 5-15`, `high >15`) with pooled fallback. Min 60 healthy 30s windows (≥30 min total). | Every 30s; $O(T \cdot \log N)$ (~2ms CPU) | <20 MB RAM, 0 GPU | `joblib` + `model_manifest.json` (SHA-256). On missing metrics → emit `MONITORING_DEGRADED`, never silent healthy. |
| **2** | **Structured Log Intelligence** | Allowlisted structured JSON event taxonomy + rate normalization (`events / requests`); Drain3 fallback for uncategorized messages | JSON log stream `{ts, service, trace_id, span_id, level, error_category, msg}` | Per-service `{error_cat_rates: dict[str,float], log_anomaly_z: float, dedup_event_groups: list, coverage: float}` | Healthy baseline rate per `(service, error_category)` with Laplace smoothing $\epsilon=10^{-4}$. Drain3 depth=4, sim_th=0.4. | Per incident investigation; $O(L)$ (~15ms for $L \le 5000$ logs) | <30 MB RAM | Versioned regex/taxonomy JSON. Loki timeout → `log_coverage = 0.0`, `null` features. |
| **3** | **Distributed Trace Analysis** | Clipped-union direct-child interval subtraction + semantic span attribution (`db.pool.acquire`, `db.sql.execute`, `handler.exec`) | Up to 200 sampled OTel traces/window from Tempo | Per-service `{self_time_p95, child_wait_ratio, pool_acq_p95, sql_exec_p95, local_err_origin_rate, missing_server_span_rate}` | Deterministic span math; healthy baseline medians/MADs fit on dev healthy traces. | Per incident; $O(S \log S)$ (~40ms for 200 traces × 8 spans) | <40 MB RAM | Pure code versioned by git SHA. Tempo timeout → `trace_coverage = 0.0`, `null` features. |
| **4** | **Dependency Graph Analysis** | NetworkX `DiGraph` constructed from observed client/server spans + K8s Deployment/Service mapping + DB edges | Observed edge tuples `(caller, callee, call_count, err_count, wait_ratio)` + K8s metadata | `{nodes[], edges[], dampening_factor_by_service: dict[str,float], missing_edge_flags[]}` | Deterministic per-window graph. Edge requires ≥2 observed spans; DB node added when `db.system=postgresql` spans exist. | Per incident; $O(V + E)$ (<2ms) | <10 MB RAM | JSON adjacency snapshot stored in Context Bundle. Missing spans mark edge `UNKNOWN`, never "no dependency". |
| **5** | **Failure-Mechanism Ranker** | **Primary:** `LogisticRegression(penalty='l2', solver='lbfgs', class_weight='balanced')` over 18-d pair vector. **Baselines:** Expert Rules & `HistGradientBoostingClassifier`. | 18-d `float64` vector per legal `(component_uid, mechanism_id)` pair (zero service names/release IDs!) | `{ranked_pairs: [{component, mechanism, raw_score, feature_contributions, decision}], abstained: bool, abstention_reason}` | Trained on ≥24 independent dev episodes (6 per F1–F4) expanded into positive/negative `(component, mechanism)` rows. Grouped 4-fold CV over `C ∈ {0.01, 0.1, 0.5, 1.0, 5.0}`; freeze `C`, `τ_min`, `δ_margin`. | Per incident; $O(K \cdot 18)$ (<1ms for $K \le 15$ pairs) | <15 MB RAM, 0 GPU | `joblib` + SHA-256 + `feature_schema_v1.json`. If <16 dev episodes exist, operate in **shadow mode** with Expert Rules active. |
| **6** | **Optional LLM Investigation Agent** | Local Ollama `qwen2.5:3b-instruct` (`Q4_K_M`, JSON schema constraint) running bounded 4-step tool loop | Frozen Context Bundle + top-3 ML pairs + RAG chunks + 7 read-only tools | `{hypotheses: [{mechanism, verdict, supporting_ids, contradicting_ids}], summary, citations_valid: bool}` | Pretrained frozen weights (NO training/fine-tuning); `temperature=0.1`, `top_p=0.9`, max 4 steps, 6 tool calls, 4096 tokens, 25s timeout. | Per incident (async/non-blocking); 10–25s CPU | ~2.0 GB weights, ~3.5 GB RAM (host/sidecar) | Pinned Ollama model digest. Offline/timeout/bad JSON → `UNAVAILABLE_FALLBACK`; Core ML output unaffected. |
| **7** | **Operational Knowledge RAG** | PostgreSQL 16 `tsvector` + `pgvector` HNSW cosine (`vector(384)`) fused via Reciprocal Rank Fusion ($k=60$); embeddings via `BAAI/bge-small-en-v1.5` (ONNX `fastembed`) | Query string constructed from top candidate mechanisms + observed symptom tokens + metadata filters | Top-5 ranked chunks `{chunk_id, doc_type, version, rrf_score, excerpt, source_uri}` | Pretrained frozen embedder (`384-d`); HNSW `m=16, ef_construction=64`. Zero training required. | Per incident; ~15ms embedding + <5ms DB query | ~130 MB RAM (ONNX CPU) | Versioned `knowledge_documents` & `knowledge_chunks` in `ops_db`. Empty/failed retrieval degrades gracefully to empty context. |
| **8** | **Evidence-Driven Remediation Planner** | Deterministic mapping table from `(mechanism_id, component_uid)` → typed `ActionProposal` + precondition evaluator | Diagnosis object + trusted `service_revisions` & `pool_profiles` registry | `{action_type, target_workload, params, pre_image, eligibility_checks[], mode}` | Pure deterministic policy rules (`policy_version`). | Per incident; <5ms | <5 MB RAM | Versioned JSON policy in `ops_db`. Any failed check converts action to `ESCALATED` with explicit reason. |
| **9** | **Deterministic Policy & Admission Validator** | (a) `recovery-executor` pool-budget & precondition checker; (b) K8s 1.30+ native `ValidatingAdmissionPolicy` (CEL) | `ActionProposal` + live K8s Deployment object + live `app_db` connection stats | `ALLOWED` + K8s patch receipt OR `REJECTED(reason_code)` | Zero ML; strict deterministic invariants & exact workload allowlists. | Per action; ~100–300ms | <30 MB RAM | Git-versioned K8s YAML + `ops_db` audit row. Any ambiguity/conflict halts write and escalates. |
| **10** | **Independent Recovery Verifier** | Synthetic client probe + `vw_seat_integrity` SQL check + metric clearance check | `Action` in `OBSERVED` state + live `booking-gateway` + `app_db` RO view | HMAC-signed `VerificationReceipt` (`VERIFIED_RECOVERY` / `MITIGATED_TRANSIENT` / `FAILED` / `INCONCLUSIVE`) | 3 consecutive 30s windows, ≥30 fresh synthetic reservations, 0 duplicate seat commits, mechanism metric back within baseline. | Per observed action; 90–180s observation | <30 MB RAM | HMAC-SHA256 signed JSON persisted in `action_verifications`. Verifier outage → `INCONCLUSIVE`, never `VERIFIED`. |

---

## 5.3 Mathematical Specification of the Mechanism-Ranking Algorithm

Every diagnosis produces a strict 5-stage causal chain:

$$\text{Symptom} \rightarrow \text{Affected Component} \rightarrow \text{Originating Component} \rightarrow \text{Failure Mechanism} \rightarrow \text{Probable Underlying Cause}$$

### Step 1: Candidate Component & Mechanism Generation

Given the frozen Context Bundle $B$ at `analysis_cutoff` $t_c$:
- **Observed Component Set $\mathcal{C}$:** All logical components discovered in K8s metadata or telemetry in window $[t_0, t_c]$ (for our Seat Reservation workload: `booking-gateway`, `availability-service`, `reservation-service`, `app-postgres`). Every eligible component is scored—never pre-filtered to known fault targets.
- **Mechanism Taxonomy $\mathcal{M}$:**
  - `M1: CLIENT_POOL_EXHAUSTION` (legal for DB-client services: `availability-service`, `reservation-service`)
  - `M2: RELEASE_REGRESSION` (legal for versioned app services: `booking-gateway`, `availability-service`, `reservation-service`)
  - `M3: TRANSIENT_RESOURCE_STALL` (legal for app services—P1 approval-only mitigation)
  - `M4: DB_LOCK_CONTENTION` (legal for `app-postgres`)
  - `M5: AMBIGUOUS_DEPENDENCY_PATH` (explicit abstention outcome—never ranked as an actionable mutation)
- Legal candidate pairs: $\mathcal{P} = \{(c, m) \in \mathcal{C} \times \mathcal{M} \mid \text{is\_legal}(c, m)\}$.

### Step 2: Healthy Baseline & Robust Anomaly Scoring

For any scalar metric $x$ on service $c$ under matched offered-load tier $r \in \{\text{low}, \text{med}, \text{high}\}$ (falling back to pooled healthy data if tier has $<15$ windows), let $\tilde{\mu}_{c,r}$ and $\text{MAD}_{c,r}$ be the healthy median and median absolute deviation from development data. With scale floor $\sigma_{\min} > 0$ preventing divide-by-zero on constant counters:

$$z(x; c, r) = \text{clip}\left(\frac{x - \tilde{\mu}_{c,r}}{\max(1.4826 \cdot \text{MAD}_{c,r},\; \sigma_{\min})},\; -5,\; +10\right)$$

### Step 3: Trace Self-Time & Graph Propagation Dampening

For a trace span $s$ on component $c$ with time interval $[a_s, b_s]$ and direct child spans $\{u_1, \dots, u_k\}$, clip each child interval to $[a_s, b_s]$ as $I_j = [\max(a_s, a_{u_j}), \min(b_s, b_{u_j})]$. Computing the Lebesgue measure (merged interval union length) prevents double-subtracting concurrent async children:

$$\text{self\_time}(s) = (b_s - a_s) - \left|\bigcup_{j=1}^{k} I_j\right|, \qquad \text{child\_wait\_ratio}(s) = \frac{\left|\bigcup_{j=1}^{k} I_j\right|}{\max(b_s - a_s,\; \epsilon)}$$

In the observed NetworkX call graph $G = (V, E)$, let $\text{Out}(c)$ be the observed downstream callees of $c$. If component $c$ spends most of its latency waiting on an anomalous downstream callee $d \in \text{Out}(c)$, we compute the **downstream propagation dampening factor** $\gamma(c) \in [0.15, 1.0]$:

$$\gamma(c) = 1 - 0.85 \cdot \max_{d \in \text{Out}(c)} \Big(\text{edge\_wait\_share}(c \to d) \cdot \mathbb{I}\big[z_{\text{local}}(d) > 2.0\big]\Big)$$

- If `booking-gateway` has p95 latency 2,500ms, `child_wait_ratio = 0.96`, and callee `reservation-service` has $z_{\text{local}} = 8.4$, then $\gamma(\text{booking-gateway}) = 0.184$, suppressing the propagated symptom.
- If `reservation-service` itself has `self_time` or `db.pool.acquire` spike with healthy DB waits, $\gamma(\text{reservation-service}) = 1.0$.

### Step 4: Exact 18-Dimensional Leak-Free Feature Vector $\mathbf{x}_{c,m} \in \mathbb{R}^{18}$

Every feature is strictly **component-name-agnostic, release-ID-agnostic, and scenario-name-agnostic** to prevent benchmark leakage. Missing (`null`) signals are imputed to $0.0$ *alongside* explicit modality coverage features so missingness never fabricates positive evidence:

| Idx | Feature Name | Definition & Domain | Mechanism Discriminative Power |
|---|---|---|---|
| `f01` | `z_local_self_time_p95` | $\gamma(c) \cdot z(\text{self\_time}_{p95}(c))$ | High for M2 (handler regression), near 0 for propagated callers |
| `f02` | `z_pool_acquire_p95` | $z(\text{db.pool.acquire}_{p95}(c))$ | Primary signature for M1 (client pool exhaustion) |
| `f03` | `z_sql_exec_p95` | $z(\text{db.sql.execute}_{p95}(c))$ | High for M4 (DB lock contention) |
| `f04` | `pool_vs_sql_ratio` | $\frac{\text{pool\_acq}_{p95}}{\max(\text{pool\_acq}_{p95} + \text{sql\_exec}_{p95}, 1\text{ms})}$ | **Key M1 vs M4 separator:** $\approx 0.9$ in M1, $\approx 0.1\text{–}0.4$ in M4 |
| `f05` | `pool_saturation_ratio` | $\text{active\_pool\_conns} / \max(\text{configured\_pool\_max}, 1)$ | $\ge 0.95$ in M1 (and secondary in severe M4) |
| `f06` | `db_lock_waiters_norm` | $\min(\text{pg\_blocked\_sessions} / 5.0,\; 1.0)$ | **Independent DB-side proof** for M4; $0.0$ in pure M1 |
| `f07` | `db_conn_headroom_ratio` | $1 - (\text{pg\_active\_conns} / \text{pg\_max\_conns})$ | High headroom ($\ge 0.4$) supports M1; low headroom blocks pool enlargement |
| `f08` | `z_local_error_rate` | $\gamma(c) \cdot z(\text{local\_origin\_error\_rate}(c))$ | Separates error origin from upstream 502/504 cascades |
| `f09` | `z_log_pool_timeout_rate` | $z(\text{dedup\_log\_rate}(\text{POOL\_TIMEOUT}, c))$ | Log corroboration for M1 |
| `f10` | `z_log_lock_timeout_rate` | $z(\text{dedup\_log\_rate}(\text{DB\_LOCK\_WAIT}, c))$ | Log corroboration for M4 |
| `f11` | `z_log_handler_err_rate` | $z(\text{dedup\_log\_rate}(\text{APP\_HANDLER\_ERR}, c))$ | Log corroboration for M2 |
| `f12` | `if_multivariate_score` | Clipped Isolation Forest anomaly score $[0, 1]$ for $c$ | Multivariate metric anomaly signal |
| `f13` | `recent_release_flag` | $\mathbb{I}[\text{revision\_age}(c) \le 30\text{ min}]$ | Contextual signal (NOT decisive alone due to C3 decoys!) |
| `f14` | `release_x_local_anom` | `f13` $\times \max(0,\; \text{f01} + \text{f08}) / 2$ | **Key M2 vs C3 decoy separator:** High ONLY when new release has *local* anomaly |
| `f15` | `child_wait_ratio` | Median `child_wait_ratio` of $c$ | Penalizes caller symptoms waiting on slow downstream |
| `f16` | `missing_server_span_rate` | Fraction of client error/timeout spans lacking server span | **Key F4 ambiguity detector:** triggers abstention if $> 0.4$ |
| `f17` | `modality_coverage` | Mean availability $\in [0,1]$ across `{metrics, logs, traces, db_stats}` for $c$ | Penalizes sparse/incomplete observability |
| `f18` | `mechanism_contradiction_penalty` | Mechanism-specific contradiction indicator $\in [0, 1]$ (e.g., for M1: high DB lock waiters; for M2: slow downstream child) | Explicitly lowers score when contradictory evidence exists |

*(Plus a one-hot mechanism template indicator `is_M1..is_M4` interaction or per-mechanism weight block $\mathbf{w}_m \in \mathbb{R}^{18}$ inside the regularized logistic scorer so the model knows which features support `M1` vs. `M2` vs. `M4` without ever seeing component names!)*

### Step 5: Scoring, Contradictions, Missing Data & Abstention Gate

For each legal candidate pair $(c, m) \in \mathcal{P}$, the L2-regularized logistic ranker computes an **uncalibrated raw ranking score** $S(c, m) \in [0, 1]$:

$$S(c, m) = \sigma\!\left(\mathbf{w}_m^\top \mathbf{x}_{c,m} + b_m\right) \cdot \underbrace{\big(0.5 + 0.5 \cdot \text{cov}(c, m)\big)}_{\text{coverage dampening}} \cdot \underbrace{\big(1 - 0.5 \cdot \text{contra}(c, m)\big)}_{\text{contradiction penalty}}$$

> **Explicit Warning:** Even though $\sigma(\cdot)$ maps to $(0, 1)$, $S(c, m)$ is **NOT a calibrated posterior probability** due to small-N development training and correlated modalities. The API and UI label it strictly as `ranking_score` (`0.00–1.00`), never `% confidence`.

**Formal Abstention Gate (`INSUFFICIENT_EVIDENCE`):** Let $(c^*, m^*)$ be the top-1 pair with score $S_1$, and $S_2$ be the runner-up score. The engine MUST **abstain** (emitting `decision = "INSUFFICIENT_EVIDENCE"` and blocking all automated writes) if **ANY** of the following holds:

1. **Insufficient Signal Coverage:** $\text{cov}(c^*, m^*) < 0.60$ OR fewer than **2 distinct modalities** corroborate $(c^*, m^*)$ (except single-signal ablation baselines which disable this gate explicitly).
2. **Missing Server-Side Path Ambiguity:** `missing_server_span_rate` $> 0.40$ on the implicated client edge (directly catches F4).
3. **Below Minimum Score Floor:** $S_1 < \tau_{\min}$ (provisional pilot value $\tau_{\min} = 0.55$, frozen on grouped dev CV).
4. **Insufficient Lead Margin (Ambiguous Tie):** $(S_1 - S_2) < \delta_{\text{margin}}$ (provisional pilot value $\delta_{\text{margin}} = 0.12$, frozen on grouped dev CV).
5. **Unresolved Critical Contradiction:** $\text{contra}(c^*, m^*) \ge 0.70$ (e.g., M1 proposed while `pg_blocked_sessions >= 3` independently proves DB lock contention).

---

## 5.4 Implementation-Level Pseudocode

```python
def rank_incident_mechanisms(
    bundle: ContextBundle,
    model: MechanismLogisticModel,
    policy: AbstentionPolicy,
) -> DiagnosisResult:
    graph = build_observed_digraph(bundle.edges, bundle.k8s_metadata)
    dampening = compute_propagation_dampening(graph, bundle.component_stats)
    candidates = generate_legal_pairs(bundle.components)

    scored: list[CandidateScore] = []
    for comp, mech in candidates:
        vec, contrib_refs = extract_18d_features(
            comp=comp,
            mech=mech,
            bundle=bundle,
            dampening_factor=dampening[comp],
        )
        cov = compute_required_coverage(comp, mech, bundle.coverage)
        contra, contra_ids = evaluate_contradictions(comp, mech, bundle)
        corr_modalities = count_corroborating_modalities(comp, mech, vec)

        raw_logit = model.decision_function(mech, vec)
        base_score = sigmoid(raw_logit)
        final_score = base_score * (0.5 + 0.5 * cov) * (1.0 - 0.5 * contra)

        scored.append(CandidateScore(
            component=comp,
            mechanism=mech,
            ranking_score=round(final_score, 4),
            coverage=round(cov, 3),
            corroborating_modalities=corr_modalities,
            contradiction_score=round(contra, 3),
            supporting_evidence_ids=contrib_refs,
            contradicting_evidence_ids=contra_ids,
            feature_attributions=model.linear_contributions(mech, vec),
        ))

    scored.sort(key=lambda s: s.ranking_score, reverse=True)
    top1 = scored[0]
    top2 = scored[1] if len(scored) > 1 else None
    margin = top1.ranking_score - (top2.ranking_score if top2 else 0.0)

    abstention_reasons = []
    if top1.coverage < policy.min_coverage:
        abstention_reasons.append(f"LOW_COVERAGE({top1.coverage:.2f}<{policy.min_coverage})")
    if top1.corroborating_modalities < policy.min_modalities:
        abstention_reasons.append(f"SINGLE_MODALITY_ONLY({top1.corroborating_modalities})")
    if bundle.max_missing_server_span_rate(top1.component) > policy.max_missing_server_rate:
        abstention_reasons.append("AMBIGUOUS_PATH_MISSING_SERVER_SPAN")
    if top1.ranking_score < policy.tau_min:
        abstention_reasons.append(f"SCORE_BELOW_FLOOR({top1.ranking_score:.2f}<{policy.tau_min})")
    if margin < policy.delta_margin:
        abstention_reasons.append(f"AMBIGUOUS_MARGIN({margin:.2f}<{policy.delta_margin})")
    if top1.contradiction_score >= policy.max_contradiction:
        abstention_reasons.append("CRITICAL_CONTRADICTORY_EVIDENCE")

    if abstention_reasons:
        return DiagnosisResult(
            decision="INSUFFICIENT_EVIDENCE",
            symptom=bundle.trigger_symptom,
            affected_component=bundle.entry_component,
            originating_component=None,
            failure_mechanism="M5_AMBIGUOUS_OR_INSUFFICIENT",
            probable_underlying_cause="Automated attribution withheld due to ambiguity or missing evidence.",
            abstention_reasons=abstention_reasons,
            ranked_candidates=scored[:5],
            model_version=model.version_id,
            context_digest=bundle.context_digest,
        )

    return DiagnosisResult(
        decision="DIAGNOSED",
        symptom=bundle.trigger_symptom,
        affected_component=bundle.entry_component,
        originating_component=top1.component,
        failure_mechanism=top1.mechanism,
        probable_underlying_cause=render_deterministic_cause(top1, bundle),
        abstention_reasons=[],
        ranked_candidates=scored[:5],
        model_version=model.version_id,
        context_digest=bundle.context_digest,
    )
```

---

## 5.5 Representative Illustrative Input / Output Example (Non-Measured)

*(Illustrative schema verification example only — not an actual experimental measurement)*

### Illustrative Input (Extracted Feature Summary for `reservation-service`)
```json
{
  "incident_id": "inc_01JXYZ0001",
  "context_digest": "sha256:9f82a1...c4d",
  "trigger_symptom": "POST /reservations p95=2410ms (>500ms), success_rate=0.71 (<0.99)",
  "pair": {"component": "reservation-service", "mechanism": "M1_CLIENT_POOL_EXHAUSTION"},
  "features_18d": {
    "z_local_self_time_p95": 0.42,
    "z_pool_acquire_p95": 9.10,
    "z_sql_exec_p95": 0.31,
    "pool_vs_sql_ratio": 0.94,
    "pool_saturation_ratio": 1.00,
    "db_lock_waiters_norm": 0.00,
    "db_conn_headroom_ratio": 0.84,
    "z_local_error_rate": 6.80,
    "z_log_pool_timeout_rate": 8.40,
    "z_log_lock_timeout_rate": 0.00,
    "z_log_handler_err_rate": 0.10,
    "if_multivariate_score": 0.89,
    "recent_release_flag": 0.00,
    "release_x_local_anom": 0.00,
    "child_wait_ratio": 0.04,
    "missing_server_span_rate": 0.00,
    "modality_coverage": 1.00,
    "mechanism_contradiction_penalty": 0.00
  }
}
```

### Illustrative Output (Diagnosis Record)
```json
{
  "decision": "DIAGNOSED",
  "causal_chain": {
    "symptom": "Reservation API p95 latency 2410ms and 29% timeout rate on POST /reservations",
    "affected_component": "booking-gateway",
    "originating_component": "reservation-service",
    "failure_mechanism": "M1_CLIENT_POOL_EXHAUSTION",
    "probable_underlying_cause": "SQLAlchemy connection pool saturated at configured cap (pool_saturation=1.00) causing 2.1s db.pool.acquire waits while app-postgres retains 84% connection headroom and 0 blocked lock waiters."
  },
  "ranked_candidates": [
    {
      "rank": 1,
      "component": "reservation-service",
      "mechanism": "M1_CLIENT_POOL_EXHAUSTION",
      "ranking_score": 0.9142,
      "score_semantics": "uncalibrated_ranking_score",
      "coverage": 1.0,
      "corroborating_modalities": 4,
      "supporting_evidence_ids": ["ev_span_pool_01", "ev_prom_pool_02", "ev_log_pool_03", "ev_db_headroom_04"],
      "contradicting_evidence_ids": []
    },
    {
      "rank": 2,
      "component": "app-postgres",
      "mechanism": "M4_DB_LOCK_CONTENTION",
      "ranking_score": 0.1420,
      "score_semantics": "uncalibrated_ranking_score",
      "coverage": 1.0,
      "corroborating_modalities": 0,
      "supporting_evidence_ids": [],
      "contradicting_evidence_ids": ["ev_db_headroom_04", "ev_span_sql_fast_05"]
    }
  ],
  "abstention_reasons": [],
  "model_version": "logreg_v1_sha256_4a19e",
  "context_digest": "sha256:9f82a1...c4d"
}
```
