# 02. Verified Literature Review & Industry Architecture Analysis

**Project:** AIOps Root Cause Analysis Using Metrics, Logs and Distributed Traces  
**Verification Standard:** Every publication below was verified against primary bibliographic records, conference proceedings, and arXiv/Zenodo releases. Industry architectures were verified directly from official documentation (`dynatrace.com`, `docs.dynatrace.com`, `docs.datadoghq.com`, `learn.microsoft.com`). Proprietary undisclosed internals are explicitly labeled as undisclosed—never invented.

---

## 2.1 Industry Architecture Analysis: How Real Companies Build Intelligent Operations

### A. Dynatrace Intelligence (Davis AI, Smartscape, Grail, SRE Agent, Workflows)

**Official Sources Inspected:** `dynatrace.com/platform/artificial-intelligence`, `docs.dynatrace.com/latest/intelligence/{overview,anomaly-detection-overview,automated-multidimensional-baselining,root-cause-analysis-concepts,agentic-and-generative-ai-overview,sre-agent,agent-studio,agentic-workflows}`, `docs.dynatrace.com/latest/operate/{dynatrace-grail,smartscape-on-grail,site-reliability-guardian-overview}`.

- **Continuous Telemetry Monitoring:** Unifies metrics, logs, traces/spans, Davis events, SDLC/deployment events, user sessions, and profiles in **Dynatrace Grail** (schema-on-read lakehouse).
- **Anomaly Detection:** Combines static thresholds, auto-adaptive thresholds, and **automated multi-dimensional baselining** (builds baseline cubes across 4 application dimensions and 2 service dimensions; evaluates p50/p90 response times and error rates over 5-min and 15-min sliding windows; learns 7-day seasonal traffic patterns). *Undisclosed:* exact internal forecasting equations for auto-adaptive thresholds.
- **Dependency Graph:** **Smartscape on Grail** maintains mutable topological entities (`HOST`, `K8S_NAMESPACE`, services, processes) and directed horizontal (service-to-service) and vertical (app→service→process→host) edges updated via upsert events and queryable in DQL.
- **Root Cause Identification & Context Construction:** Runs deterministic **Fault Tree Analysis** (Davis Causal AI) over Smartscape first, correlating active Davis events within bounded merge windows (up to 90 min) to isolate root cause contributors and blast radius *before* any LLM runs.
- **Role of ML vs. LLM/Agentic AI ("Hypermodal AI"):** Strictly separates **Deterministic Causal AI + Predictive ML** (baselining & fault-tree RCA) from **Generative/Agentic AI** (Dynatrace Assist, NL2DQL, and the **SRE Agent**). The SRE Agent triggers *after* deterministic RCA completes, using bounded MCP tools (`execute-dql`, `get-problem-by-id`, max 100 tool calls, max 1,000-word structured annotation).
- **Knowledge Retrieval / RAG:** Periodic semantic vector indexing every **6 hours** on shared Troubleshooting Guide (`[TSG]`) notebooks/dashboards, plus Agent Studio Knowledge Base (`SKILL.md` + Markdown references).
- **Remediation, Guardrails & Verification:** Executes via **Dynatrace Workflows** and Agentic Workflows (`Prompt agentic AI` capped at 20 tools, 120s timeout) with granular IAM/RBAC scopes (`automation:workflows:run`, `ai:operator:execute`), service-user bindings, and PII masking. **Site Reliability Guardian (SRG)** validates post-change SLOs over Grail telemetry; problems close automatically only when all underlying Davis events close.

### B. Datadog Bits AI (Bits Autonomous Operations, Bits Investigation, Bits Remediation, Watchdog)

**Official Sources Inspected:** `docs.datadoghq.com/bits_ai/{,bits_autonomous_operations,bits_detection,bits_investigation,bits_investigation/knowledge_sources,bits_remediation,bits_remediation/guardrails}`, `docs.datadoghq.com/watchdog/{,rca}`, `docs.datadoghq.com/monitors/types/anomaly`, `docs.datadoghq.com/tracing/services/services_map`.

- **Continuous Telemetry Monitoring:** Monitors APM traces, metrics, logs, RUM, Synthetics, Error Tracking, infrastructure, and Deployment Tracking, grouped into user-defined **Scopes** (tags, monitors, Slack channels).
- **Anomaly Detection:** Offers three selectable time-series algorithms (**Basic** rolling quantile, **Agile** robust SARIMA, **Robust** seasonal-trend decomposition resistant to sustained anomalies) plus **Watchdog** (zero-setup anomaly detection across APM, logs, and Faulty Deployment Detection). *Undisclosed:* Watchdog's internal proprietary model weights and log-pattern clustering internals.
- **Dependency Graph:** **APM Service Map** derives real-time observed service dependencies from APM/RUM spans, complemented by the **Internal Developer Portal (IDP) Catalog** for service/datastore ownership.
- **Hypothesis-Driven Investigation & RCA:**
  - **Watchdog RCA** deterministically classifies APM incidents into **Root Cause** (constrained to 4 state-change types: version changes, traffic increases, AWS instance failures, or disk exhaustion), **Critical Failure**, and **Impact**.
  - **Bits Investigation** is an autonomous agent that iteratively forms hypotheses, queries traces/logs/metrics/Synthetics, and uses evidence-based reasoning to pinpoint code vs. configuration causes. *Undisclosed:* underlying LLM vendor/model names and internal hypothesis-branching heuristics.
- **Knowledge Retrieval / RAG:** Combines three documented sources: (1) **Runbooks** (monitor messages, Datadog Notebooks, linked Confluence pages), (2) **`bits.md`** (structured Markdown environment context), and (3) **Feedback & Memories** retained from past investigations.
- **Remediation, Guardrails & Verification:** **Bits Remediation** separates Manual recommendations, One-click approval (`Approve` in UI/Slack), and Autonomous execution (Preview) for Kubernetes (rollback/patch) and cloud actions. **Bits Guardrails** enforce strict Execution Policies scoped by infrastructure type, exact action, and **exact resource tags (no wildcards)** with `Allow`, `Ask`, or `Deny` (default-deny if uncovered), plus full **Action History** auditing and explicit post-action **Verify Resolution** (`Check Again`).

### C. Microsoft Azure SRE Agent

**Official Sources Inspected:** `learn.microsoft.com/en-us/azure/sre-agent/{overview,agent-reasoning,root-cause-analysis,deep-investigation,azure-monitor-alerts,memory,execute-mitigations,run-modes,permissions,tool-access-policies,agent-hooks,security-overview,audit-agent-actions}`.

- **Continuous Telemetry Monitoring:** Polls connected incident platforms (Azure Monitor Alerts every 1 min, up to 250 alerts/call, merging recurring firings) plus natural-language Scheduled Tasks, querying Azure Monitor, Application Insights, Log Analytics (KQL), Activity Logs, and GitHub/Azure DevOps via Managed Identity.
- **Anomaly Detection & Dependency Graph:** Delegates alerting/time-series thresholds to Azure Monitor; discovers resource topology via **Azure Resource Graph**, Application Insights dependency traces, and synthesized architectural memory (`architecture.md`).
- **Context Construction & Deep Investigation:** Parallel context fetch across logs, metrics, deployment history, and memory (up to 10 loop iterations/turn). **Deep Investigation** explicitly generates **2–4 high-level hypotheses**, iteratively branches into subhypotheses, and documents both **validated and invalidated (ruled-out) hypotheses** in a visual reasoning trail. *Undisclosed:* underlying LLM model weights/prompts (though `ModelGeneration` audit events log model ID and token counts).
- **Knowledge Retrieval / RAG:** Searches **3 sources simultaneously** with citations: (1) **Past incidents** (auto-evaluated and indexed 30 min after thread quiescence, prioritized by same resource), (2) **User memories**, and (3) **Knowledge base** (uploaded runbooks/docs/connectors), plus proactive `overview.md` (~2,000 chars) synthesized memory.
- **Remediation, Guardrails & Verification:** Follows `diagnose → identify action → check permissions → execute/propose → verify the fix worked`. Executes CLI actions inside a **per-agent micro-VM sandbox** with an isolated identity sidecar, hard-blocking `delete`/`remove` and `az keyvault` commands. Enforces **three independent safety layers**: (1) **Run Modes** (`ReadOnly`, `Review`, `Autonomous`), (2) **Tool Access Policies** (Global `Deny` overrides all lower `Allow` rules), and (3) **RBAC + Managed Identity / On-Behalf-Of elevation**, plus `PostToolUse`/`Stop` hooks and 9 KQL-queryable audit event types. Explicitly verifies post-action resource health before closing incidents.

### D. Synthesis: What We Reproduce at ₹0 Course-Project Scale

| Industry Principle | Enterprise Implementation | Our Course-Project Equivalent (₹0, 10 Days) |
|---|---|---|
| **Deterministic/ML First, LLM Second** | Dynatrace Davis Fault Tree → SRE Agent; Datadog Watchdog → Bits Investigation | Layers 1–5 (MAD + Isolation Forest + NetworkX + 18-feature L2 Logistic Ranker) run first; Ollama `qwen2.5:3b` agent enriches non-blockingly. |
| **Hypothesis Tree with Ruled-Out Causes** | Azure SRE Agent Deep Investigation (2–4 hypotheses + invalidated trail) | Bounded 4-step agent state machine tests 2–3 competing mechanisms and explicitly records supporting & contradicting `evidence_id`s. |
| **3-Source Grounded RAG** | Azure Past Incidents + Runbooks + Memory; Datadog Runbooks + `bits.md` + Memory | PostgreSQL FTS + `pgvector` (`bge-small-en-v1.5`) indexing: (1) Failure-Mechanism Catalogue, (2) Approved Runbooks, (3) Verified Past Incidents. |
| **Default-Deny Guardrails & Run Modes** | Datadog `Allow/Ask/Deny` exact-tag guardrails; Azure `ReadOnly/Review/Autonomous` + hard-blocked commands | 4 Modes (`OBSERVE_ONLY`, `RECOMMEND`, `HUMAN_APPROVAL`, `AUTO_POLICY`) + exact namespace/workload allowlist + K8s `ValidatingAdmissionPolicy` (CEL). |
| **Independent Post-Action Verification** | Dynatrace SRG; Datadog Verify Resolution; Azure `verify the fix worked` | Independent `recovery-verifier` executing live synthetic seat reservations + durable read-back + seat-uniqueness ledger check across 3×30s windows. |

---

## 2.2 Verified Academic Literature Review (15 Papers)

All 15 papers below are directly relevant to multimodal RCA, fine-grained mechanism identification, anomaly detection, causal/graph reasoning, LLM/agentic operations, and safe cloud remediation.

### P01 · MicroRCA (Wu et al., IEEE/IFIP NOMS 2020)
- **Citation:** Li Wu, Johan Tordsson, Erik Elmroth, and Odej Kao, *"MicroRCA: Root Cause Localization of Performance Issues in Microservices,"* IEEE/IFIP NOMS 2020. (`ieeexplore.ieee.org/document/9110353`)
- **Research Problem:** Localizing root causes of performance degradation across microservices and host infrastructure without application code instrumentation.
- **Methodology:** Constructs an attributed graph connecting services and host machines, extracts anomaly propagation subgraphs, and correlates application performance symptoms with container/host resource metrics using Personalized PageRank.
- **Dataset & Environment:** Sock Shop on Kubernetes (GCP) with injected CPU stress, memory leak, and network delay faults.
- **Reported Findings:** Reported 89% overall precision and 97% MAP, outperforming MonitorRank, Microscope, and CloudRanger on tested resource-driven performance faults.
- **Author-Acknowledged / Documented Limitations:** Metrics-only granularity cannot distinguish application-internal logic/pool defects from resource contention; dense topologies produce spurious causal edges (confirmed by later benchmarks).
- **Unresolved Problem:** Metrics alone conflate downstream lock waits, local pool exhaustion, and CPU delays.
- **Our Proposed Response:** Combine metrics with trace span decomposition (`db.pool.acquire` vs. `db.sql.execute`) and structured error logs.
- **Module & Validation Test:** `intelligence-worker/context` + `ranking`; test F1 (client pool) vs. F3 (DB lock) with identical latency symptoms.

### P02 · MicroHECL (Liu et al., ICSE-SEIP 2021)
- **Citation:** Dewei Liu, Chuan He, Xin Peng, Fan Lin, Chenxi Zhang, Shengfang Gong, Ziang Li, Jiayu Ou, and Zheshun Wu, *"MicroHECL: High-Efficient Root Cause Localization in Large-Scale Microservice Systems,"* ICSE-SEIP 2021 (`arXiv:2103.01782`).
- **Research Problem:** Rapidly localizing availability incidents across thousands of production microservices where naive graph traversal times out.
- **Methodology:** Dynamically constructs service call graphs from traces, classifies performance/reliability/traffic anomalies, prunes irrelevant branches, and ranks root causes along plausible propagation chains using statistical correlation.
- **Dataset & Environment:** Large-scale production microservice environment at Alibaba (e-commerce availability incidents).
- **Reported Findings:** Reported 68% Top-3 hit rate and 76s average recommendation latency in production (reducing manual localization time from ~30 min to ~5 min including operator confirmation).
- **Author-Acknowledged / Documented Limitations:** Sensitive to broken/incomplete call graphs from trace sampling or async gaps; separate specialized models per anomaly type increase maintenance overhead; stops at localization without repair.
- **Unresolved Problem:** Translating call-graph origin localization into mechanism-level diagnosis and verified remediation.
- **Our Proposed Response:** Build observed NetworkX dependency graph with explicit missing-span/broken-trace ambiguity detection and downstream-wait dampening.
- **Module & Validation Test:** `intelligence-worker/graph`; test caller waiting on slow callee (F2 on Availability vs. Reservation) + missing server span (F4).

### P03 · MicroRank (Yu et al., WWW 2021)
- **Citation:** Guangba Yu, Pengfei Chen, Hongyang Chen, Zijie Guan, Zicheng Huang, Linxiao Jing, Tianjun Weng, Xinmeng Sun, and Xiaoyun Li, *"MicroRank: End-to-End Latency Issue Localization with Extended Spectrum Analysis in Microservice Environments,"* The Web Conference (WWW) 2021 (`doi:10.1145/3442381.3449905`).
- **Research Problem:** Localizing single and concurrent end-to-end latency anomalies using distributed traces.
- **Methodology:** Separates normal vs. abnormal traces via latency baselining, then combines PageRank trace weighting with Extended Spectrum Analysis (Ochiai/Tarantula-style suspiciousness).
- **Dataset & Environment:** Open-source microservice benchmark (Hipster/Online Boutique & Train-Ticket variants) plus a proprietary production system.
- **Reported Findings:** Reported 6%–22% recall gains over baseline spectrum/ranking methods on single- and double-root-cause latency issues.
- **Author-Acknowledged / Documented Limitations:** Accuracy degrades under broken/incomplete traces, intermittent failures, and natural workload shifts that fool the trace normality baseline; blind to non-latency business errors.
- **Unresolved Problem:** Handling incomplete traces without overconfident misattribution and diagnosing non-latency/timeout mechanism ambiguity.
- **Our Proposed Response:** Compute exact clipped-child interval self-time, track trace coverage explicitly, and require multi-signal corroboration (or abstain on F4 missing server spans).
- **Module & Validation Test:** `intelligence-worker/features/traces`; compare trace-only baseline vs. multimodal ranker and run F4 withheld-server-span test.

### P04 · CloudRCA (Zhang et al., CIKM 2021)
- **Citation:** Yingying Zhang, Zhengxiong Guan, Huajie Qian, Leili Xu, Hengbo Liu, Qingsong Wen, Liang Sun, Junwei Jiang, Lunting Fan, and Min Ke, *"CloudRCA: A Root Cause Analysis Framework for Cloud Computing Platforms,"* ACM CIKM 2021 (`arXiv:2111.03753`).
- **Research Problem:** Root cause localization across heterogeneous cloud infrastructure layers using KPIs, logs, and topology.
- **Methodology:** Combines KPI anomaly detection, log pattern clustering, and a knowledge-informed Hierarchical Bayesian Network (KHBN) encoding topology and domain priors.
- **Dataset & Environment:** Alibaba Cloud production platforms (MaxCompute, Realtime Compute, Hologres).
- **Reported Findings:** Outperformed baseline localization approaches on F1-score and reduced production SRE incident resolution time by >20%.
- **Author-Acknowledged / Documented Limitations:** Heavy dependency on accurate up-to-date topology and domain-engineered Bayesian priors; log parsing overhead; limited generalization to unseen failure dictionaries.
- **Unresolved Problem:** Achieving structured domain-informed diagnosis on dynamic Kubernetes workloads without hand-tuning fragile Bayesian networks.
- **Our Proposed Response:** Use an interpretable 18-feature L2 Logistic Regression scorer + explicit PostgreSQL runbook/catalogue RAG rather than a static Bayesian network.
- **Module & Validation Test:** `intelligence-worker/ranking` + `rag`; evaluate mechanism F1 across F1–F4 and compare vs. deterministic expert rules.

### P05 · Eadro (Lee et al., ICSE 2023)
- **Citation:** Cheryl Lee, Tianyi Yang, Zhuangbin Chen, Yuxin Su, and Michael R. Lyu, *"Eadro: An End-to-End Troubleshooting Framework for Microservices on Multi-source Data,"* IEEE/ACM ICSE 2023 (`arXiv:2302.05092`).
- **Research Problem:** Jointly performing anomaly detection and root cause localization across metrics, logs, and traces instead of isolated pipelines.
- **Methodology:** Multi-task deep learning architecture combining dilated causal convolutions, GRU, and Graph Attention Networks (GAT) over multi-source representations.
- **Dataset & Environment:** Train-Ticket and DeathStarBench SocialNetwork with injected faults.
- **Reported Findings:** Outperformed single-source and two-stage baselines on both detection and localization across both benchmarks.
- **Author-Acknowledged / Documented Limitations:** Subsequent studies (RCAEval) highlighted low static workloads (2–3 RPS); joint training risks error propagation from miscalibrated detection boundaries; heavy data/GPU requirements.
- **Unresolved Problem:** Separating oracle-window localization from realistic live-stream detection under dynamic traffic without deep-learning data requirements.
- **Our Proposed Response:** Decouple live SLI/MAD/IF detection from mechanism ranking; evaluate *both* fixed-onset and full-stream live detection (counting missed detections in the denominator).
- **Module & Validation Test:** `intelligence-worker/detector` + `experiments/evaluator`; compare fixed-onset vs. live-stream localization and test C1 healthy HPA ramp.

### P06 · Nezha (Yu et al., ESEC/FSE 2023)
- **Citation:** Guangba Yu, Pengfei Chen, Yufeng Li, Hongyang Chen, Xiaoyun Li, and Zibin Zheng, *"Nezha: Interpretable Fine-Grained Root Causes Analysis for Microservices on Multi-Modal Observability Data,"* ACM ESEC/FSE 2023 (`doi:10.1145/3611643.3616249`).
- **Research Problem:** Moving beyond coarse service-level localization to interpretable fine-grained root causes (specific code regions and resource types).
- **Methodology:** Normalizes heterogeneous metrics, logs, and traces into homogeneous event representations, constructs expected vs. actual event graphs, and mines pattern deviations for interpretable explanations.
- **Dataset & Environment:** Train-Ticket and Online Boutique/Sock-Shop fault-injected microservice clusters.
- **Reported Findings:** Reported 89.77% average Top-1 accuracy at fine-grained resource/code-region level with human-interpretable event paths.
- **Author-Acknowledged / Documented Limitations:** Requires tightly synchronized multimodal timestamps; high computational/parsing overhead for fine-grained event graphs; struggles with unseen zero-day propagation patterns.
- **Unresolved Problem:** Achieving actionable fine-grained mechanism distinction (pool wait vs. DB lock vs. handler regression) with low CPU overhead and explicit clock/ingestion-lag tolerance.
- **Our Proposed Response:** Instrument explicit semantic spans (`db.pool.acquire`, `db.sql.execute`, `handler.exec`) + DB `pg_stat_activity` wait evidence, tracking per-source lag and event vs. observation timestamps separately.
- **Module & Validation Test:** `workload` instrumentation + `intelligence-worker/context`; verify F1 vs. F2 vs. F3 mechanism Top-1 and C3 delayed-log resilience.

### P07 · DiagFusion (Zhang et al., IEEE TSC 2023)
- **Citation:** Shenglin Zhang, Pengxiang Jin, Zihan Lin, Yongqian Sun, Bicheng Zhang, Sibo Xia, Zhengdan Li, Zhenyu Zhong, Minghua Ma, Wa Jin, Dai Zhang, Zhenyu Zhu, and Dan Pei, *"Robust Failure Diagnosis of Microservice System Through Multimodal Data,"* IEEE Transactions on Services Computing, 2023 (`arXiv:2302.10512`).
- **Research Problem:** Jointly localizing the faulty microservice instance and classifying its failure type from noisy multimodal data.
- **Methodology:** Extracts unified event embeddings (fastText), applies failure-type data augmentation, and trains a Graph Neural Network (GNN) over the deployment dependency graph for dual-head instance localization and failure-type classification.
- **Dataset & Environment:** Open-source microservice benchmark + real-world commercial bank/enterprise production telemetry.
- **Reported Findings:** Improved instance localization by 20.9%–368% (Avg@5 0.75–0.76) and failure-type F1 by 11.0%–169% (F1 0.80–0.84) over tested baselines.
- **Author-Acknowledged / Documented Limitations:** GNN output layer dimension is tightly bound to a fixed set of service instances (breaks under Kubernetes HPA dynamic scaling); requires large labeled historical incident corpora.
- **Unresolved Problem:** Joint component-and-mechanism classification that stays invariant to HPA pod scaling and works with small-N student/enterprise labeled incident sets (~24–48 runs).
- **Our Proposed Response:** Score logical `(component_uid, mechanism_id)` pairs via shared-weight L2 Logistic Regression over scale-normalized features (invariant to replica count; no service-ID neurons).
- **Module & Validation Test:** `intelligence-worker/ranking`; test joint `(component, mechanism)` Top-1 under 1-replica and HPA-scaled 3-replica runs.

### P08 · AnoFusion (Zhao et al., ACM KDD 2023)
- **Citation:** Chenyu Zhao, Minghua Ma, Zhenyu Zhong, Shenglin Zhang, Zhiyuan Tan, Xiao Xiong, LuLu Yu, Jiayi Feng, Yongqian Sun, Yuzhi Zhang, Dan Pei, Qingwei Lin, and Dongmei Zhang, *"Robust Multimodal Failure Detection for Microservice Systems,"* ACM KDD 2023 (`arXiv:2305.18985`).
- **Research Problem:** Unsupervised multimodal failure detection across noisy microservice metrics, logs, and traces.
- **Methodology:** Graph Transformer Network (GTN) + Graph Attention Network (GAT) + GRU modeling cross-modal spatial-temporal correlations unsupervised.
- **Dataset & Environment:** GAIA (CloudWise MicroSS) dataset and a large commercial bank production dataset.
- **Reported Findings:** Achieved 0.857 F1 (GAIA) and 0.922 F1 (commercial bank), outperforming single-modal detectors.
- **Author-Acknowledged / Documented Limitations:** High GPU/compute cost for GTN+GAT+GRU over dense trace graphs; detects *that* an instance failed, not *which* mechanism caused it; threshold sensitivity under bursty traffic.
- **Unresolved Problem:** Lightweight CPU-only anomaly detection that avoids false alerts during healthy load spikes and clearly separates detection from localization.
- **Our Proposed Response:** Pair workload-conditioned Robust MAD with CPU Isolation Forest (`scikit-learn`) and explicitly treat anomalies without SLI degradation as `WATCH` events rather than incidents.
- **Module & Validation Test:** `intelligence-worker/detector`; test C1 healthy traffic ramp (≤1 false incident/healthy hour) and compare MAD vs. Isolation Forest recall/FPR.

### P09 · BARO (Pham et al., ACM FSE 2024)
- **Citation:** Luan Pham, Huong Ha, and Hongyu Zhang, *"BARO: Robust Root Cause Analysis for Microservices via Multivariate Bayesian Online Change Point Detection,"* ACM FSE 2024 (SIGSOFT Best Artifact Award, `arXiv:2405.09330`).
- **Research Problem:** Metrics-based RCA methods degrade sharply when the exact fault onset timestamp is unknown or noisy.
- **Methodology:** Uses Multivariate Bayesian Online Change Point Detection (BOCPD) to accurately pinpoint onset times, followed by nonparametric robust statistical comparison (median/IQR) to rank root causes.
- **Dataset & Environment:** Online Boutique, Sock Shop, and Train-Ticket benchmarks.
- **Reported Findings:** Consistently outperformed state-of-the-art metrics-based baselines in both anomaly detection and root cause localization across all three systems.
- **Author-Acknowledged / Documented Limitations:** Metrics-only approach cannot separate failures with identical service-level metric profiles (e.g., local connection pool starvation vs. downstream DB row locks vs. subtle logic errors).
- **Unresolved Problem:** Determining objectively when multimodal telemetry actually beats a strong robust metrics-only baseline.
- **Our Proposed Response:** Include a robust median/MAD metrics-only comparator on identical frozen incident cutoffs and vary observation cutoffs to test onset robustness honestly.
- **Module & Validation Test:** `experiments/evaluator`; paired ablation of Robust Metrics-Only vs. Multimodal Ranker on F1–F4.

### P10 · Causal Inference RCA: How Far Are We? (Pham et al., IEEE/ACM ASE 2024)
- **Citation:** Luan Pham, Huong Ha, and Hongyu Zhang, *"Root Cause Analysis for Microservice Systems based on Causal Inference: How Far Are We?,"* IEEE/ACM ASE 2024 (`arXiv:2408.13729`).
- **Research Problem:** Empirically testing whether causal-discovery algorithms actually deliver reliable microservice RCA in practice.
- **Methodology:** Large-scale empirical benchmark of 9 causal-discovery algorithms (PC, GES, LiNGAM, etc.) and 21 RCA methods across synthetic and real microservice systems.
- **Reported Findings:** No single method dominated across scenarios; causal discovery suffers severe parameter sensitivity, runtime cost, and a major validity gap between synthetic graphs and real system telemetry.
- **Author-Acknowledged / Documented Limitations:** Observational time-series correlation cannot guarantee causal identifiability under unobserved confounders or overlapping symptoms.
- **Unresolved Problem:** Avoiding fragile black-box causal discovery while preserving honest causal uncertainty and intervention-verified ground truth.
- **Our Proposed Response:** Reject fragile PC/LiNGAM causal discovery; use observed trace topology + explicit intervention-recorded evaluator ground truth + mandatory abstention when confounding evidence is missing (F4).
- **Module & Validation Test:** `intelligence-worker/ranking` + `experiments/evaluator`; verify honest abstention on F4 and publish per-scenario confusion matrix.

### P11 · RCAEval (Pham et al., WWW Companion 2025)
- **Citation:** Luan Pham, Hongyu Zhang, Huong Ha, Flora Salim, and Xiuzhen Zhang, *"RCAEval: A Benchmark for Root Cause Analysis of Microservice Systems with Telemetry Data,"* WWW Companion 2025 (`arXiv:2412.17015`, Zenodo `14590730`).
- **Research Problem:** Lack of standardized, reproducible multimodal datasets and uniform baselines for evaluating microservice RCA.
- **Methodology:** Releases 735 failure cases across 3 microservice applications (Online Boutique, Sock Shop, Train-Ticket; RE2-OB has 90 multimodal cases across 6 fault types × 5 services × 3 repetitions) with 15 reproducible baselines.
- **Dataset & Environment:** Offline recorded telemetry archives (metrics, logs, traces).
- **Reported Findings:** Establishes reproducible baseline rankings across metric, trace, and multimodal methods.
- **Author-Acknowledged / Documented Limitations:** Offline controlled fault injections lack live closed-loop remediation, dynamic traffic shifts, and business transaction integrity oracles.
- **Unresolved Problem:** Proving that better offline diagnosis translates into safer live automated remediation and verified transaction recovery.
- **Our Proposed Response:** Use our live Seat Reservation testbed as the primary closed-loop benchmark (with business integrity oracle); keep RE2-OB strictly as an optional P1 offline portability table (never pooled with live scores).
- **Module & Validation Test:** `experiments/evaluator` (P0 live) + optional `benchmark/rcaeval_adapter` (P1).

### P12 · OpenRCA (Xu et al., ICLR 2025)
- **Citation:** Junjielong Xu, Qinan Zhang, Zhiqing Zhong, Shilin He, Chaoyun Zhang, Qingwei Lin, Dan Pei, Pinjia He, Dongmei Zhang, and Qi Zhang, *"OpenRCA: Can Large Language Models Locate the Root Cause of Software Failures?,"* ICLR 2025.
- **Research Problem:** Evaluating whether frontier LLMs and LLM agents can diagnose real enterprise software failures from large raw telemetry corpora.
- **Methodology:** 335 real enterprise failures paired with >68 GB of heterogeneous metrics, logs, and traces; evaluates direct prompting and custom Python-executing RCA-agent loops.
- **Dataset & Environment:** Three enterprise-scale microservice systems.
- **Reported Findings:** Even the strongest evaluated LLM agent (Claude 3.5 Sonnet with custom RCA-agent tools) resolved only **11.34%** of failure cases correctly.
- **Author-Acknowledged / Documented Limitations:** LLMs fail catastrophically when asked to correlate raw high-volume time-series, unstructured logs, and deep dependency graphs directly in long context windows; hallucinated causality is frequent.
- **Unresolved Problem:** How to harness LLM reasoning and explanation *without* letting LLM unreliability degrade core RCA accuracy or operational safety.
- **Our Proposed Response:** **Never feed raw telemetry dumps to an LLM.** Compute structured features, graph propagation, and mechanism rankings deterministically/ML-first (Layers 1–5), then pass only a compact, curated, evidence-ID-indexed Context Bundle + RAG runbooks to a bounded read-only local LLM agent (`qwen2.5:3b-instruct`), strictly validating every cited `evidence_id`.
- **Module & Validation Test:** `intelligence-worker/agent` + `rag`; ablate Core ML Only vs. Core ML + RAG + Local LLM Agent on mechanism accuracy and citation fidelity.

### P13 · AIOpsLab (Chen et al., MLSys 2025)
- **Citation:** Yinfang Chen, Manish Shetty, Gagan Somashekar, Minghua Ma, Yogesh Simmhan, Jonathan Mace, Chetan Bansal, Rujia Wang, and Saravan Rajmohan, *"AIOpsLab: A Holistic Framework to Evaluate AI Agents for Enabling Autonomous Clouds,"* MLSys 2025.
- **Research Problem:** Standardizing live interactive evaluation of autonomous cloud agents across detection, localization, diagnosis, and mitigation.
- **Methodology:** Dynamic Kubernetes orchestrator that deploys apps, injects faults, generates workloads, exposes tool interfaces to agents, and scores outcomes via independent external oracles.
- **Dataset & Environment:** Kubernetes microservice testbeds evaluated with GPT-4 shell and ReAct agents.
- **Reported Findings:** Reported low autonomous mitigation success (27.27% GPT-4 shell, 36.36% ReAct in evaluated mitigation benchmarks) and exposed high token/latency overhead and unsafe exploratory mutations.
- **Author-Acknowledged / Documented Limitations:** Unrestricted shell access lets agents cause collateral damage; synthetic workloads differ from production noise; multi-step agent loops incur heavy cost/latency.
- **Unresolved Problem:** Achieving high autonomous recovery reliability with zero unsafe cluster mutations on bounded hardware.
- **Our Proposed Response:** Strip all shell/kubectl-write access from the AI; isolate writes in a typed `recovery-executor` guarded by Kubernetes `ValidatingAdmissionPolicy`, and verify recovery via an independent `recovery-verifier` oracle.
- **Module & Validation Test:** `recovery-executor` + `recovery-verifier` + `experiments/runner`; run matched Observe-Only vs. Rule-Policy vs. AI-Guided arms on F1/F2 + active negative controls on F3/F4.

### P14 · Gandalf (Li et al., USENIX NSDI 2020)
- **Citation:** Ze Li, Qian Cheng, Ken Hsieh, Yingnong Dang, Peng Huang, Pankaj Singh, Xinsheng Yang, Qingwei Lin, Youjiang Wu, Sebastien Levy, and Murali Chintalapati, *"Gandalf: An Intelligent, End-to-End Analytics Service for Safe Deployment in Large-Scale Cloud Infrastructure,"* USENIX NSDI 2020.
- **Research Problem:** Detecting faulty software rollouts across cloud infrastructure and halting/rolling back bad deployments before broad outage.
- **Methodology:** Lambda-architecture telemetry ingestion (>20 TB/day) correlating faults with concurrent rollouts via statistical change scoring to gate rollouts.
- **Dataset & Environment:** Microsoft Azure production control-plane and data-plane deployments.
- **Reported Findings:** Blocked 99.2% of bad rollouts (**92.4% precision and 100% recall on evaluated data-plane rollouts**, and **94.9% precision and 99.8% recall on evaluated control-plane rollouts**) and cut production deployment duration in half.
- **Author-Acknowledged / Documented Limitations:** Threshold sensitivity can halt benign rollouts when an unrelated fault coincides with a recent release; stopping a rollout does not verify end-to-end business transaction correctness.
- **Unresolved Problem:** Preventing naive "blame the latest deployment" false rollbacks when a harmless release coincides with a pool or database fault.
- **Our Proposed Response:** Inject benign decoy rollouts alongside F1/F3 (scenario C3) and require revision-localized handler anomaly + healthy dependencies before authorizing `ROLLBACK_IMAGE_DIGEST`.
- **Module & Validation Test:** `intelligence-worker/ranking` + `recovery-executor`; test C3 (benign decoy release during F1/F3) and measure false rollback rate (target: 0%).

### P15 · STRATUS (Chen et al., NeurIPS 2025) & Fault Propagation-Aware Benchmark (Fang et al., FSE 2026)

*(Combined pair capturing the 2025–2026 frontier on safe autonomous mitigation and honest RCA benchmarking)*

- **P15a · STRATUS:** Yinfang Chen, Jiaqi Pan, Jackson Clark, Yiming Su, Noah Zheutlin, Bhavya Bhavya, Rohan R. Arora, Yu Deng, Saurabh Jha, and Tianyin Xu, *"STRATUS: A Multi-agent System for Autonomous Reliability Engineering of Modern Clouds,"* NeurIPS 2025.
  - **Methodology & Findings:** Introduces **Transactional No-Regression (TNR)** state machines for multi-agent SRE mitigation, achieving ≥1.5× mitigation success over baseline agents on AIOpsLab and ITBench.
  - **Limitation & Our Response:** Multi-agent LLM pipelines multiply latency/RAM and propagate localization errors; we adopt STRATUS's **transactional no-regression discipline** (pre-image capture, idempotency keys, conditional K8s `resourceVersion` writes, compensating revert-if-worsened, read-back reconciliation) inside a single deterministic `recovery-executor` without multi-agent LLM bloat.
- **P15b · Fault Propagation-Aware Benchmark:** Aoyang Fang, Songhan Zhang, Yifan Yang, Haotong Wu, Junjielong Xu, Xuyang Wang, Rui Wang, Manyi Wang, Qisheng Lu, and Pinjia He, *"Rethinking the Evaluation of Microservice RCA with a Fault Propagation-Aware Benchmark,"* ACM FSE 2026 (`arXiv:2510.04711`, Zenodo `19494726`).
  - **Methodology & Findings:** Curated 1,430 SLI-validated user-impacting failures (from 9,152 injections across 25 fault types) showing that 11 published RCA methods averaged only **0.21 Top-1** once benchmark shortcuts and observability blind spots are removed.
  - **Limitation & Our Response:** Exposes why simple heuristics artificially ace naive benchmarks; we enforce strict anti-leakage audits (opaque release IDs, balanced targets across Availability/Reservation, benign decoy rollouts, and reporting strong deterministic rules head-to-head against our ML model).
