export type UserRole = 'VIEWER' | 'OPERATOR' | 'ADMIN';

export interface AuthUser {
  user_id?: string;
  username: string;
  email?: string;
  role: UserRole;
  is_active?: boolean;
}

export interface LoginResponse {
  user?: AuthUser;
  username?: string;
  role?: UserRole;
  access_token?: string;
  csrf_token?: string;
  automation_paused?: boolean;
}

export interface ApiErrorEnvelope {
  error?: {
    code?: string;
    message?: string;
    request_id?: string;
    retryable?: boolean;
  };
  detail?: string | { code?: string; message?: string };
}

export interface IncidentSummaryCounts {
  total: number;
  active: number;
  newly_detected: number;
  under_investigation: number;
  awaiting_action: number;
  verifying_recovery: number;
  resolved: number;
  total_breaches: number;
}

export interface PaginatedResponse<T> {
  items: T[];
  next_cursor?: string | null;
  total?: number;
  summary?: IncidentSummaryCounts | null;
}

export type ServiceHealthStatus = 'HEALTHY' | 'WATCH' | 'DEGRADED' | 'STALE' | 'STALE_TELEMETRY' | 'UNKNOWN';

export interface ServiceRecord {
  service_id: string;
  app_id: string;
  namespace: string;
  logical_name: string;
  component_type: 'service' | 'database';
  k8s_uid?: string | null;
  current_image_digest?: string | null;
  current_pool_profile?: string | null;
  replicas_desired: number;
  replicas_ready: number;
  hpa_min_replicas?: number | null;
  hpa_max_replicas?: number | null;
  status?: ServiceHealthStatus;
  health_status?: ServiceHealthStatus;
  staleness_seconds?: number;
  p95_latency_ms?: number | null;
  error_rate?: number | null;
  request_rate_rps?: number | null;
  cpu_pct?: number | null;
  memory_mib?: number | null;
  last_seen_utc: string;
  is_stale?: boolean;
  uses_app_db?: boolean;
}

export interface TopologyEdge {
  edge_id?: number | string;
  app_id: string;
  source_service: string;
  target_service: string;
  relation_type: 'HTTP' | 'SQL' | string;
  observed_count?: number;
  p95_ms?: number | null;
  wait_ratio?: number | null;
  missing_server_span_rate?: number | null;
  last_seen_utc?: string;
}

export interface TopologyResponse {
  nodes?: ServiceRecord[];
  services?: ServiceRecord[];
  edges: TopologyEdge[];
  stale?: boolean;
  missing_server_span_rate?: number | null;
  observed_at_utc?: string;
}

export type IncidentSeverity = 'INFO' | 'MEDIUM' | 'HIGH' | 'CRITICAL';
export type IncidentStatus =
  | 'OPEN'
  | 'INVESTIGATING'
  | 'ACTION_PENDING'
  | 'VERIFYING'
  | 'RESOLVED_VERIFIED'
  | 'RESOLVED_MANUAL'
  | 'ESCALATED'
  | 'REOPENED'
  | 'CLOSED';

export interface IncidentRecord {
  incident_id: string;
  app_id: string;
  fingerprint: string;
  incident_type: 'APPLICATION' | 'MONITORING_DEGRADED';
  operation: string;
  trigger_symptom: string;
  severity: IncidentSeverity;
  status: IncidentStatus;
  v2_state?: string | null;
  affected_service?: string;
  originating_component?: string | null;
  breach_count: number;
  reopen_count?: number;
  is_blind_eval?: boolean;
  first_impact_utc: string;
  last_impact_utc: string;
  acknowledged_by?: string | null;
  acknowledged_at_utc?: string | null;
  resolved_at_utc?: string | null;
  state_version: number;
  created_at_utc: string;
  latest_analysis_id?: string | null;
  latest_decision?: 'DIAGNOSED' | 'INSUFFICIENT_EVIDENCE' | string | null;
  failure_mechanism?: string | null;
  probable_cause?: string | null;
  latest_analysis_at_utc?: string | null;
  latest_action_id?: string | null;
  latest_recommendation_status?: string | null;
  latest_verification_verdict?: string | null;
  latest_verification_attribution?: string | null;
  latest_verification_safe_to_close?: boolean | null;
  latest_verification_at_utc?: string | null;
  verification_in_progress?: boolean;
  p95_latency_ms?: number | null;
  success_rate?: number | null;
}

export interface EvidenceSnapshotSummary {
  snapshot_id: string;
  incident_id: string;
  analysis_cutoff_utc: string;
  window_start_utc: string;
  window_end_utc: string;
  manifest_sha256?: string;
  replay_class?: string;
  materialization_status?: string;
  source_health_json?: Record<string, string> | string;
  evidence_items_json?: Array<Record<string, unknown>> | string;
  created_at_utc: string;
}

export interface IncidentTimelineEvent {
  event_id?: string;
  incident_id: string;
  event_type: string;
  actor_identity?: string;
  payload_json?: Record<string, unknown> | string;
  occurred_at_utc: string;
}

export interface StateTransitionRecord {
  transition_id?: string;
  aggregate: string;
  aggregate_id: string;
  previous_state: string;
  next_state: string;
  event: string;
  actor_identity: string;
  guard_name?: string;
  guard_decision?: boolean;
  occurred_at_utc: string;
}

export interface IncidentTimelineResponse {
  incident: IncidentRecord;
  timeline: IncidentTimelineEvent[];
  snapshots: EvidenceSnapshotSummary[];
  state_transitions: StateTransitionRecord[];
  recommendations: Array<Record<string, unknown>>;
  recovery_attributions: RecoveryAttributionRecord[];
}

export interface IncidentDetailResponse {
  incident: IncidentRecord;
  latest_analysis?: AnalysisDetail | null;
  actions?: RemediationActionRecord[];
  recommendations?: Array<Record<string, unknown>>;
  timeline?: Array<{
    label: string;
    timestamp_utc: string;
    kind?: string;
  }>;
}

export interface CausalChain {
  symptom: string;
  affected_component: string;
  originating_component?: string | null;
  failure_mechanism: string;
  probable_underlying_cause: string;
}

export type ModalityStatus = 'AVAILABLE' | 'PARTIAL' | 'STALE' | 'UNAVAILABLE';

export interface CoverageSummary {
  metrics?: ModalityStatus | string;
  logs?: ModalityStatus | string;
  traces?: ModalityStatus | string;
  db_stat?: ModalityStatus | string;
  k8s_event?: ModalityStatus | string;
  overall_coverage?: number;
  missing_server_span_rate?: number;
}

export interface RankedCandidate {
  rank_pos: number;
  component_uid: string;
  mechanism_id: string;
  ranking_score: number;
  score_semantics?: string;
  rule_score?: number | null;
  coverage: number;
  corroborating_modalities: number;
  contradiction_score: number;
  feature_attributions?: Record<string, number>;
  supporting_evidence_ids: string[];
  contradicting_evidence_ids: string[];
  missing_evidence?: string[];
  rationale?: string;
}

export interface EvidenceItem {
  evidence_id: string;
  group_id?: string;
  modality: 'metric' | 'log' | 'trace' | 'k8s_event' | 'db_stat' | string;
  component_uid: string;
  measure: string;
  unit: string;
  value_text?: string | null;
  event_utc: string;
  first_seen_utc?: string;
  source_ref: string;
  trace_id?: string | null;
}

export interface AgentHypothesis {
  hypothesis: string;
  mechanism_id?: string;
  status: 'SUPPORTED' | 'RULED_OUT' | 'INCONCLUSIVE' | string;
  rationale: string;
  evidence_ids?: string[];
}

export interface AgentStep {
  step: number;
  tool_name: string;
  status: 'COMPLETE' | 'FAILED' | 'SKIPPED' | string;
  summary?: string;
}

export interface AgentInvestigation {
  agent_status: 'COMPLETED' | 'UNAVAILABLE_FALLBACK' | 'TIMEOUT_FALLBACK' | 'DISABLED';
  model_name?: string | null;
  citations_valid: boolean;
  cited_chunk_ids: string[];
  operator_summary?: string | null;
  hypotheses?: AgentHypothesis[];
  hypotheses_json?: AgentHypothesis[];
  steps?: AgentStep[];
  tool_calls_used?: number;
  elapsed_ms?: number;
}

export interface TraceSpanRecord {
  span_id?: string;
  trace_id: string;
  parent_span_id?: string | null;
  service: string;
  operation: string;
  start_offset_ms: number;
  duration_ms: number;
  status?: 'OK' | 'ERROR' | 'DEADLINE_EXCEEDED' | string;
  evidence_id?: string;
}

export interface AnalysisDetail {
  analysis_id: string;
  incident_id: string;
  decision: 'DIAGNOSED' | 'INSUFFICIENT_EVIDENCE';
  causal_chain: CausalChain;
  abstention_reasons?: string[];
  model_version_id: string;
  ranker_backend?: string;
  if_backend?: string;
  embedding_backend?: string | null;
  context_digest: string;
  bundle_s3_uri?: string;
  bundle_export_state?: string;
  analysis_cutoff_utc: string;
  duration_ms?: number;
  coverage_summary: CoverageSummary;
  contradictions?: Array<{
    code?: string;
    description: string;
    severity?: string;
    evidence_ids?: string[];
  }>;
  ranked_candidates: RankedCandidate[];
  evidence_items?: EvidenceItem[];
  agent_investigation?: AgentInvestigation | null;
  shadow_candidates?: Record<string, Record<string, unknown>> | null;
  representative_trace?: {
    trace_id: string;
    total_duration_ms: number;
    spans: TraceSpanRecord[];
  } | null;
}

export interface RecoveryAttributionRecord {
  attribution_id: string;
  incident_id: string;
  verification_id?: string | null;
  attribution_class: string;
  app_id?: string;
  operation?: string;
  incident_status?: string;
  v2_state?: string;
  supporting_records_json?: {
    job_id?: string;
    verdict?: string;
    attribution?: string;
    safe_to_close?: boolean;
    checks?: Record<string, boolean>;
    reasons?: string[];
    evidence?: {
      reason?: string;
      observed_at_utc?: string;
      observed_windows?: Array<{
        window: number;
        attempts: number;
        successes: number;
        p95_ms: number;
      }>;
      independent_metrics?: {
        target?: string;
        mechanism?: string;
        cleared?: boolean;
        integrity?: boolean;
        baseline?: number;
        end_utc?: number;
        windows?: Array<Record<string, number>>;
      };
    };
    evidence_sha256?: string;
    hmac_signature?: string;
    verified_by?: string;
  };
  created_at_utc: string;
}

export interface AnalysisJobRecord {
  job_id: string;
  incident_id: string;
  state: 'QUEUED' | 'RUNNING' | 'SUCCEEDED' | 'FAILED' | 'DEAD_LETTER';
  attempts?: number;
  error_code?: string | null;
  analysis_id?: string | null;
  created_at_utc?: string;
}

export type ActionState =
  | 'PROPOSED_AWAITING_APPROVAL'
  | 'AUTHORIZED'
  | 'CLAIMED'
  | 'SUBMITTED'
  | 'OBSERVED'
  | 'VERIFIED_RECOVERY'
  | 'MITIGATED_TRANSIENT'
  | 'FAILED'
  | 'REJECTED_BY_POLICY'
  | 'SUPERSEDED'
  | 'VERIFICATION_INCONCLUSIVE';

export interface VerificationReceipt {
  verification_id?: string;
  receipt_id: string;
  action_id: string;
  verdict: 'VERIFIED_RECOVERY' | 'MITIGATED_TRANSIENT' | 'FAILED' | 'INCONCLUSIVE';
  windows_passed: number;
  probe_attempts: number;
  probe_successes: number;
  probe_p95_ms: number;
  duplicate_seats: number;
  mechanism_cleared: boolean;
  guard_metrics_json?: Record<string, number | string | boolean>;
  hmac_signature?: string;
  verified_at_utc: string;
}

export interface RemediationActionRecord {
  action_id: string;
  incident_id: string;
  analysis_id: string;
  policy_id?: string;
  action_type:
    | 'RESTORE_POOL_PROFILE'
    | 'ROLLBACK_IMAGE_DIGEST'
    | 'CONTROLLED_ROLLING_RESTART'
    | 'COMPENSATING_REVERT'
    | 'ESCALATE';
  target_namespace: string;
  target_workload: string;
  expected_k8s_uid?: string;
  expected_resource_version: string;
  pre_image_json?: Record<string, unknown>;
  proposed_change_json?: Record<string, unknown>;
  pool_budget_json?: {
    passed?: boolean;
    max_connections?: number;
    reserved_connections?: number;
    projected_connections?: number;
    headroom_ratio?: number;
    [key: string]: unknown;
  } | null;
  policy_checks?: Array<{
    name: string;
    passed: boolean;
    detail?: string;
  }>;
  action_digest: string;
  state: ActionState;
  mode?: PolicyMode;
  approved_by?: string | null;
  approved_at_utc?: string | null;
  expires_at_utc?: string;
  created_at_utc: string;
  updated_at_utc?: string;
  verification?: VerificationReceipt | null;
  verifications?: VerificationReceipt[];
}

export type PolicyMode = 'OBSERVE_ONLY' | 'RECOMMEND' | 'HUMAN_APPROVAL' | 'AUTO_POLICY';

export interface PolicyUpdatePayload {
  mode: PolicyMode;
  allowed_targets: string[];
  allowed_actions: string[];
  cooldown_seconds: number;
  expires_at_utc: string;
}

export interface ModelVersionRecord {
  model_version_id: string;
  algorithm: string;
  feature_schema: string;
  training_manifest_uri?: string;
  artifact_uri?: string;
  artifact_sha256?: string;
  hyperparams_json?: Record<string, unknown>;
  val_metrics_json?: Record<string, number | string | null>;
  is_active: boolean;
  created_at_utc: string;
  ranker_backend?: string;
  is_trained_artifact?: boolean;
}

export interface ModelRegistryResponse {
  items: ModelVersionRecord[];
  active_ranker_id?: string | null;
  active_ranker_backend?: string;
  if_backend?: string;
  embedding_backend?: string | null;
}

export interface KnowledgeChunkRecord {
  chunk_id: string;
  doc_id?: string;
  chunk_index: number;
  heading: string;
  content: string;
  embedding_backend?: string | null;
}

export interface KnowledgeDocumentRecord {
  doc_id: string;
  doc_type: 'MECHANISM_CATALOGUE' | 'APPROVED_RUNBOOK' | 'INFRA_POLICY_DOC' | 'VERIFIED_INCIDENT_SUMMARY';
  title: string;
  version: string;
  status: 'draft' | 'approved' | 'deprecated';
  trust_level: 'authoritative' | 'operational_memory';
  applicable_mechanisms: string[];
  applicable_components: string[];
  content_sha256?: string;
  content?: string;
  summary?: string;
  chunk_count?: number;
  chunks?: KnowledgeChunkRecord[];
  knowledge_chunks?: KnowledgeChunkRecord[];
  is_active: boolean;
  effective_utc: string;
}

export interface NotificationInboxItem {
  incident_id: string;
  app_id: string;
  affected_service?: string | null;
  severity: IncidentSeverity | string;
  status?: IncidentStatus | string;
  trigger_symptom: string;
  first_impact_utc?: string | null;
  last_impact_utc?: string | null;
  created_at_utc: string;
  detection_to_record_ms?: number | null;
  breach_count: number;
}

export interface NotificationInboxResponse {
  items: NotificationInboxItem[];
  observed_at_utc?: string;
}

export interface AiHostTelemetryResponse {
  available: boolean;
  status: 'AVAILABLE' | 'UNAVAILABLE' | string;
  gpu_name?: string | null;
  vram_used_mb?: number | null;
  vram_total_mb?: number | null;
  gpu_util_pct?: number | null;
  loaded_model?: string | null;
  model_name?: string | null;
  error?: string | null;
  observed_at_utc?: string | null;
}

export interface EvaluationMethodRow {
  method: string;
  top1?: number | null;
  top1_ci_low?: number | null;
  top1_ci_high?: number | null;
  joint_mechanism?: number | null;
  mrr?: number | null;
  coverage?: number | null;
  n_runs?: number;
}

export interface RecoveryPolicyRow {
  policy: string;
  verified_count?: number | null;
  total_runs?: number | null;
  unsafe_count?: number | null;
  median_recovery_s?: number | null;
}

export interface EvaluationReport {
  trial_set: string;
  data_status?: 'MEASURED' | 'NOT_MEASURED' | string;
  ground_truth_redacted?: boolean;
  status?: 'PENDING' | 'IN_PROGRESS' | 'COMPLETED';
  is_blind_active?: boolean;
  incidents?: {
    total_incidents?: number;
    resolved_verified?: number;
    resolved_manual?: number;
    escalated?: number;
    active_incidents?: number;
  };
  analyses?: {
    total_analyses?: number;
    diagnosed_count?: number;
    abstained_count?: number;
    avg_duration_ms?: number | null;
  };
  verifications?: {
    total_verifications?: number;
    verified_recoveries?: number;
    mitigated_transient?: number;
    failed_verifications?: number;
    total_duplicate_seats?: number;
  };
  development_episodes?: number | null;
  held_out_episodes?: number | null;
  policy_triples?: number | null;
  mechanism_accuracy?: number | null;
  detection_precision?: number | null;
  detection_recall?: number | null;
  false_incidents_per_hour?: number | null;
  unsafe_mutation_count?: number | null;
  diagnosis_comparison?: EvaluationMethodRow[];
  recovery_comparison?: RecoveryPolicyRow[];
  ablation_summary?: Array<{
    variant: string;
    top1?: number | null;
    mrr?: number | null;
  }>;
  rag_llm_comparison?: Array<{
    variant: string;
    citation_validity?: number | null;
    median_latency_ms?: number | null;
    diagnosis_top1?: number | null;
  }>;
  generated_at_utc?: string | null;
  notes?: string;
}

export interface MonitoredAppRecord {
  app_id: string;
  display_name: string;
  cluster_name: string;
  namespace: string;
  adapter_version: string;
  is_active: boolean;
  policy_mode?: PolicyMode;
  policy_version?: number;
  policy_expires_at_utc?: string;
  created_at_utc?: string;
}

export interface PolicyDetailResponse {
  app_id: string;
  active_policy: {
    policy_id: string;
    app_id: string;
    version: number;
    mode: PolicyMode;
    effective_mode?: PolicyMode;
    is_expired?: boolean;
    allowed_targets: string[];
    allowed_actions: string[];
    cooldown_seconds: number;
    expires_at_utc: string;
    policy_digest: string;
  } | null;
  history: Array<{
    version: number;
    mode: PolicyMode;
    expires_at_utc: string;
    created_at_utc: string;
  }>;
}

export interface TelemetryMetricsResponse {
  status: 'AVAILABLE' | 'UNAVAILABLE';
  source: string;
  service: string;
  metric: string;
  window_minutes: number;
  series: Array<{
    metric: Record<string, string>;
    values: Array<[number, string]>;
  }>;
  error?: string;
  observed_at_utc: string;
}

export interface TelemetryLogsResponse {
  status: 'AVAILABLE' | 'UNAVAILABLE';
  source: string;
  service: string;
  entries: Array<{
    ts_ns: string;
    labels: Record<string, string>;
    line: string;
  }>;
  error?: string;
  observed_at_utc: string;
}

export interface TelemetryTracesResponse {
  status: 'AVAILABLE' | 'UNAVAILABLE';
  source: string;
  service: string;
  traces: Array<{
    traceID?: string;
    trace_id?: string;
    rootServiceName?: string;
    rootTraceName?: string;
    startTimeUnixNano?: string;
    durationMs?: number;
  }>;
  error?: string;
  observed_at_utc: string;
}

export interface AuditEventRecord {
  audit_id: number | string;
  actor_id: string;
  actor_role: string;
  action: string;
  target_type: string;
  target_id: string;
  outcome: 'SUCCESS' | 'DENIED' | 'FAILED';
  request_id: string;
  metadata_json?: Record<string, unknown>;
  created_at_utc: string;
}

export interface ContextBundleSnapshot {
  schema_version?: string;
  context_digest?: string;
  analysis_cutoff_utc?: string;
  metrics_series?: Record<
    string,
    Array<{
      ts: string;
      request_rate?: number;
      p95_ms?: number;
      error_rate?: number;
      pool_acquire_p95_ms?: number;
      sql_execute_p95_ms?: number;
      db_active_connections?: number;
    }>
  >;
  traces?: Array<{
    trace_id: string;
    total_duration_ms: number;
    status?: string;
    spans: TraceSpanRecord[];
  }>;
  logs?: Array<{
    timestamp_utc: string;
    level: string;
    service: string;
    message: string;
    trace_id?: string;
    evidence_id?: string;
  }>;
  [key: string]: unknown;
}

export type AskQuickAction = 'what_failed' | 'how_do_you_know' | 'what_next' | 'can_system_fix';

export interface AskConversationTurn {
  role: 'user' | 'assistant';
  content: string;
}

export interface AskIncidentRequest {
  question?: string;
  quick_action?: AskQuickAction;
  conversation_history?: AskConversationTurn[];
}

export interface AskCitationItem {
  doc_id: string;
  section: string;
  chunk_id: string;
  snippet: string;
}

export interface AskEvidenceRefItem {
  evidence_id: string;
  modality: string;
  label: string;
  timestamp_utc: string;
  target_anchor: string;
}

export interface AskManualHandoff {
  required: boolean;
  target: string;
  reason: string;
  safe_steps: string[];
  verification_steps: string[];
}

export interface AskIncidentResponse {
  incident_id: string;
  service_name: string;
  question: string;
  answer: string;
  repairability_status: 'Ready to repair' | 'Manual action needed' | 'Insufficient evidence';
  runtime_state: 'COMPLETED' | 'DISABLED' | 'UNAVAILABLE_FALLBACK' | 'TIMEOUT_FALLBACK' | 'NO_MATCHING_RUNBOOK';
  model_name?: string | null;
  latency_ms: number;
  citations: AskCitationItem[];
  evidence_refs: AskEvidenceRefItem[];
  manual_handoff: AskManualHandoff;
}
