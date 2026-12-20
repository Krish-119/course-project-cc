import type {
  AiHostTelemetryResponse,
  AnalysisDetail,
  AnalysisJobRecord,
  AskIncidentRequest,
  AskIncidentResponse,
  AuditEventRecord,
  AuthUser,
  ContextBundleSnapshot,
  EvaluationReport,
  IncidentDetailResponse,
  IncidentRecord,
  IncidentTimelineResponse,
  KnowledgeDocumentRecord,
  LoginResponse,
  ModelVersionRecord,
  ModelRegistryResponse,
  MonitoredAppRecord,
  NotificationInboxResponse,
  PaginatedResponse,
  PolicyDetailResponse,
  PolicyUpdatePayload,
  RemediationActionRecord,
  ServiceRecord,
  TelemetryLogsResponse,
  TelemetryMetricsResponse,
  TelemetryTracesResponse,
  TopologyResponse,
} from '../types/api';

export type TelemetryWindow = { window_minutes?: number } & (
  { start_utc: string; end_utc: string } | { start_utc?: never; end_utc?: never }
);

export interface PodResourceReading {
  pod: string;
  container: string;
  cpu_cores: number | null;
  memory_mib: number | null;
  cpu_limit_cores: number | null;
  memory_limit_mib: number | null;
}

export interface ServiceResourceReading {
  app_id: string;
  logical_name: string;
  namespace: string;
  component_type: string;
  cpu_cores: number | null;
  memory_mib: number | null;
  cpu_limit_cores: number | null;
  memory_limit_mib: number | null;
  cpu_pct: number | null;
  memory_pct: number | null;
  pods: PodResourceReading[];
}

export interface AppResourceTotal {
  app_id: string;
  services_total: number;
  services_cpu_reported: number;
  services_memory_reported: number;
  pod_count: number;
  cpu_cores: number | null;
  memory_mib: number | null;
  cpu_limit_cores: number | null;
  memory_limit_mib: number | null;
  cpu_pct: number | null;
  memory_pct: number | null;
}

export interface TelemetryResourcesResponse {
  status: 'AVAILABLE' | 'UNAVAILABLE';
  available?: boolean;
  unavailable_reason?: string | null;
  source: string;
  apps: AppResourceTotal[];
  services: ServiceResourceReading[];
  error?: string;
  observed_at_utc: string;
}

function telemetryQuery(window: TelemetryWindow, filters: Record<string, string>): string {
  const query = new URLSearchParams({ ...filters, window_minutes: String(window.window_minutes ?? 15) });
  if (window.start_utc !== undefined && window.end_utc !== undefined) {
    query.set('start_utc', window.start_utc);
    query.set('end_utc', window.end_utc);
  }
  return query.toString();
}

const API_BASE = (import.meta.env.VITE_API_BASE_URL as string | undefined)?.replace(/\/$/, '') ?? '';

const TOKEN_STORAGE_KEY = 'aiops_access_token';
const CSRF_STORAGE_KEY = 'aiops_csrf_token';

export class ApiError extends Error {
  status: number;
  code: string;
  requestId?: string;
  retryable: boolean;

  constructor(status: number, code: string, message: string, requestId?: string, retryable = false) {
    super(message);
    this.name = 'ApiError';
    this.status = status;
    this.code = code;
    this.requestId = requestId;
    this.retryable = retryable;
  }
}

type UnauthorizedListener = () => void;
const unauthorizedListeners = new Set<UnauthorizedListener>();

export function onUnauthorized(listener: UnauthorizedListener): () => void {
  unauthorizedListeners.add(listener);
  return () => unauthorizedListeners.delete(listener);
}

export function setSessionTokens(accessToken?: string | null, csrfToken?: string | null): void {
  try {
    if (accessToken) {
      sessionStorage.setItem(TOKEN_STORAGE_KEY, accessToken);
    } else if (accessToken === null) {
      sessionStorage.removeItem(TOKEN_STORAGE_KEY);
    }
    if (csrfToken) {
      sessionStorage.setItem(CSRF_STORAGE_KEY, csrfToken);
    } else if (csrfToken === null) {
      sessionStorage.removeItem(CSRF_STORAGE_KEY);
    }
  } catch {
    // Ignore storage access failures in restricted browsing contexts.
  }
}

export function clearSessionTokens(): void {
  setSessionTokens(null, null);
}

function getStoredToken(key: string): string | null {
  try {
    return sessionStorage.getItem(key);
  } catch {
    return null;
  }
}

function readCookie(name: string): string | null {
  if (typeof document === 'undefined') return null;
  const escaped = name.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  const match = document.cookie.match(new RegExp(`(?:^|; )${escaped}=([^;]*)`));
  return match ? decodeURIComponent(match[1]) : null;
}

export function generateIdempotencyKey(prefix: string): string {
  const randomPart =
    typeof crypto !== 'undefined' && typeof crypto.randomUUID === 'function'
      ? crypto.randomUUID()
      : `${Date.now()}-${Math.random().toString(16).slice(2)}`;
  return `${prefix}-${randomPart}`;
}

interface RequestOptions {
  method?: 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE';
  body?: unknown;
  idempotencyKey?: string;
  suppressAuthRedirect?: boolean;
  signal?: AbortSignal;
}

async function request<T>(path: string, options: RequestOptions = {}): Promise<T> {
  const method = options.method ?? 'GET';
  const headers: Record<string, string> = {
    Accept: 'application/json',
  };

  const bearer = getStoredToken(TOKEN_STORAGE_KEY);
  if (bearer) {
    headers.Authorization = `Bearer ${bearer}`;
  }

  if (method !== 'GET') {
    const csrf = getStoredToken(CSRF_STORAGE_KEY) || readCookie('csrf_token') || readCookie('aiops_csrf');
    if (csrf) {
      headers['X-CSRF-Token'] = csrf;
    }
    if (options.idempotencyKey) {
      headers['Idempotency-Key'] = options.idempotencyKey;
    }
    if (options.body !== undefined) {
      headers['Content-Type'] = 'application/json';
    }
  }

  let response: Response;
  try {
    response = await fetch(`${API_BASE}${path}`, {
      method,
      headers,
      credentials: 'include',
      body: options.body !== undefined ? JSON.stringify(options.body) : undefined,
      signal: options.signal,
    });
  } catch (err) {
    if (err instanceof DOMException && err.name === 'AbortError') {
      throw err;
    }
    throw new ApiError(
      0,
      'BACKEND_UNREACHABLE',
      'Unable to reach operations-api (/api/v1). Verify the backend service is running.',
      undefined,
      true,
    );
  }

  const contentType = response.headers.get('content-type') || '';
  const isJson = contentType.includes('application/json');
  let payload: unknown = null;

  if (isJson) {
    try {
      payload = await response.json();
    } catch {
      payload = null;
    }
  } else if (!response.ok) {
    const text = await response.text().catch(() => '');
    payload = text ? { detail: text } : null;
  }

  if (!response.ok) {
    const env = (payload ?? {}) as {
      error?: { code?: string; message?: string; request_id?: string; retryable?: boolean };
      detail?: string | { code?: string; message?: string };
    };
    const code =
      env.error?.code ||
      (typeof env.detail === 'object' && env.detail?.code) ||
      (response.status === 401
        ? 'UNAUTHORIZED'
        : response.status === 403
          ? 'FORBIDDEN'
          : response.status === 409
            ? 'CONFLICT'
            : response.status === 404
              ? 'NOT_FOUND'
              : `HTTP_${response.status}`);
    const message =
      env.error?.message ||
      (typeof env.detail === 'string' ? env.detail : env.detail?.message) ||
      `Request failed with status ${response.status}`;

    if (response.status === 401 && !options.suppressAuthRedirect) {
      clearSessionTokens();
      unauthorizedListeners.forEach((fn) => fn());
    }

    throw new ApiError(
      response.status,
      code,
      message,
      env.error?.request_id,
      Boolean(env.error?.retryable),
    );
  }

  return payload as T;
}

function unwrapItems<T>(data: PaginatedResponse<T> | T[] | null | undefined): T[] {
  if (!data) return [];
  if (Array.isArray(data)) return data;
  if (Array.isArray(data.items)) return data.items;
  return [];
}

export const api = {
  // Health
  healthReady: (signal?: AbortSignal) =>
    request<{ status?: string; db?: string; automation_paused?: boolean }>('/health/ready', {
      signal,
      suppressAuthRedirect: true,
    }),

  // Authentication & Actor
  login: async (username: string, password: string): Promise<LoginResponse> => {
    const data = await request<LoginResponse>('/api/v1/auth/login', {
      method: 'POST',
      body: { username, password },
      suppressAuthRedirect: true,
    });
    if (data.access_token || data.csrf_token) {
      setSessionTokens(data.access_token, data.csrf_token);
    }
    return data;
  },

  logout: async (): Promise<void> => {
    try {
      await request('/api/v1/auth/logout', { method: 'POST', suppressAuthRedirect: true });
    } finally {
      clearSessionTokens();
    }
  },

  me: (signal?: AbortSignal) =>
    request<AuthUser & { automation_paused?: boolean }>('/api/v1/me', {
      signal,
      suppressAuthRedirect: true,
    }),

  // Apps, Services, Topology & Allowlisted Telemetry
  getApps: async (signal?: AbortSignal): Promise<MonitoredAppRecord[]> => {
    const res = await request<PaginatedResponse<MonitoredAppRecord> | MonitoredAppRecord[]>('/api/v1/apps', { signal });
    return unwrapItems(res);
  },

  getServices: async (signal?: AbortSignal): Promise<ServiceRecord[]> => {
    const res = await request<PaginatedResponse<ServiceRecord> | ServiceRecord[]>('/api/v1/services', {
      signal,
    });
    return unwrapItems(res);
  },

  getTopology: (appId = 'seat-reservation', signal?: AbortSignal) =>
    request<TopologyResponse>(`/api/v1/topology?app_id=${encodeURIComponent(appId)}`, { signal }),

  getTelemetryMetrics: (
    params: TelemetryWindow & { service: string; metric: string },
    signal?: AbortSignal,
  ) =>
    request<TelemetryMetricsResponse>(
      `/api/v1/telemetry/metrics?${telemetryQuery(params, { service: params.service, metric: params.metric })}`,
      { signal },
    ),

  getTelemetryResources: (
    appId?: string,
    windowOrSignal?: TelemetryWindow | AbortSignal,
    maybeSignal?: AbortSignal,
  ) => {
    const isSignal = windowOrSignal && typeof (windowOrSignal as AbortSignal).aborted === 'boolean';
    const windowArg = isSignal ? undefined : (windowOrSignal as TelemetryWindow | undefined);
    const signal = isSignal ? (windowOrSignal as AbortSignal) : maybeSignal;
    const qs = new URLSearchParams();
    if (appId && appId !== 'ALL') qs.set('app_id', appId);
    if (windowArg?.window_minutes) qs.set('window_minutes', String(windowArg.window_minutes));
    if (windowArg?.start_utc && windowArg?.end_utc) {
      qs.set('start_utc', windowArg.start_utc);
      qs.set('end_utc', windowArg.end_utc);
    }
    const queryStr = qs.toString();
    return request<TelemetryResourcesResponse>(
      queryStr ? `/api/v1/telemetry/resources?${queryStr}` : '/api/v1/telemetry/resources',
      { signal },
    );
  },

  getTelemetryAiHost: (signal?: AbortSignal) =>
    request<AiHostTelemetryResponse>('/api/v1/telemetry/ai-host', { signal }),

  getTelemetryLogs: (
    params: TelemetryWindow & { service: string; level?: string; limit?: number },
    signal?: AbortSignal,
  ) =>
    request<TelemetryLogsResponse>(
      `/api/v1/telemetry/logs?${telemetryQuery(params, {
        service: params.service, level: params.level ?? 'ALL', limit: String(params.limit ?? 100),
      })}`,
      { signal },
    ),

  getTelemetryTraces: (
    params: TelemetryWindow & { service: string; min_duration_ms?: number; limit?: number },
    signal?: AbortSignal,
  ) =>
    request<TelemetryTracesResponse>(
      `/api/v1/telemetry/traces?${telemetryQuery(params, {
        service: params.service, min_duration_ms: String(params.min_duration_ms ?? 0), limit: String(params.limit ?? 25),
      })}`,
      { signal },
    ),

  // Incidents
  getIncidents: async (
    params: {
      status?: string;
      filter?: string;
      severity?: string;
      incident_type?: string;
      type?: string;
      app_id?: string;
      limit?: number;
      cursor?: string;
    } = {},
    signal?: AbortSignal,
  ): Promise<PaginatedResponse<IncidentRecord>> => {
    const qs = new URLSearchParams();
    if (params.status && params.status !== 'ALL') qs.set('status', params.status);
    if (params.filter && params.filter !== 'all') qs.set('filter', params.filter);
    if (params.severity && params.severity !== 'ALL') qs.set('severity', params.severity);
    const incidentType = params.incident_type ?? params.type;
    if (incidentType && incidentType !== 'ALL') qs.set('incident_type', incidentType);
    if (params.app_id && params.app_id !== 'ALL') qs.set('app_id', params.app_id);
    qs.set('limit', String(params.limit ?? 50));
    if (params.cursor) qs.set('cursor', params.cursor);
    const res = await request<PaginatedResponse<IncidentRecord> | IncidentRecord[]>(
      `/api/v1/incidents?${qs.toString()}`,
      { signal },
    );
    if (Array.isArray(res)) {
      return { items: res, next_cursor: null, summary: null };
    }
    return {
      items: res?.items ?? [],
      next_cursor: res?.next_cursor ?? null,
      total: res?.total,
      summary: res?.summary ?? null,
    };
  },

  getIncidentTimeline: (incidentId: string, signal?: AbortSignal) =>
    request<IncidentTimelineResponse>(`/api/v1/incidents/${encodeURIComponent(incidentId)}/timeline`, { signal }),

  transitionIncident: (
    incidentId: string,
    payload: { event: string; expected_state_version: number; closure_reason?: string },
  ) =>
    request<{ incident_id: string; previous_state: string; v2_state: string; state_version: number }>(
      `/api/v1/incidents/${encodeURIComponent(incidentId)}/transition`,
      { method: 'POST', body: payload },
    ),

  getIncidentDetail: async (incidentId: string, signal?: AbortSignal): Promise<IncidentDetailResponse> => {
    const raw = await request<IncidentDetailResponse | (IncidentRecord & Partial<IncidentDetailResponse>)>(
      `/api/v1/incidents/${encodeURIComponent(incidentId)}`,
      { signal },
    );
    if ('incident' in raw && raw.incident) {
      return raw as IncidentDetailResponse;
    }
    return {
      incident: raw as IncidentRecord,
      latest_analysis: (raw as Partial<IncidentDetailResponse>).latest_analysis ?? null,
      actions: (raw as Partial<IncidentDetailResponse>).actions ?? [],
      recommendations: (raw as Partial<IncidentDetailResponse>).recommendations ?? [],
      timeline: (raw as Partial<IncidentDetailResponse>).timeline ?? [],
    };
  },

  acknowledgeIncident: (incidentId: string, expectedStateVersion: number) =>
    request<IncidentRecord>(`/api/v1/incidents/${encodeURIComponent(incidentId)}/ack`, {
      method: 'POST',
      body: { expected_state_version: expectedStateVersion },
    }),

  reviewIncident: (
    incidentId: string,
    payload: { disposition: 'RESOLVED_MANUAL' | 'ESCALATED_REVIEWED' | 'CLOSED'; notes: string; expected_state_version: number },
  ) =>
    request<IncidentRecord>(`/api/v1/incidents/${encodeURIComponent(incidentId)}/review`, {
      method: 'POST',
      body: payload,
    }),

  triggerAnalysis: (
    incidentId: string,
    idempotencyKey?: string,
    options?: { refresh_proposal?: boolean },
  ) =>
    request<AnalysisJobRecord>(`/api/v1/incidents/${encodeURIComponent(incidentId)}/analyses`, {
      method: 'POST',
      body: { refresh_proposal: Boolean(options?.refresh_proposal) },
      idempotencyKey: idempotencyKey ?? generateIdempotencyKey('reanalyze'),
    }),

  askIncident: (incidentId: string, payload: AskIncidentRequest, signal?: AbortSignal) =>
    request<AskIncidentResponse>(`/api/v1/incidents/${encodeURIComponent(incidentId)}/ask`, {
      method: 'POST',
      body: payload,
      signal,
    }),

  getJob: (jobId: string, signal?: AbortSignal) =>
    request<AnalysisJobRecord>(`/api/v1/jobs/${encodeURIComponent(jobId)}`, { signal }),

  getAnalysis: (analysisId: string, signal?: AbortSignal) =>
    request<AnalysisDetail>(`/api/v1/analyses/${encodeURIComponent(analysisId)}`, { signal }),

  getAnalysisBundle: (analysisId: string, signal?: AbortSignal) =>
    request<ContextBundleSnapshot>(`/api/v1/analyses/${encodeURIComponent(analysisId)}/bundle`, { signal }),

  // Remediation Actions & Approvals
  getAllActions: async (limit = 50, signal?: AbortSignal): Promise<RemediationActionRecord[]> => {
    const res = await request<PaginatedResponse<RemediationActionRecord> | RemediationActionRecord[]>(
      `/api/v1/actions?limit=${limit}`,
      { signal },
    );
    return unwrapItems(res);
  },

  getIncidentActions: async (incidentId: string, signal?: AbortSignal): Promise<RemediationActionRecord[]> => {
    const res = await request<PaginatedResponse<RemediationActionRecord> | RemediationActionRecord[]>(
      `/api/v1/incidents/${encodeURIComponent(incidentId)}/actions`,
      { signal },
    );
    return unwrapItems(res);
  },

  submitActionApproval: (
    actionId: string,
    payload: {
      decision: 'APPROVE' | 'REJECT';
      action_digest: string;
      expected_resource_version: string;
      expected_analysis_id?: string;
      expected_updated_at_utc?: string;
      reason: string;
    },
    idempotencyKey?: string,
  ) =>
    request<RemediationActionRecord>(`/api/v1/actions/${encodeURIComponent(actionId)}/approval`, {
      method: 'POST',
      body: payload,
      idempotencyKey: idempotencyKey ?? generateIdempotencyKey('appr'),
    }),

  // Global Controls & Policies
  getAutomationStatus: (signal?: AbortSignal) =>
    request<{ automation_paused: boolean; pause_reason?: string | null; updated_at_utc?: string }>(
      '/api/v1/automation/status',
      { signal },
    ),

  getPolicy: (appId: string, signal?: AbortSignal) =>
    request<PolicyDetailResponse>(`/api/v1/policies/${encodeURIComponent(appId)}`, { signal }),

  pauseAutomation: (reason: string) =>
    request<{ automation_paused: boolean; updated_at_utc?: string }>('/api/v1/automation/pause', {
      method: 'POST',
      body: { reason },
    }),

  resumeAutomation: (reason: string) =>
    request<{ automation_paused: boolean; updated_at_utc?: string }>('/api/v1/automation/resume', {
      method: 'POST',
      body: { reason },
    }),

  updatePolicy: (appId: string, payload: PolicyUpdatePayload) =>
    request<Record<string, unknown>>(`/api/v1/policies/${encodeURIComponent(appId)}`, {
      method: 'PUT',
      body: payload,
    }),

  registerApp: (payload: {
    app_id: string;
    display_name: string;
    cluster_name: string;
    namespace: string;
    adapter_version: string;
  }) =>
    request<Record<string, unknown>>('/api/v1/apps', {
      method: 'POST',
      body: payload,
    }),

  // Intelligence, Knowledge Base, Evaluation & Audit
  getModels: async (signal?: AbortSignal): Promise<ModelVersionRecord[]> => {
    const res = await request<PaginatedResponse<ModelVersionRecord> | ModelVersionRecord[]>('/api/v1/models', {
      signal,
    });
    return unwrapItems(res);
  },

  getModelRegistry: async (signal?: AbortSignal): Promise<ModelRegistryResponse> => {
    const res = await request<ModelRegistryResponse | ModelVersionRecord[]>('/api/v1/models', { signal });
    if (Array.isArray(res)) {
      return { items: res };
    }
    return { ...res, items: res?.items ?? [] };
  },

  getKnowledgeDocuments: async (signal?: AbortSignal): Promise<KnowledgeDocumentRecord[]> => {
    const res = await request<PaginatedResponse<KnowledgeDocumentRecord> | KnowledgeDocumentRecord[]>(
      '/api/v1/knowledge/documents?limit=100',
      { signal },
    );
    return unwrapItems(res);
  },

  getKnowledgeDocument: (docId: string, signal?: AbortSignal) =>
    request<KnowledgeDocumentRecord>(`/api/v1/knowledge/documents/${encodeURIComponent(docId)}`, { signal }),

  ingestKnowledgeDocument: (payload: {
    doc_id: string;
    doc_type: KnowledgeDocumentRecord['doc_type'];
    title: string;
    version: string;
    status: KnowledgeDocumentRecord['status'];
    trust_level: KnowledgeDocumentRecord['trust_level'];
    applicable_mechanisms: string[];
    applicable_components: string[];
    content_markdown: string;
  }) =>
    request<KnowledgeDocumentRecord>('/api/v1/knowledge/documents', {
      method: 'POST',
      body: payload,
    }),

  getEvaluationReport: (trialSet: string, signal?: AbortSignal) =>
    request<EvaluationReport>(`/api/v1/reports/${encodeURIComponent(trialSet)}`, { signal }),

  getAuditEvents: async (limit = 50, signal?: AbortSignal): Promise<AuditEventRecord[]> => {
    const res = await request<PaginatedResponse<AuditEventRecord> | AuditEventRecord[]>(
      `/api/v1/audit-events?limit=${limit}`,
      { signal },
    );
    return unwrapItems(res);
  },

  // W4-W13 Generalized Platform Endpoints
  getPlatformOverview: (signal?: AbortSignal) =>
    request<{
      applications_count: number;
      open_incidents_count: number;
      pending_recommendations_count: number;
      outbox_pending_count: number;
      operational_remediation_default: string;
      telemetry_sources: Array<Record<string, unknown>>;
      platform_components: Array<Record<string, unknown>>;
      policy_controls: Array<Record<string, unknown>>;
    }>('/api/v1/platform/overview', { signal }),

  getPlatformComponents: (signal?: AbortSignal) =>
    request<{
      components: Array<Record<string, unknown>>;
      durable_jobs: Array<Record<string, unknown>>;
      analysis_jobs: Array<Record<string, unknown>>;
    }>('/api/v1/platform/components', { signal }),

  getApplications: (signal?: AbortSignal) =>
    request<{ applications: Array<Record<string, unknown>> }>('/api/v1/applications', { signal }),

  createApplication: (
    payload: {
      application_id: string;
      display_name: string;
      owner: string;
      cluster_id?: string;
      namespace: string;
      adapter_type?: string;
      criticality?: 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';
      services?: Array<{ logical_name: string; component_type: string }>;
    },
    idempotencyKey?: string,
  ) =>
    request<Record<string, unknown>>('/api/v1/applications', {
      method: 'POST',
      body: payload,
      idempotencyKey: idempotencyKey ?? generateIdempotencyKey('app'),
    }),

  getApplicationDetail: (applicationId: string, signal?: AbortSignal) =>
    request<{
      application: Record<string, unknown>;
      services: Array<Record<string, unknown>>;
      sli_definitions: Array<Record<string, unknown>>;
      recent_incidents: Array<Record<string, unknown>>;
      topology_edges: Array<Record<string, unknown>>;
    }>(`/api/v1/applications/${encodeURIComponent(applicationId)}`, { signal }),

  createGeneralizedIncident: (
    payload: {
      app_id: string;
      operation: string;
      trigger_symptom: string;
      severity: 'INFO' | 'MEDIUM' | 'HIGH' | 'CRITICAL';
      signals_by_entity: Record<string, Record<string, number>>;
      dependency_edges?: string[][];
    },
    idempotencyKey?: string,
  ) =>
    request<Record<string, unknown>>('/api/v1/incidents', {
      method: 'POST',
      body: payload,
      idempotencyKey: idempotencyKey ?? generateIdempotencyKey('inc'),
    }),

  getRecommendations: (signal?: AbortSignal) =>
    request<{
      recommendations: Array<Record<string, unknown>>;
      approvals: Array<Record<string, unknown>>;
    }>('/api/v1/recommendations', { signal }),

  createRecommendation: (payload: {
    incident_id: string;
    action_id: string;
    target_entity_name: string;
    proposed_diff: Record<string, unknown>;
    risks?: string;
  }) =>
    request<Record<string, unknown>>('/api/v1/recommendations', {
      method: 'POST',
      body: payload,
    }),

  decideRecommendation: (
    recId: string,
    payload: {
      decision: 'APPROVE' | 'REJECT' | 'REVOKE';
      expected_version: number;
      proposed_diff_sha256: string;
      reason: string;
    },
  ) =>
    request<Record<string, unknown>>(`/api/v1/recommendations/${encodeURIComponent(recId)}/decide`, {
      method: 'POST',
      body: payload,
    }),

  evaluateRecoveryV2: (payload: {
    incident_id: string;
    action_id?: string;
  }) =>
    request<Record<string, unknown>>('/api/v1/verifications/evaluate-v2', {
      method: 'POST',
      body: payload,
    }),

  getNotifications: (signal?: AbortSignal) =>
    request<{
      channels: Array<Record<string, unknown>>;
      deliveries: Array<Record<string, unknown>>;
    }>('/api/v1/notifications/channels', { signal }),

  getNotificationsInbox: (signal?: AbortSignal) =>
    request<NotificationInboxResponse>('/api/v1/notifications/inbox', { signal }),

  createNotificationChannel: (payload: {
    channel_id: string;
    tenant_id?: string;
    channel_type: 'WEBHOOK' | 'EMAIL_LOCAL' | 'SLACK_WEBHOOK';
    target_ref: string;
    enabled: boolean;
  }) =>
    request<Record<string, unknown>>('/api/v1/notifications/channels', {
      method: 'POST',
      body: payload,
    }),

  recordIncidentIntervention: (
    incidentId: string,
    payload: {
      intervention_type: 'MANUAL_INTERVENTION' | 'OPERATOR_RESTORE' | 'NATIVE_K8S_SCALING' | 'FAULT_EXPIRED_CLEANUP';
      summary: string;
      action_id?: string;
      recommendation_id?: string;
      queue_verification?: boolean;
    },
  ) =>
    request<Record<string, unknown>>(`/api/v1/incidents/${encodeURIComponent(incidentId)}/interventions`, {
      method: 'POST',
      body: payload,
    }),

  dispatchPendingNotifications: () =>
    request<Record<string, unknown>>('/api/v1/notifications/dispatch-pending', {
      method: 'POST',
    }),

  getCapabilitiesAndBenchmarks: (signal?: AbortSignal) =>
    request<Record<string, unknown>>('/api/v1/registries/capabilities', { signal }),

  getRecoveryAttributions: async (limit = 50, signal?: AbortSignal) => {
    const res = await request<{ attributions?: import('../types/api').RecoveryAttributionRecord[] }>(
      `/api/v1/recovery-attributions?limit=${limit}`,
      { signal },
    );
    return res.attributions ?? [];
  },

  getGovernanceUsers: (signal?: AbortSignal) =>
    request<{ users: Array<{ user_id: string; username: string; role: string; is_active: boolean; created_at_utc?: string }> }>(
      '/api/v1/governance/users',
      { signal },
    ),

  updateGovernanceUser: (
    userId: string,
    payload: { role?: 'VIEWER' | 'OPERATOR' | 'ADMIN'; is_active?: boolean },
  ) =>
    request<{ user: { user_id: string; username: string; role: string; is_active: boolean; created_at_utc?: string } }>(
      `/api/v1/governance/users/${encodeURIComponent(userId)}`,
      { method: 'PATCH', body: payload },
    ),

  getSafetyStatus: (signal?: AbortSignal) =>
    request<{
      operational_dispatch: string;
      policy_generations: Array<Record<string, unknown>>;
      active_target_locks: Array<Record<string, unknown>>;
    }>('/api/v1/safety/status', { signal }),

  setSafetyKillSwitch: (payload: {
    scope_type: 'GLOBAL' | 'APPLICATION';
    scope_id: string;
    kill_switch: boolean;
    reason: string;
  }) =>
    request<Record<string, unknown>>('/api/v1/safety/kill-switch', {
      method: 'POST',
      body: payload,
    }),
};
