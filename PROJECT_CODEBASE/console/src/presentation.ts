import type { IncidentRecord, MonitoredAppRecord } from './types/api';

// Display labels for contracts/registries/failure_catalogue_v2.json and knowledge/mechanisms.
type ApplicationName = Pick<MonitoredAppRecord, 'app_id' | 'display_name'>;

const mechanisms = new Map(Object.entries({
  'APP-01': 'Process or Container Crash', 'APP-02': 'Application Runtime Exception',
  'APP-03': 'Application Response Slowdown', 'APP-04': 'Elevated Server Error Rate', 'APP-05': 'Application Hang or Stall',
  'RES-01': 'CPU Saturation', 'RES-02': 'CPU Throttling', 'RES-03': 'Unbounded Memory Growth',
  'RES-04': 'Container Memory Limit Exceeded', 'RES-05': 'Node Resource Pressure and Eviction',
  'STO-01': 'Storage Capacity Exhaustion', 'STO-02': 'Slow Storage I/O', 'STO-03': 'Volume Attachment or Mount Failure',
  'NET-01': 'Network Delay or Packet Loss', 'NET-02': 'Network Connectivity Failure',
  'NET-03': 'DNS lookup failure', 'NET-04': 'TLS Connection Failure',
  'K8S-01': 'Repeated Container Startup Failure', 'K8S-02': 'Container Image Retrieval Failure',
  'K8S-03': 'Health Probe Failure', 'K8S-04': 'Pod Scheduling Failure', 'K8S-05': 'Kubernetes Node Unavailable',
  'K8S-06': 'Deployment or Configuration Regression', 'K8S-07': 'Kubernetes Control Plane Failure',
  'TRF-01': 'Healthy High Load', 'TRF-02': 'Overload After Traffic Increase',
  'TRF-03': 'Processing Queue Backlog', 'TRF-04': 'Retry Amplification',
  'DEP-01': 'Direct Dependency Failure', 'DEP-02': 'Cascading Dependency Impact',
  'DB-01': 'Database Connection Pool or Server Saturation', 'DB-02': 'Database Lock Contention',
  'DB-03': 'Database Unavailable', 'EXT-01': 'External Dependency Degraded or Unavailable',
  'OBS-01': 'Missing Telemetry', 'OBS-02': 'Stale Telemetry', 'OBS-03': 'Conflicting Telemetry',
  'CON-01': 'Multiple Simultaneous Faults', 'UNK-01': 'Cause Unknown',
  'PLT-01': 'Internal AIOps Component Failure', 'PLT-02': 'Notification or Delivery Failure',
  'SEC-01': 'Authorization or Admission Denial', 'SEC-02': 'Credential or Identity Failure',
  'SEC-03': 'Unsafe or Tampered Change',
  M1_CLIENT_POOL_EXHAUSTION: 'Client Database Connection Pool Exhaustion',
  M2_RELEASE_REGRESSION: 'Application Release Regression',
  M3_TRANSIENT_RESOURCE_STALL: 'Transient Process or Resource Stall',
  M4_DB_LOCK_CONTENTION: 'Database Lock Contention',
  M5_AMBIGUOUS_DEPENDENCY_PATH: 'Unclear Dependency Failure',
}));

export const copy = {
  observer: 'Continuous Application Monitoring',
  sliBreach: 'Service health crossed an alert threshold',
  savedEvidence: 'Saved Incident Evidence',
  rankedCauses: 'Suspected causes',
  evidenceSources: 'Available Evidence Sources',
  shadowModel: 'Secondary Model Used for Comparison',
  dispatchDisabled: 'Automatic Repairs Disabled',
} as const;

const statuses = new Map(Object.entries({
  ACTION_PENDING: 'Awaiting Action', DIAGNOSED: 'Cause Identified',
  INSUFFICIENT_EVIDENCE: 'Insufficient Evidence to Diagnose',
  RESOLVED_MANUAL: 'Manually Resolved', RESOLVED_VERIFIED: 'Resolved After Independent Verification',
  VERIFIED_RECOVERY: 'Independently Verified Recovery', INCONCLUSIVE: 'Recovery Could Not Be Confirmed',
  VERIFICATION_INCONCLUSIVE: 'Verification Could Not Confirm Recovery',
  MITIGATED_TRANSIENT: 'Temporary Improvement', PROPOSED_AWAITING_APPROVAL: 'Awaiting Human Approval',
  REJECTED_BY_POLICY: 'Rejected by Safety Policy', MONITORING_DEGRADED: 'Monitoring Degraded',
  UNAVAILABLE_FALLBACK: 'Local Assistant Unavailable · Using Fallback',
  TIMEOUT_FALLBACK: 'Local Assistant Timed Out · Using Fallback',
  MANUAL_RECOVERY: 'Manual Recovery', SPONTANEOUS_RECOVERY: 'Recovery Without Recorded Intervention',
  UNKNOWN_ATTRIBUTION: 'Recovery Method Unknown', NATIVE_RECOVERY: 'Recovered by Kubernetes',
  DEGRADED_LOCAL_ONLY: 'Saved Locally Only', EVIDENCE_REPLAYABLE: 'Evidence Can Be Replayed',
  OBSERVE_ONLY: 'Monitor Only', HUMAN_APPROVAL: 'Human Approval Required',
  AUTO_POLICY: 'Policy-Controlled Automation', RECOMMEND: 'Recommend Only',
}));

export function readableIdentifier(value: string): string {
  return value.replace(/[-_]+/g, ' ').replace(/\b[a-z]/g, (letter) => letter.toUpperCase());
}

export function statusLabel(status?: string | null): string {
  return status ? statuses.get(status) ?? readableIdentifier(status.toLowerCase()) : 'Unknown';
}

export function mechanismLabel(code?: string | null): string {
  return code ? mechanisms.get(code) ?? code : 'Cause unavailable';
}

export function applicationLabel(id?: string | null, apps: readonly ApplicationName[] = []): string {
  return id ? apps.find((app) => app.app_id === id)?.display_name || readableIdentifier(id) : 'Application unavailable';
}

export function observedSymptomLabel(incident: IncidentRecord): string {
  const raw = incident.trigger_symptom?.trim();
  if (!raw) {
    return incident.incident_type === 'MONITORING_DEGRADED'
      ? 'Application Monitoring Degraded'
      : incident.operation && incident.operation !== 'continuous-observer'
        ? incident.operation
        : copy.sliBreach;
  }
  if (/^(?:continuous )?sli breach/i.test(raw) || /^sli degraded$/i.test(raw)) {
    const readings = [...raw.matchAll(/\b(p95|5xx|cpu throttled|queue depth) (\d+)(?:ms|%)?/gi)];
    if (readings.length) {
      return readings.map(([, signal, value]) => ({
        p95: `95th-percentile response time reached ${value} ms`,
        '5xx': `${value}% of requests returned server errors`,
        'cpu throttled': `CPU was throttled in ${value}% of measured periods`,
        'queue depth': `${value} items were waiting in the queue`,
      }[signal.toLowerCase()])).join(' · ');
    }
    if (incident.p95_latency_ms != null && incident.p95_latency_ms > 500) return 'Application Response Slowdown';
    if (incident.success_rate != null && incident.success_rate < 0.99) return 'Low Request Success Rate';
    return incident.affected_service && incident.affected_service !== 'unknown'
      ? `${copy.sliBreach} on ${readableIdentifier(incident.affected_service)}`
      : copy.sliBreach;
  }
  return raw;
}

export function incidentTitle(incident: IncidentRecord, apps: readonly ApplicationName[] = []): string {
  const appName = applicationLabel(incident.app_id, apps);
  const mech = incident.failure_mechanism?.trim();
  const decision = incident.latest_decision?.trim().toUpperCase();
  const v2State = incident.v2_state?.trim().toUpperCase();
  if (
    mech &&
    decision !== 'INSUFFICIENT_EVIDENCE' &&
    v2State !== 'CAUSE_UNKNOWN' &&
    mech !== 'UNK-01' &&
    mech !== 'M5_AMBIGUOUS_DEPENDENCY_PATH'
  ) {
    return `Suspected ${mechanismLabel(mech)} — ${appName}`;
  }
  if (
    decision === 'INSUFFICIENT_EVIDENCE' ||
    v2State === 'CAUSE_UNKNOWN' ||
    mech === 'UNK-01' ||
    mech === 'M5_AMBIGUOUS_DEPENDENCY_PATH'
  ) {
    return `${observedSymptomLabel(incident)} (Diagnosis Inconclusive) — ${appName}`;
  }
  if (incident.incident_type === 'MONITORING_DEGRADED') {
    return `Application Monitoring Degraded (Diagnosis Pending) — ${appName}`;
  }
  return `${observedSymptomLabel(incident)} (Diagnosis Pending) — ${appName}`;
}

export function incidentNextStep(status: IncidentRecord['status']): string {
  return {
    OPEN: 'Review the detected problem and its evidence.',
    INVESTIGATING: 'Review the most recent analysis and evidence sources.',
    ACTION_PENDING: 'Review the proposed action, policy checks, and any required approval.',
    VERIFYING: 'Check the independent recovery result when it becomes available.',
    ESCALATED: 'Review the evidence and coordinate a manual response.',
    REOPENED: 'Review fresh evidence to understand why the problem returned.',
    RESOLVED_MANUAL: 'Review the recorded intervention and any available verification.',
    RESOLVED_VERIFIED: 'Review the independent verification receipt.',
    CLOSED: 'Review the incident history for the recorded outcome.',
  }[status] ?? 'Review the incident history for details.';
}

// A6 action names and default authority come from contracts/registries/action_registry_v2.json.
const actions = new Map<string, [string, string]>(Object.entries({
  'A6-NAT-001': ['Observe Kubernetes container restarts', 'Kubernetes observation'],
  'A6-NAT-002': ['Observe pod rescheduling after node failure', 'Kubernetes observation'],
  'A6-NAT-003': ['Observe automatic replica scaling', 'Kubernetes observation'],
  'A6-ACT-001': ['Restore a known-good deployment or image', 'Human approval required'],
  'A6-ACT-002': ['Restart the replicated workload', 'Human approval required'],
  'A6-ACT-003': ['Restore approved application configuration', 'Human approval required'],
  'A6-ACT-004': ['Adjust container CPU or memory settings', 'Human approval required'],
  'A6-ACT-005': ['Limit traffic to a registered route', 'Human approval required'],
  'A6-ACT-006': ['Reduce excessive retries', 'Human approval required'],
  'A6-ACT-007': ['Tune queue concurrency or backpressure', 'Human approval required'],
  'A6-ACT-008': ['Switch to an approved dependency backup', 'Human approval required'],
  'A6-ACT-009': ['Adjust the database connection pool', 'Human approval required'],
  'A6-ACT-010': ['Increase requested storage', 'Human approval required'],
  'A6-ACT-011': ['Escalate disk cleanup to the workload owner', 'Manual escalation'],
  'A6-ACT-012': ['Restore approved TLS settings', 'Human approval required'],
  'A6-ACT-013': ['Restore a known-good health probe', 'Human approval required'],
  'A6-ACT-014': ['Restore service routing settings', 'Human approval required'],
  'A6-ACT-015': ['Repair notification routing', 'Human approval required'],
  'A6-ACT-016': ['Restart a registered platform component', 'Human approval required'],
  'A6-ACT-017': ['Isolate the suspect node and relocate eligible pods', 'Human approval required'],
  'A6-ACT-018': ['Restore an approved network policy', 'Human approval required'],
  'A6-ACT-019': ['Escalate to the external provider', 'Manual escalation'],
  'A6-ACT-020': ['Compensate for a previous platform action', 'Human approval required'],
}));

export function actionLabel(id?: string | null): string {
  return id ? actions.get(id)?.[0] ?? (id.startsWith('A6-') ? id : statusLabel(id)) : 'Action unavailable';
}

export function actionAuthority(id: string): string {
  return actions.get(id)?.[1] ?? 'Approval requirement unavailable';
}
