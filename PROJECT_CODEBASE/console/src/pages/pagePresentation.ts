import { mechanismLabel, readableIdentifier, statusLabel } from '../presentation';
import type { ServiceRecord } from '../types/api';

export type TelemetryDataState = 'AVAILABLE' | 'ZERO' | 'MISSING' | 'STALE' | 'UNAVAILABLE';

export const ROLE_DESCRIPTIONS: Array<{
  role: 'VIEWER' | 'OPERATOR' | 'ADMIN';
  title: string;
  summary: string;
  allowed: string;
  restricted: string;
}> = [
  {
    role: 'VIEWER',
    title: 'Viewer (Reviewer / Read-only)',
    summary: 'Inspect live health, incidents, saved evidence, AI hypotheses, verification receipts, and scorecards.',
    allowed: 'Read-only access to dashboards, telemetry explorers, models, and evaluation reports.',
    restricted: 'Cannot acknowledge incidents, run analyses, approve actions, or change policies.',
  },
  {
    role: 'OPERATOR',
    title: 'Operator (On-call Responder)',
    summary: 'Triage active incidents, trigger re-analysis, review recoveries, and pause automation in an emergency.',
    allowed: 'All Viewer rights plus incident acknowledgment, manual review, analysis triggers, and emergency pause.',
    restricted: 'Cannot register applications, edit automation policies, manage users, or resume paused automation.',
  },
  {
    role: 'ADMIN',
    title: 'Administrator (Platform Governance)',
    summary: 'Configure monitored applications, automation policies, RBAC users, knowledge documents, and kill switches.',
    allowed: 'All Operator rights plus policy updates, user management, knowledge ingestion, and resuming automation.',
    restricted: 'Cannot bypass Kubernetes admission policies or edit immutable audit logs and evidence snapshots.',
  },
];

export const POLICY_MODE_DETAILS: Record<string, { label: string; description: string }> = {
  OBSERVE_ONLY: {
    label: 'Monitor Only (OBSERVE_ONLY)',
    description: 'Detects incidents and ranks causes without proposing or executing cluster changes.',
  },
  RECOMMEND: {
    label: 'Recommend Only (RECOMMEND)',
    description: 'Generates typed remediation proposals for human review without execution.',
  },
  HUMAN_APPROVAL: {
    label: 'Human Approval Required (HUMAN_APPROVAL)',
    description: 'Proposals require explicit Operator or Admin approval with diff-digest verification before dispatch.',
  },
  AUTO_POLICY: {
    label: 'Policy-Controlled Automation (AUTO_POLICY)',
    description: 'Allows pre-approved low-risk mechanisms when safety gates pass and operational dispatch is enabled.',
  },
};

export function policyModeLabel(mode?: string | null): string {
  if (!mode) return 'Not configured';
  return POLICY_MODE_DETAILS[mode]?.label ?? statusLabel(mode);
}

export function serviceObservationStatus(svc: Pick<ServiceRecord, 'is_stale' | 'status' | 'health_status' | 'last_seen_utc' | 'replicas_ready' | 'replicas_desired'>): {
  code: string;
  label: string;
  toneKey: string;
  isUnobserved: boolean;
  isStale: boolean;
} {
  const rawHealth = (svc.health_status ?? svc.status ?? '').toUpperCase();
  const obsMissing = !svc.last_seen_utc || rawHealth === 'UNKNOWN';
  if (obsMissing) {
    return {
      code: 'UNKNOWN',
      label: 'Not yet observed',
      toneKey: 'UNKNOWN',
      isUnobserved: true,
      isStale: false,
    };
  }
  const staleByAge = Date.now() - Date.parse(svc.last_seen_utc) > 60_000;
  if (svc.is_stale || rawHealth === 'STALE' || rawHealth === 'STALE_TELEMETRY' || staleByAge) {
    return {
      code: 'STALE_TELEMETRY',
      label: 'Telemetry stale (>60s)',
      toneKey: 'STALE_TELEMETRY',
      isUnobserved: false,
      isStale: true,
    };
  }
  if (rawHealth === 'DEGRADED' || svc.replicas_ready < svc.replicas_desired || svc.replicas_ready === 0) {
    return {
      code: 'DEGRADED',
      label: 'Degraded',
      toneKey: 'DEGRADED',
      isUnobserved: false,
      isStale: false,
    };
  }
  if (rawHealth === 'WATCH') {
    return {
      code: 'WATCH',
      label: 'Watch (early warning)',
      toneKey: 'WATCH',
      isUnobserved: false,
      isStale: false,
    };
  }
  return {
    code: 'HEALTHY',
    label: 'Healthy',
    toneKey: 'HEALTHY',
    isUnobserved: false,
    isStale: false,
  };
}

export function formatMetricNumber(val: number | null | undefined, unit: string): string {
  if (val === null || val === undefined || !Number.isFinite(val)) return '— (Missing)';
  if (unit === 'ms') return `${Math.round(val).toLocaleString()} ms`;
  if (unit === 'req / s') return `${val.toFixed(2)} req/s`;
  if (unit === '%') return `${val.toFixed(2)}%`;
  if (unit === 'cores') return `${val.toFixed(3)} cores`;
  if (unit === 'MiB') return `${val.toFixed(1)} MiB`;
  return Number.isInteger(val) ? String(val) : val.toFixed(2);
}

export function formatCountOrMissing(val: number | null | undefined, suffix = ''): string {
  if (val === null || val === undefined || Number.isNaN(val)) return '— (Not reported)';
  return `${val.toLocaleString()}${suffix}`;
}

export function formatPercentMetric(val: number | null | undefined, digits = 1): string {
  if (val === null || val === undefined || Number.isNaN(val)) return '— (Not measured)';
  const pct = val <= 1 ? val * 100 : val;
  return `${pct.toFixed(digits)}%`;
}

export function formatDecimalMetric(val: number | null | undefined, digits = 3): string {
  if (val === null || val === undefined || Number.isNaN(val)) return '— (Not measured)';
  return val.toFixed(digits);
}

export function readableSpanOperation(operation?: string | null): string {
  const op = (operation ?? '').trim();
  if (!op) return 'Unnamed operation';
  const low = op.toLowerCase();
  if (low.includes('db.pool.acquire') || low.includes('pool.acquire')) {
    return 'Database connection pool wait';
  }
  if (low.includes('db.sql.execute') || low.includes('sql.execute')) {
    return 'Database query execution';
  }
  return op;
}

const AUDIT_ACTION_LABELS: Record<string, string> = {
  LOGIN_SUCCESS: 'User signed in',
  LOGIN_FAILED: 'Failed sign-in attempt',
  LOGOUT: 'User signed out',
  INCIDENT_ACK: 'Incident acknowledged',
  INCIDENT_REVIEW: 'Incident manually reviewed',
  ANALYSIS_TRIGGER: 'Root cause analysis queued',
  ACTION_APPROVAL: 'Remediation approval decision recorded',
  POLICY_UPDATE: 'Automation policy updated',
  AUTOMATION_PAUSE: 'Global emergency pause activated',
  AUTOMATION_RESUME: 'Global automation resumed',
  APP_REGISTER: 'Application registered',
  APPLICATION_ONBOARDED: 'Application onboarded',
  KNOWLEDGE_INGEST: 'Knowledge document indexed',
  USER_UPDATED: 'User role or status updated',
  KILL_SWITCH_UPDATED: 'Scoped kill switch updated',
};

export function auditActionLabel(action?: string | null): string {
  if (!action) return 'Unknown event';
  return AUDIT_ACTION_LABELS[action] ?? readableIdentifier(action.toLowerCase());
}

export function mechanismSummaryList(codes: string[]): Array<{ code: string; label: string }> {
  return codes.map((code) => ({ code, label: mechanismLabel(code) }));
}

export function describeApplicationMetadata(app: Record<string, unknown>, servicesCount?: number): string {
  const adapter = String(app.adapter_type ?? 'kubernetes-service');
  const ns = String(app.namespace ?? 'default');
  const crit = app.criticality ? `${String(app.criticality).toLowerCase()} criticality` : 'standard criticality';
  const svcText = typeof servicesCount === 'number' ? ` monitoring ${servicesCount} discovered service(s)` : '';
  return `Workload using the ${readableIdentifier(adapter).toLowerCase()} adapter in namespace ${ns} (${crit})${svcText}.`;
}
