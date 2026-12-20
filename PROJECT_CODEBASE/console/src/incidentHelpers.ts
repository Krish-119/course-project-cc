import { useCallback, useEffect, useRef, useState } from 'react';
import { api } from './services/api';
import { formatIstTime } from './components/ui';
import { incidentTitle, statusLabel } from './presentation';
import type {
  IncidentRecord,
  IncidentSummaryCounts,
  MonitoredAppRecord,
  RecoveryAttributionRecord,
} from './types/api';

export const NEW_DETECTION_WINDOW_MINUTES = 15;
const DETECTION_WINDOW_MS = NEW_DETECTION_WINDOW_MINUTES * 60 * 1000;

export const ACTIVE_INCIDENT_STATUSES = new Set([
  'OPEN',
  'INVESTIGATING',
  'ACTION_PENDING',
  'VERIFYING',
  'REOPENED',
  'ESCALATED',
]);

export const RESOLVED_INCIDENT_STATUSES = new Set([
  'RESOLVED_VERIFIED',
  'RESOLVED_MANUAL',
  'CLOSED',
]);

export function isVerifyingIncident(incident: IncidentRecord): boolean {
  return ACTIVE_INCIDENT_STATUSES.has(incident.status) &&
    (incident.status === 'VERIFYING' || incident.verification_in_progress === true);
}

export function needsIncidentAttention(incident: IncidentRecord): boolean {
  return ACTIVE_INCIDENT_STATUSES.has(incident.status) && !isVerifyingIncident(incident);
}

function parseDiffObj(raw: unknown): Record<string, unknown> | null {
  if (!raw) return null;
  if (typeof raw === 'string') {
    try {
      const parsed = JSON.parse(raw);
      return parsed && typeof parsed === 'object' && !Array.isArray(parsed)
        ? (parsed as Record<string, unknown>)
        : null;
    } catch {
      return null;
    }
  }
  return typeof raw === 'object' && !Array.isArray(raw) ? (raw as Record<string, unknown>) : null;
}

export function currentRecommendation(recommendations: readonly Record<string, unknown>[]) {
  return recommendations.find((item) => !['SUPERSEDED', 'EXPIRED', 'REVOKED', 'REJECTED'].includes(String(item.status ?? ''))) ?? null;
}

export function recommendationDiff(recommendation: Record<string, unknown>) {
  return parseDiffObj(recommendation.proposed_diff_json);
}

export function useIncidentTargets(appId?: string) {
  const [result, setResult] = useState<{ appId: string; services: Array<Record<string, unknown>> }>();
  useEffect(() => {
    if (!appId) return;
    const controller = new AbortController();
    void api.getApplicationDetail(appId, controller.signal).then(({ services }) => {
      if (!controller.signal.aborted) setResult({ appId, services });
    }).catch(() => {
      if (!controller.signal.aborted) setResult(undefined);
    });
    return () => controller.abort();
  }, [appId]);
  const services = result && result.appId === appId ? result.services : [];
  const names = services.flatMap((service) => typeof service.logical_name === 'string' ? [service.logical_name] : []);
  const matches = (target: unknown) => typeof target === 'string' && (
    target === appId || services.some((service) =>
      [service.logical_name, service.service_id, service.k8s_uid].includes(target))
  );
  return { names, matches };
}

export function knowledgeCitationPath(chunkId: string) {
  const match = /^(.+):v[^:]+:c\d+$/.exec(chunkId);
  return match ? `/knowledge?doc=${encodeURIComponent(match[1])}&chunk=${encodeURIComponent(chunkId)}` : null;
}

export function isDbBackedService(service?: {
  logical_name?: string;
  component_type?: string;
  uses_app_db?: boolean;
} | null): boolean {
  if (!service) return false;
  if (typeof service.uses_app_db === 'boolean') return service.uses_app_db;
  if (service.logical_name === 'order-processor') return false;
  if (service.component_type === 'database') return true;
  return ['reservation-service', 'availability-service', 'booking-gateway', 'app-postgres'].includes(
    service.logical_name ?? '',
  );
}

/**
 * Enrich incident list rows with diagnosed mechanism/service and latest verification verdict
 * in at most 2 flat batch calls (zero N+1), only when the backend list endpoint did not
 * already inline those fields.
 */
export async function enrichIncidentsBatch(
  items: IncidentRecord[],
  signal?: AbortSignal,
): Promise<IncidentRecord[]> {
  if (items.length === 0) return items;
  const needsDiagnosisEnrichment = items.some((item) => item.failure_mechanism === undefined);
  const needsVerificationEnrichment = items.some((item) => item.latest_verification_verdict === undefined);
  if (!needsDiagnosisEnrichment && !needsVerificationEnrichment) {
    return items;
  }

  const [recRes, attrList] = await Promise.all([
    needsDiagnosisEnrichment
      ? api.getRecommendations(signal).catch(() => ({ recommendations: [] as Array<Record<string, unknown>> }))
      : Promise.resolve({ recommendations: [] as Array<Record<string, unknown>> }),
    needsVerificationEnrichment
      ? api.getRecoveryAttributions(100, signal).catch(() => [] as RecoveryAttributionRecord[])
      : Promise.resolve([] as RecoveryAttributionRecord[]),
  ]);

  const recByIncident = new Map<string, Record<string, unknown>>();
  for (const rec of recRes.recommendations ?? []) {
    const incId = typeof rec.incident_id === 'string' ? rec.incident_id : '';
    if (!incId) continue;
    const prev = recByIncident.get(incId);
    const recStatus = String(rec.status ?? '');
    const isSuperseded = recStatus === 'SUPERSEDED' || recStatus === 'EXPIRED';
    if (!prev || (String(prev.status ?? '') === 'SUPERSEDED' && !isSuperseded)) {
      recByIncident.set(incId, rec);
    }
  }

  const attrByIncident = new Map<string, RecoveryAttributionRecord>();
  for (const attr of attrList) {
    if (!attr.incident_id || attrByIncident.has(attr.incident_id)) continue;
    attrByIncident.set(attr.incident_id, attr);
  }

  return items.map((inc) => {
    const rec = recByIncident.get(inc.incident_id);
    const diff = rec ? parseDiffObj(rec.proposed_diff_json) : null;
    const attr = attrByIncident.get(inc.incident_id);
    const catId = typeof diff?.catalogue_id === 'string' ? diff.catalogue_id : null;
    const targetEntity = typeof diff?.target_entity === 'string' ? diff.target_entity : null;

    return {
      ...inc,
      failure_mechanism: inc.failure_mechanism ?? catId,
      affected_service: inc.affected_service ?? targetEntity ?? undefined,
      latest_action_id: inc.latest_action_id ?? (typeof rec?.action_id === 'string' ? rec.action_id : null),
      latest_recommendation_status:
        inc.latest_recommendation_status ?? (typeof rec?.status === 'string' ? rec.status : null),
      latest_verification_verdict:
        inc.latest_verification_verdict ?? attr?.supporting_records_json?.verdict ?? null,
      latest_verification_attribution:
        inc.latest_verification_attribution ?? attr?.attribution_class ?? null,
      latest_verification_safe_to_close:
        inc.latest_verification_safe_to_close ??
        (typeof attr?.supporting_records_json?.safe_to_close === 'boolean'
          ? attr.supporting_records_json.safe_to_close
          : null),
      latest_verification_at_utc: inc.latest_verification_at_utc ?? attr?.created_at_utc ?? null,
    };
  });
}

export interface IncidentHighlight {
  isNew: boolean;
  isRepeat: boolean;
  isActiveRepeat: boolean;
  isRecent: boolean;
}

// Generalized API submissions can also advance last_impact_utc. Only the
// observer's records establish live detection provenance in the list contract.
export function latestDetection(incident: IncidentRecord): string | null {
  if (incident.operation !== 'continuous-observer' || incident.is_blind_eval) return null;
  return incident.last_impact_utc || incident.first_impact_utc || incident.created_at_utc;
}

export function getIncidentHighlight(incident: IncidentRecord, nowMs: number): IncidentHighlight {
  const age = nowMs - Date.parse(latestDetection(incident) ?? '');
  const isRecent = age >= 0 && age <= DETECTION_WINDOW_MS;
  const isRepeat = incident.breach_count > 1;
  return { isRecent, isRepeat, isNew: isRecent && !isRepeat, isActiveRepeat: isRecent && isRepeat };
}

export function relativeDetectionTime(utc: string | null, nowMs: number): string {
  const minutes = Math.floor((nowMs - Date.parse(utc ?? '')) / 60_000);
  if (!Number.isFinite(minutes) || minutes < 0) return 'Unavailable';
  if (minutes === 0) return 'Just Now';
  if (minutes < 60) return `${minutes} Minute${minutes === 1 ? '' : 's'} Ago`;
  const hours = Math.floor(minutes / 60);
  if (hours < 24) return `${hours} Hour${hours === 1 ? '' : 's'} Ago`;
  const days = Math.floor(hours / 24);
  return `${days} Day${days === 1 ? '' : 's'} Ago`;
}

export function operatorIncidentStatus(incident: IncidentRecord, nowMs: number): string {
  if (RESOLVED_INCIDENT_STATUSES.has(incident.status)) return 'Resolved';
  if (isVerifyingIncident(incident)) return 'Verifying Recovery';
  if (incident.status === 'ESCALATED') return 'Escalated';
  if (incident.status === 'ACTION_PENDING') return 'Needs review';
  if (incident.status === 'INVESTIGATING') return 'Investigating';
  const highlight = getIncidentHighlight(incident, nowMs);
  if (highlight.isActiveRepeat) return 'Detected Again';
  if (highlight.isNew) return 'Newly Detected';
  return 'Investigating';
}

export const troubleshootPath = (incidentId: string) => `/incidents/${incidentId}#troubleshooting`;

export function defaultIncidentId(items: readonly IncidentRecord[]): string {
  const isDetection = (item: IncidentRecord) => Number.isFinite(Date.parse(latestDetection(item) ?? ''));
  return (items.find((item) => ACTIVE_INCIDENT_STATUSES.has(item.status) && isDetection(item))
    ?? items.find((item) => ACTIVE_INCIDENT_STATUSES.has(item.status) && !item.is_blind_eval)
    ?? items.find(isDetection)
    ?? items.find((item) => !item.is_blind_eval))?.incident_id ?? '';
}

export function incidentOptionLabel(incident: IncidentRecord, apps: readonly MonitoredAppRecord[]): string {
  const detected = latestDetection(incident);
  return `${incidentTitle(incident, apps)} · ${statusLabel(incident.status)} · ${formatIstTime(detected ?? incident.created_at_utc)}${detected ? '' : ' (created)'}`;
}

export async function loadIncidentInbox(
  filters: Parameters<typeof api.getIncidents>[0] = {},
  signal?: AbortSignal,
) {
  const options = { ...filters, limit: 100 };
  const first = await api.getIncidents(options, signal);
  const records = new Map(first.items.map((item) => [item.incident_id, item]));
  let cursor = first.next_cursor;
  // The API orders by creation time. Read older pages for recurring episodes,
  // while bounding work per refresh and disclosing partial results.
  for (let page = 1; cursor && page < 5; page++) {
    const next = await api.getIncidents({ ...options, cursor }, signal);
    for (const item of next.items) {
      if (!records.has(item.incident_id)) records.set(item.incident_id, item);
    }
    cursor = next.next_cursor;
  }
  const sorted = [...records.values()].sort((a, b) => {
    const activeFirst = Number(ACTIVE_INCIDENT_STATUSES.has(b.status)) - Number(ACTIVE_INCIDENT_STATUSES.has(a.status));
    const stamp = (item: IncidentRecord) => Date.parse(latestDetection(item) ?? '') || 0;
    return activeFirst || stamp(b) - stamp(a) || Date.parse(b.created_at_utc) - Date.parse(a.created_at_utc)
      || a.incident_id.localeCompare(b.incident_id);
  });
  return { items: await enrichIncidentsBatch(sorted, signal), summary: first.summary, partial: Boolean(cursor) };
}

export interface IncidentCountsView {
  total: number;
  active: number;
  recentlyDetected: number;
  needsAttention: number;
  underInvestigation: number;
  awaitingAction: number;
  verifyingRecovery: number;
  resolved: number;
  totalBreaches: number;
}

export function computeIncidentCounts(
  items: readonly IncidentRecord[],
  summary?: IncidentSummaryCounts | null,
  nowMs = Date.now(),
): IncidentCountsView {
  const recentlyDetected = items.filter((item) => getIncidentHighlight(item, nowMs).isRecent).length;
  const verifying = items.filter(isVerifyingIncident).length;
  const active = items.filter((item) => ACTIVE_INCIDENT_STATUSES.has(item.status)).length;
  if (summary) {
    const verifyingFromActiveJobs = items.filter(
      (i) => i.status !== 'VERIFYING' && isVerifyingIncident(i),
    ).length;
    const verifyingRecovery = summary.verifying_recovery + verifyingFromActiveJobs;
    return {
      total: summary.total,
      active: summary.active,
      recentlyDetected,
      needsAttention: Math.max(0, summary.active - verifyingRecovery),
      underInvestigation: summary.under_investigation,
      awaitingAction: summary.awaiting_action,
      verifyingRecovery,
      resolved: summary.resolved,
      totalBreaches: summary.total_breaches,
    };
  }
  return {
    total: items.length,
    active,
    recentlyDetected,
    needsAttention: active - verifying,
    underInvestigation: items.filter((i) => i.status === 'INVESTIGATING').length,
    awaitingAction: items.filter((i) => i.status === 'ACTION_PENDING' || i.status === 'ESCALATED').length,
    verifyingRecovery: verifying,
    resolved: items.filter((i) => RESOLVED_INCIDENT_STATUSES.has(i.status)).length,
    totalBreaches: items.reduce((acc, i) => acc + Math.max(0, Number(i.breach_count ?? 0)), 0),
  };
}

/**
 * Visibility-aware non-overlapping background poller.
 * Never starts a new poll while a previous poll is in-flight, and pauses when tab is hidden.
 */
export function useVisibilityPolling(
  pollFn: (signal: AbortSignal) => Promise<void>,
  intervalMs: number,
  enabled: boolean,
): void {
  const inFlightRef = useRef(false);
  const controllerRef = useRef<AbortController | null>(null);
  const pollRef = useRef(pollFn);
  pollRef.current = pollFn;

  const runOnce = useCallback(async () => {
    if (!enabled || inFlightRef.current) return;
    if (typeof document !== 'undefined' && document.visibilityState === 'hidden') return;
    inFlightRef.current = true;
    const ctrl = new AbortController();
    controllerRef.current = ctrl;
    try {
      await pollRef.current(ctrl.signal);
    } catch {
      // Errors are handled inside pollFn; never break polling timer.
    } finally {
      if (controllerRef.current === ctrl) {
        controllerRef.current = null;
      }
      inFlightRef.current = false;
    }
  }, [enabled]);

  useEffect(() => {
    if (!enabled) return undefined;
    const timer = window.setInterval(() => {
      void runOnce();
    }, intervalMs);
    const onVisibilityChange = () => {
      if (document.visibilityState === 'hidden') {
        controllerRef.current?.abort();
      } else {
        void runOnce();
      }
    };
    document.addEventListener('visibilitychange', onVisibilityChange);
    return () => {
      window.clearInterval(timer);
      document.removeEventListener('visibilitychange', onVisibilityChange);
      controllerRef.current?.abort();
    };
  }, [enabled, intervalMs, runOnce]);
}
