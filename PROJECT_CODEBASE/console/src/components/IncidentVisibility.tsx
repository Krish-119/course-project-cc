import { useCallback, useEffect, useRef, useState } from 'react';
import { Link } from 'react-router-dom';
import { X } from 'lucide-react';
import { KpiCard, SeverityBadge, StatusPill, formatIstTime } from './ui';
import type { AnalysisDetail, IncidentRecord, MonitoredAppRecord, NotificationInboxItem } from '../types/api';
import { applicationLabel, incidentTitle, observedSymptomLabel, statusLabel } from '../presentation';
import {
  ACTIVE_INCIDENT_STATUSES,
  getIncidentHighlight,
  latestDetection,
  relativeDetectionTime,
  troubleshootPath,
  useVisibilityPolling,
  type IncidentCountsView,
} from '../incidentHelpers';
import { api, ApiError } from '../services/api';

export function DetectionTime({ incident, now }: { incident: IncidentRecord; now: number }) {
  const timestamp = latestDetection(incident);
  if (!timestamp) return <span>Unavailable</span>;
  const exact = formatIstTime(timestamp);
  return (
    <time dateTime={timestamp} title={exact} className="whitespace-nowrap">
      {relativeDetectionTime(timestamp, now)}
      <span className="sr-only"> ({exact})</span>
    </time>
  );
}

export function IncidentEvidenceTiming({ incident, analysis }: {
  incident: IncidentRecord;
  analysis?: AnalysisDetail | null;
}) {
  const detectedAt = latestDetection(incident) ?? incident.last_impact_utc ?? incident.created_at_utc;
  const cutoff = analysis?.analysis_cutoff_utc;
  const detectedMs = Date.parse(detectedAt ?? '');
  const cutoffMs = Date.parse(cutoff ?? '');
  const historical = Number.isFinite(detectedMs) && Number.isFinite(cutoffMs) && cutoffMs < detectedMs;

  return (
    <div className="grid gap-3 text-[13px] text-[#334155] sm:grid-cols-2">
      <div className="rounded-[8px] border border-[#E2E8F0] bg-white p-3.5">
        <div className="flex items-center justify-between gap-2">
          <h3 className="font-semibold text-[#0F172A]">Latest occurrence</h3>
          <StatusPill label="Current incident" tone="info" />
        </div>
        <p className="mt-1.5 font-mono text-[12.5px] text-[#0F172A]">
          {detectedAt ? formatIstTime(detectedAt) : 'Detection time unavailable'}
        </p>
        <p className="mt-0.5 text-[12.5px] text-[#475569]">
          {statusLabel(incident.status)} · {incident.breach_count} recorded {incident.breach_count === 1 ? 'breach' : 'breaches'} · {statusLabel(incident.severity)} severity
        </p>
      </div>
      <div className={`rounded-[8px] border p-3.5 ${historical ? 'border-[#FDE68A] bg-[#FFFBEB]/60' : 'border-[#E2E8F0] bg-white'}`}>
        <div className="flex items-center justify-between gap-2">
          <h3 className="font-semibold text-[#0F172A]">{historical ? 'Earlier evidence (Stale)' : 'Saved analysis evidence'}</h3>
          <StatusPill
            label={historical ? 'Predates latest occurrence' : cutoff ? 'Aligned with occurrence' : 'No evidence cutoff'}
            tone={historical ? 'warning' : cutoff ? 'healthy' : 'neutral'}
          />
        </div>
        <p className="mt-1.5 font-mono text-[12.5px] text-[#0F172A]">
          {cutoff ? `Evidence through ${formatIstTime(cutoff)}` : 'Analysis cutoff unavailable'}
        </p>
        <p className="mt-0.5 text-[12.5px] text-[#475569]">
          Initial reported symptom: {observedSymptomLabel(incident)}
        </p>
        {historical ? (
          <p className="mt-1 text-[12.5px] font-medium text-[#92400E]">
            Evidence predates the latest occurrence; refresh evidence before approving a repair.
          </p>
        ) : null}
      </div>
    </div>
  );
}

export function IncidentCounters({ counts, partial, loading, unavailable, compact = false }: {
  counts: IncidentCountsView;
  partial: boolean;
  loading: boolean;
  unavailable: boolean;
  compact?: boolean;
}) {
  const value = (count: number | string) => (unavailable ? 'Unknown' : loading ? '—' : String(count));
  const shown = (count: number) => (partial ? `≥${count}` : count);

  if (compact) {
    return (
      <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
        <KpiCard
          label="Recorded incidents"
          value={value(counts.total)}
          detail="Across all recorded occurrences"
        />
        <KpiCard
          label="Issues still open"
          value={value(counts.active)}
          detail={`${counts.verifyingRecovery} verifying · ${counts.awaitingAction} awaiting action`}
          detailTone={counts.active > 0 ? 'warning' : 'muted'}
        />
        <KpiCard
          label="Closed or resolved"
          value={value(counts.resolved)}
          detail="Not all are verified repairs"
        />
      </div>
    );
  }

  return (
    <div className="grid grid-cols-2 gap-3 sm:grid-cols-3 xl:grid-cols-5">
      <KpiCard label="Recorded incidents" value={value(counts.total)} detail="Unique recorded episodes" />
      <KpiCard label="Issues still open" value={value(counts.active)} detail="Unresolved, including recovery checks" />
      <KpiCard label="Recent detections (15m)" value={value(shown(counts.recentlyDetected))} detail="Unique problems seen in last 15 min" />
      <KpiCard label="Verifying recovery" value={value(shown(counts.verifyingRecovery))} detail="Ongoing independent recovery checks" />
      <KpiCard label="Closed or resolved" value={value(counts.resolved)} detail="Resolved by verification, review, or closure" />
    </div>
  );
}

export function LatestDetectionNotice({ items, apps, now }: {
  items: readonly IncidentRecord[];
  apps: readonly Pick<MonitoredAppRecord, 'app_id' | 'display_name'>[];
  now: number;
}) {
  const [visibleKey, setVisibleKey] = useState<string | null>(null);
  const incident = items.find((item) =>
    ACTIVE_INCIDENT_STATUSES.has(item.status) && getIncidentHighlight(item, now).isRecent,
  );
  const key = incident
    ? `aiops:detection:${incident.incident_id}:${latestDetection(incident)}:${incident.breach_count}`
    : null;
  useEffect(() => {
    if (key && !window.sessionStorage.getItem(key)) {
      window.sessionStorage.setItem(key, 'seen');
      setVisibleKey(key);
    }
  }, [key]);
  if (!incident || visibleKey !== key) return null;
  const dismiss = () => setVisibleKey(null);
  return (
    <aside aria-label="Latest detection" className="flex flex-wrap items-center gap-x-4 gap-y-2 rounded-[10px] border border-[#BFDBFE] bg-[#EFF6FF] px-4 py-3 text-[13px] text-[#1E3A5F]">
      <div role="status" className="min-w-0 flex-1">
        <strong>{incident.breach_count > 1 ? 'Detected Again' : 'Newly Detected'}</strong>
        {' · '}{incidentTitle(incident, apps)} · <DetectionTime incident={incident} now={now} />
      </div>
      <Link to={troubleshootPath(incident.incident_id)} onClick={dismiss} className="font-semibold text-[#1D4ED8] hover:underline">
        Open Incident
      </Link>
      <button type="button" onClick={dismiss} className="text-[#475569] hover:underline">Dismiss</button>
    </aside>
  );
}

export interface UnreadInboxEntry extends NotificationInboxItem {
  record_to_popup_ms?: number | null;
  popup_rendered_at_utc?: string | null;
}

interface PersistedInboxState {
  seen_baseline_utc: string;
  toasted_incident_ids: string[];
  unread_entries: UnreadInboxEntry[];
  popup_metrics: Record<string, {
    detection_to_record_ms: number | null;
    record_to_popup_ms: number;
    popup_rendered_at_utc: string;
  }>;
}

const INBOX_EVENT = 'aiops:inbox-updated';

function inboxStorageKey(userKey: string): string {
  return `aiops_inbox_state:${userKey || 'anonymous'}`;
}

export function clearInboxSessionState(userKey?: string | null): void {
  if (typeof window === 'undefined') return;
  try {
    if (userKey) {
      window.localStorage.removeItem(inboxStorageKey(userKey));
    } else {
      for (let i = window.localStorage.length - 1; i >= 0; i -= 1) {
        const k = window.localStorage.key(i);
        if (k && k.startsWith('aiops_inbox_state:')) {
          window.localStorage.removeItem(k);
        }
      }
    }
    window.dispatchEvent(new CustomEvent(INBOX_EVENT));
  } catch {
    // Ignore storage failures.
  }
}

function readInboxState(userKey: string): PersistedInboxState | null {
  if (typeof window === 'undefined') return null;
  try {
    const raw = window.localStorage.getItem(inboxStorageKey(userKey));
    if (!raw) return null;
    const parsed = JSON.parse(raw) as Partial<PersistedInboxState>;
    if (!parsed || typeof parsed.seen_baseline_utc !== 'string') return null;
    return {
      seen_baseline_utc: parsed.seen_baseline_utc,
      toasted_incident_ids: Array.isArray(parsed.toasted_incident_ids) ? parsed.toasted_incident_ids : [],
      unread_entries: Array.isArray(parsed.unread_entries) ? parsed.unread_entries : [],
      popup_metrics: parsed.popup_metrics && typeof parsed.popup_metrics === 'object' ? parsed.popup_metrics : {},
    };
  } catch {
    return null;
  }
}

function writeInboxState(userKey: string, state: PersistedInboxState): void {
  if (typeof window === 'undefined') return;
  try {
    window.localStorage.setItem(inboxStorageKey(userKey), JSON.stringify(state));
    window.dispatchEvent(new CustomEvent(INBOX_EVENT));
  } catch {
    // Ignore storage failures.
  }
}

export function useGlobalIncidentNotifications(userKey: string | null | undefined, enabled: boolean) {
  const effectiveKey = userKey || 'anonymous';
  const [unreadEntries, setUnreadEntries] = useState<UnreadInboxEntry[]>(() => readInboxState(effectiveKey)?.unread_entries ?? []);
  const [popupMetrics, setPopupMetrics] = useState<PersistedInboxState['popup_metrics']>(
    () => readInboxState(effectiveKey)?.popup_metrics ?? {},
  );
  const [seenBaselineUtc, setSeenBaselineUtc] = useState<string | null>(
    () => readInboxState(effectiveKey)?.seen_baseline_utc ?? null,
  );
  const [toastQueue, setToastQueue] = useState<UnreadInboxEntry[]>([]);
  const mountedRef = useRef(true);

  useEffect(() => {
    mountedRef.current = true;
    const existing = readInboxState(effectiveKey);
    setUnreadEntries(existing?.unread_entries ?? []);
    setPopupMetrics(existing?.popup_metrics ?? {});
    setSeenBaselineUtc(existing?.seen_baseline_utc ?? null);
    const onUpdate = () => {
      const latest = readInboxState(effectiveKey);
      setUnreadEntries(latest?.unread_entries ?? []);
      setPopupMetrics(latest?.popup_metrics ?? {});
      setSeenBaselineUtc(latest?.seen_baseline_utc ?? null);
    };
    window.addEventListener(INBOX_EVENT, onUpdate);
    return () => {
      mountedRef.current = false;
      window.removeEventListener(INBOX_EVENT, onUpdate);
    };
  }, [effectiveKey]);

  const pollInbox = useCallback(async (signal?: AbortSignal) => {
    if (!enabled) return;
    let items: NotificationInboxItem[] = [];
    try {
      const res = await api.getNotificationsInbox(signal);
      items = res.items ?? [];
    } catch (err) {
      if (err instanceof DOMException && err.name === 'AbortError') return;
      if (err instanceof ApiError && err.status === 404) {
        try {
          const fallback = await api.getIncidents({ limit: 25 }, signal);
          items = (fallback.items ?? [])
            .filter((inc) => ACTIVE_INCIDENT_STATUSES.has(inc.status) && inc.operation === 'continuous-observer')
            .map((inc) => ({
              incident_id: inc.incident_id,
              app_id: inc.app_id,
              affected_service: inc.affected_service ?? null,
              severity: inc.severity,
              status: inc.status,
              trigger_symptom: inc.trigger_symptom,
              first_impact_utc: inc.first_impact_utc,
              last_impact_utc: inc.last_impact_utc,
              created_at_utc: inc.created_at_utc,
              detection_to_record_ms:
                Number.isFinite(Date.parse(inc.created_at_utc)) && Number.isFinite(Date.parse(inc.first_impact_utc))
                  ? Math.max(0, Date.parse(inc.created_at_utc) - Date.parse(inc.first_impact_utc))
                  : null,
              breach_count: inc.breach_count,
            }));
        } catch {
          return;
        }
      } else {
        return;
      }
    }
    if (signal?.aborted || !mountedRef.current) return;

    const current = readInboxState(effectiveKey);
    if (!current) {
      // First sign-in baseline: set baseline to latest existing created_at_utc (or now).
      // Historical open incidents NEVER toast on login.
      let maxMs = 0;
      let maxIso = new Date().toISOString();
      for (const item of items) {
        const ts = Date.parse(item.created_at_utc);
        if (Number.isFinite(ts) && ts > maxMs) {
          maxMs = ts;
          maxIso = item.created_at_utc;
        }
      }
      const baselineState: PersistedInboxState = {
        seen_baseline_utc: maxIso,
        toasted_incident_ids: items.map((i) => i.incident_id),
        unread_entries: [],
        popup_metrics: {},
      };
      writeInboxState(effectiveKey, baselineState);
      setSeenBaselineUtc(baselineState.seen_baseline_utc);
      return;
    }

    const baselineMs = Date.parse(current.seen_baseline_utc) || 0;
    const toastedSet = new Set(current.toasted_incident_ids);
    const unreadMap = new Map(current.unread_entries.map((e) => [e.incident_id, e]));
    const nextMetrics = { ...current.popup_metrics };
    const newlyToasted: UnreadInboxEntry[] = [];
    const nowMs = Date.now();
    const nowIso = new Date(nowMs).toISOString();

    for (const item of items) {
      const createdMs = Date.parse(item.created_at_utc);
      if (Number.isFinite(createdMs) && createdMs > baselineMs && !toastedSet.has(item.incident_id)) {
        const recordToPopupMs = Math.max(0, nowMs - createdMs);
        toastedSet.add(item.incident_id);
        const entry: UnreadInboxEntry = {
          ...item,
          record_to_popup_ms: recordToPopupMs,
          popup_rendered_at_utc: nowIso,
        };
        unreadMap.set(item.incident_id, entry);
        nextMetrics[item.incident_id] = {
          detection_to_record_ms: item.detection_to_record_ms ?? null,
          record_to_popup_ms: recordToPopupMs,
          popup_rendered_at_utc: nowIso,
        };
        newlyToasted.push(entry);
      } else if (unreadMap.has(item.incident_id)) {
        const existing = unreadMap.get(item.incident_id)!;
        unreadMap.set(item.incident_id, {
          ...existing,
          breach_count: item.breach_count,
          status: item.status,
          severity: item.severity,
        });
      }
    }

    const nextState: PersistedInboxState = {
      seen_baseline_utc: current.seen_baseline_utc,
      toasted_incident_ids: Array.from(toastedSet).slice(-500),
      unread_entries: Array.from(unreadMap.values()).sort(
        (a, b) => (Date.parse(b.created_at_utc) || 0) - (Date.parse(a.created_at_utc) || 0),
      ),
      popup_metrics: nextMetrics,
    };
    writeInboxState(effectiveKey, nextState);
    setUnreadEntries(nextState.unread_entries);
    setPopupMetrics(nextState.popup_metrics);
    if (newlyToasted.length > 0) {
      setToastQueue((prev) => {
        const existingIds = new Set(prev.map((t) => t.incident_id));
        return [...prev, ...newlyToasted.filter((t) => !existingIds.has(t.incident_id))];
      });
    }
  }, [effectiveKey, enabled]);

  useEffect(() => {
    if (!enabled) return undefined;
    const ctrl = new AbortController();
    void pollInbox(ctrl.signal);
    return () => ctrl.abort();
  }, [enabled, pollInbox]);

  useVisibilityPolling(pollInbox, 10_000, enabled);

  const dismissToast = useCallback((incidentId: string) => {
    setToastQueue((prev) => prev.filter((item) => item.incident_id !== incidentId));
  }, []);

  const markRead = useCallback((incidentId: string) => {
    const current = readInboxState(effectiveKey);
    if (!current) return;
    const nextState: PersistedInboxState = {
      ...current,
      unread_entries: current.unread_entries.filter((e) => e.incident_id !== incidentId),
    };
    writeInboxState(effectiveKey, nextState);
    setUnreadEntries(nextState.unread_entries);
  }, [effectiveKey]);

  const markAllRead = useCallback(() => {
    const current = readInboxState(effectiveKey);
    if (!current) return;
    const nextState: PersistedInboxState = {
      ...current,
      unread_entries: [],
    };
    writeInboxState(effectiveKey, nextState);
    setUnreadEntries([]);
  }, [effectiveKey]);

  return {
    unreadEntries,
    unreadCount: unreadEntries.length,
    activeToast: toastQueue[0] ?? null,
    toastQueueCount: toastQueue.length,
    seenBaselineUtc,
    popupMetrics,
    dismissToast,
    markRead,
    markAllRead,
  };
}

export const LiveIncidentToastHost: React.FC<{
  toast: UnreadInboxEntry | null;
  apps: readonly Pick<MonitoredAppRecord, 'app_id' | 'display_name'>[];
  onDismiss: (incidentId: string) => void;
}> = ({ toast, apps, onDismiss }) => {
  if (!toast) return null;
  const appName = applicationLabel(toast.app_id, apps);
  return (
    <aside
      role="status"
      aria-live="polite"
      aria-label="New incident alert"
      className="fixed bottom-5 right-5 z-50 w-[min(420px,calc(100vw-2rem))] rounded-[12px] border border-[#CBD5E1] bg-white p-4 shadow-xl"
    >
      <div className="flex items-start justify-between gap-2">
        <div className="flex flex-wrap items-center gap-2">
          <SeverityBadge severity={toast.severity} />
          <span className="text-[11.5px] font-semibold uppercase tracking-wide text-[#1E3A5F]">
            New incident detected
          </span>
        </div>
        <button
          type="button"
          aria-label="Dismiss incident alert"
          onClick={() => onDismiss(toast.incident_id)}
          className="rounded p-1 text-[#64748B] hover:bg-[#F1F5F9] hover:text-[#0F172A]"
        >
          <X className="h-4 w-4" aria-hidden="true" />
        </button>
      </div>
      <p className="mt-2 text-[14px] font-semibold text-[#0F172A]">
        {appName} · {toast.affected_service || 'Service unconfirmed'}
      </p>
      <p className="mt-1 text-[13px] text-[#334155]">{toast.trigger_symptom}</p>
      <div className="mt-2 flex flex-wrap items-center justify-between gap-2 text-[11.5px] text-[#64748B]">
        <time dateTime={toast.created_at_utc}>{formatIstTime(toast.created_at_utc)}</time>
        {toast.record_to_popup_ms != null ? (
          <span className="font-mono">popup {Math.round(toast.record_to_popup_ms)} ms</span>
        ) : null}
      </div>
      <div className="mt-3 flex items-center justify-end gap-2">
        <button
          type="button"
          onClick={() => onDismiss(toast.incident_id)}
          className="rounded-[8px] border border-[#CBD5E1] bg-white px-3 py-1.5 text-[12.5px] font-medium text-[#334155] hover:bg-[#F8FAFC]"
        >
          Dismiss
        </button>
        <Link
          to={`/incidents/${encodeURIComponent(toast.incident_id)}`}
          onClick={() => onDismiss(toast.incident_id)}
          className="rounded-[8px] bg-[#1E3A5F] px-3 py-1.5 text-[12.5px] font-semibold text-white hover:bg-[#162C49]"
        >
          Open incident
        </Link>
      </div>
    </aside>
  );
};
