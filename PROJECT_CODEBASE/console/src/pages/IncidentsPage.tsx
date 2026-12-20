import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { Link, useSearchParams } from 'react-router-dom';
import { RefreshCw } from 'lucide-react';
import {
  Card, EmptyState, ErrorBanner, LoadingSkeleton, PageHeader, SeverityBadge, StatusPill,
  formatIstTime, toneForStatus,
} from '../components/ui';
import { useApplicationNames } from '../context/useApplicationNames';
import {
  ACTIVE_INCIDENT_STATUSES, RESOLVED_INCIDENT_STATUSES, getIncidentHighlight, latestDetection, loadIncidentInbox, operatorIncidentStatus, useVisibilityPolling,
} from '../incidentHelpers';
import { applicationLabel, incidentTitle, mechanismLabel, observedSymptomLabel, readableIdentifier } from '../presentation';
import { api } from '../services/api';
import type { IncidentRecord } from '../types/api';

type InboxFilter = 'open' | 'awaiting_approval' | 'resolved' | 'all';
const severityOrder: Record<string, number> = { CRITICAL: 0, HIGH: 1, MEDIUM: 2, INFO: 3 };

function categoryFor(mechanism: string, fallback: string) {
  if (/dns|name resolution/i.test(mechanism)) return 'Network / DNS';
  if (/lock|database|pool/i.test(mechanism)) return 'Database';
  if (/backlog|queue/i.test(mechanism)) return 'Queue';
  if (/network|timeout/i.test(mechanism)) return 'Network';
  return fallback === 'APPLICATION' ? 'Application health' : readableIdentifier(fallback || 'Unclassified');
}

export const IncidentsPage: React.FC = () => {
  const [searchParams, setSearchParams] = useSearchParams();
  const asking = searchParams.get('ask') === '1';
  const rawFilter = (searchParams.get('filter') ?? '').toLowerCase();
  const statusParam = (searchParams.get('status') ?? '').toUpperCase();
  const appIdParam = searchParams.get('app_id') ?? 'ALL';
  const severityParam = (searchParams.get('severity') ?? 'ALL').toUpperCase();

  const activeFilter: InboxFilter = useMemo(() => {
    if (rawFilter === 'awaiting_approval') return 'awaiting_approval';
    if (rawFilter === 'resolved' || rawFilter === 'history') return 'resolved';
    if (rawFilter === 'all') return 'all';
    if (statusParam && RESOLVED_INCIDENT_STATUSES.has(statusParam)) return 'resolved';
    if (statusParam === 'ACTION_PENDING') return 'awaiting_approval';
    return 'open';
  }, [rawFilter, statusParam]);

  const apps = useApplicationNames();
  const [search, setSearch] = useState('');
  const [incidents, setIncidents] = useState<IncidentRecord[]>([]);
  const [awaitingIds, setAwaitingIds] = useState<Set<string>>(new Set());
  const [partial, setPartial] = useState(false);
  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [updatedAt, setUpdatedAt] = useState<number | null>(null);
  const [error, setError] = useState<unknown>(null);
  const inFlight = useRef<AbortController | null>(null);

  const updateUrlParam = useCallback((updates: Record<string, string | null>) => {
    const next = new URLSearchParams(searchParams);
    for (const [key, val] of Object.entries(updates)) {
      if (!val || val === 'ALL') {
        next.delete(key);
      } else {
        next.set(key, val);
      }
    }
    setSearchParams(next, { replace: true });
  }, [searchParams, setSearchParams]);

  const load = useCallback(async (signal?: AbortSignal) => {
    if (inFlight.current && !inFlight.current.signal.aborted) return;
    const controller = new AbortController();
    inFlight.current = controller;
    const abort = () => {
      controller.abort();
      if (inFlight.current === controller) setRefreshing(false);
    };
    signal?.addEventListener('abort', abort, { once: true });
    setRefreshing(true);
    try {
      const serverFilters: Parameters<typeof loadIncidentInbox>[0] = {
        ...(statusParam && statusParam !== 'ALL'
          ? { status: statusParam }
          : activeFilter === 'open' || activeFilter === 'awaiting_approval'
            ? { filter: 'open' }
            : activeFilter === 'resolved'
              ? { filter: 'resolved' }
              : {}),
        ...(appIdParam && appIdParam !== 'ALL' ? { app_id: appIdParam } : {}),
        ...(severityParam && severityParam !== 'ALL' ? { severity: severityParam } : {}),
      };
      const [result, actions, proposals] = await Promise.all([
        loadIncidentInbox(serverFilters, controller.signal),
        api.getAllActions(100, controller.signal).catch(() => []),
        api.getRecommendations(controller.signal).catch(() => ({ recommendations: [], approvals: [] })),
      ]);
      if (controller.signal.aborted) return;
      const now = Date.now();
      const pending = new Set<string>();
      for (const a of actions ?? []) {
        if (a.state === 'PROPOSED_AWAITING_APPROVAL' && Date.parse(a.expires_at_utc ?? '') > now) pending.add(a.incident_id);
      }
      for (const r of proposals?.recommendations ?? []) {
        const binding = proposals?.approvals?.find(b => b.recommendation_id === r.recommendation_id && b.incident_id === r.incident_id);
        if (r.status === 'POLICY_PENDING' && binding?.status === 'PENDING' && Date.parse(String(binding.expires_at_utc)) > now) {
          pending.add(String(r.incident_id));
        }
      }
      setAwaitingIds(pending);
      setIncidents(result.items);
      setPartial(result.partial);
      setUpdatedAt(now);
      setError(null);
    } catch (err) {
      if (!controller.signal.aborted) setError(err);
    } finally {
      signal?.removeEventListener('abort', abort);
      if (inFlight.current === controller) {
        inFlight.current = null;
        if (!controller.signal.aborted) {
          setLoading(false);
          setRefreshing(false);
        }
      }
    }
  }, [activeFilter, appIdParam, severityParam, statusParam]);

  useEffect(() => {
    const controller = new AbortController();
    void load(controller.signal);
    return () => {
      controller.abort();
      inFlight.current?.abort();
    };
  }, [load]);
  useVisibilityPolling(load, 10_000, true);

  const rows = useMemo(() => {
    const query = search.trim().toLowerCase();
    return incidents.filter((incident) => {
      if (activeFilter === 'open' && !ACTIVE_INCIDENT_STATUSES.has(incident.status)) return false;
      if (activeFilter === 'resolved' && !RESOLVED_INCIDENT_STATUSES.has(incident.status)) return false;
      if (
        activeFilter === 'awaiting_approval' &&
        (!ACTIVE_INCIDENT_STATUSES.has(incident.status) ||
          (!awaitingIds.has(incident.incident_id) && incident.status !== 'ACTION_PENDING'))
      ) {
        return false;
      }
      if (statusParam && statusParam !== 'ALL' && incident.status !== statusParam) return false;
      if (appIdParam && appIdParam !== 'ALL' && incident.app_id !== appIdParam) return false;
      if (severityParam && severityParam !== 'ALL' && incident.severity.toUpperCase() !== severityParam) return false;
      return !query || [
        incident.incident_id, incidentTitle(incident, apps), applicationLabel(incident.app_id, apps),
        incident.affected_service, incident.incident_type, observedSymptomLabel(incident),
        incident.failure_mechanism && mechanismLabel(incident.failure_mechanism),
      ].some((value) => value?.toLowerCase().includes(query));
    }).sort((a, b) => activeFilter !== 'resolved'
      ? (severityOrder[a.severity] ?? 4) - (severityOrder[b.severity] ?? 4)
      : Date.parse(b.resolved_at_utc ?? b.last_impact_utc ?? b.created_at_utc) -
        Date.parse(a.resolved_at_utc ?? a.last_impact_utc ?? a.created_at_utc));
  }, [activeFilter, appIdParam, apps, awaitingIds, incidents, search, severityParam, statusParam]);

  return (
    <div className="space-y-5">
      <PageHeader title={asking ? 'Ask AI about an incident' : 'Incident inbox'} subtitle={asking ? 'Choose an incident to open its evidence and start a conversation.' : 'Filter by lifecycle state, application, severity, or symptom'} actions={
        <div className="flex flex-wrap items-center gap-2">
          {updatedAt ? (
            <span className="text-[12px] text-[#64748B]">Updated {formatIstTime(new Date(updatedAt).toISOString())}</span>
          ) : null}
          <button type="button" disabled={refreshing} onClick={() => void load()}
            className="inline-flex items-center gap-2 rounded-lg border border-[#CBD5E1] bg-white px-3 py-2 text-[13px] font-medium disabled:opacity-50">
            <RefreshCw className={`h-4 w-4 ${refreshing ? 'animate-spin' : ''}`} aria-hidden="true" /> Refresh
          </button>
        </div>
      } />
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div role="group" aria-label="Incident view" className="flex flex-wrap gap-2">
          {([
            { key: 'open', label: 'Open incidents' },
            { key: 'awaiting_approval', label: 'Awaiting approval' },
            { key: 'resolved', label: 'Resolved' },
            { key: 'all', label: 'All' },
          ] as const).map((option) => (
            <button key={option.key} type="button" aria-pressed={activeFilter === option.key}
              onClick={() => updateUrlParam({ filter: option.key === 'open' ? null : option.key, status: null })}
              className={`rounded-lg border px-3 py-2 text-[13px] font-semibold ${activeFilter === option.key ? 'border-[#1E3A5F] bg-[#1E3A5F] text-white' : 'border-[#CBD5E1] bg-white text-[#334155]'}`}>
              {option.label}
            </button>
          ))}
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <select
            aria-label="Filter incidents by application"
            value={appIdParam}
            onChange={(e) => updateUrlParam({ app_id: e.target.value })}
            className="rounded-lg border border-[#CBD5E1] bg-white px-2.5 py-2 text-[13px] text-[#334155]"
          >
            <option value="ALL">All apps</option>
            {apps.map((app) => (
              <option key={app.app_id} value={app.app_id}>{app.display_name}</option>
            ))}
          </select>
          <select
            aria-label="Filter incidents by severity"
            value={severityParam}
            onChange={(e) => updateUrlParam({ severity: e.target.value })}
            className="rounded-lg border border-[#CBD5E1] bg-white px-2.5 py-2 text-[13px] text-[#334155]"
          >
            <option value="ALL">All severities</option>
            <option value="CRITICAL">P1 · Critical</option>
            <option value="HIGH">P2 · High</option>
            <option value="MEDIUM">P3 · Medium</option>
            <option value="INFO">Info</option>
          </select>
          <input type="search" aria-label="Search incidents" placeholder="Search by issue, app, service, or ID"
            value={search} onChange={(event) => setSearch(event.target.value)}
            className="w-full rounded-lg border border-[#CBD5E1] px-3 py-2 text-[13px] sm:w-64" />
        </div>
      </div>
      {error ? <ErrorBanner error={error} onRetry={() => void load()} /> : null}
      {partial ? <p className="text-[13px] text-[#475569]">Showing up to 500 incident records. Older episodes may be unavailable here.</p> : null}
      <Card>
        {loading ? <LoadingSkeleton rows={4} /> : error ? null : rows.length === 0 ? (
          <EmptyState title={search || severityParam !== 'ALL' || appIdParam !== 'ALL' ? 'No matching incidents' : activeFilter === 'open' ? 'No active incidents' : 'No incidents in this filter'}
            description={search ? 'Try a different search or clear URL filters.' : activeFilter === 'open' ? 'Open Resolved to review earlier episodes.' : 'Matching incidents will appear here.'} />
        ) : (
          <div className="overflow-x-auto">
            <table className="incident-list w-full text-left text-[13px]">
              <thead className="border-b border-[#E2E8F0] text-[#475569]">
                <tr>{['Incident', 'Application / service', 'Category', 'Severity', 'Last observed', 'Status'].map((heading) => (
                  <th key={heading} scope="col" className="px-4 py-3 font-semibold">{heading}</th>
                ))}</tr>
              </thead>
              <tbody className="divide-y divide-[#E2E8F0]">
                {rows.map((incident) => {
                  const observedAt = latestDetection(incident) ?? incident.last_impact_utc ?? incident.first_impact_utc;
                  return (
                    <tr key={incident.incident_id} className="align-top hover:bg-[#F8FAFC]">
                      <th scope="row" className="min-w-52 px-4 py-3 font-semibold">
                        <Link className="block py-1 text-base font-semibold text-[#1D4ED8] underline decoration-blue-200 underline-offset-4 hover:decoration-blue-700" to={`/incidents/${encodeURIComponent(incident.incident_id)}${asking ? '#ask-ai' : ''}`}>{incidentTitle(incident, apps)}</Link>{activeFilter === 'open' && getIncidentHighlight(incident, updatedAt ?? Date.now()).isNew && <StatusPill label="New" tone="info" />}
                      </th>
                      <td className="px-4 py-3">
                        {applicationLabel(incident.app_id, apps)}
                        <span className="block text-[#475569]">{incident.affected_service && incident.affected_service !== 'unknown' ? incident.affected_service : 'Service unconfirmed'}</span>
                      </td>
                      <td className="px-4 py-3">{categoryFor(mechanismLabel(incident.failure_mechanism), incident.incident_type ?? '')}</td>
                      <td className="px-4 py-3"><SeverityBadge severity={incident.severity} /></td>
                      <td className="whitespace-nowrap px-4 py-3 tabular-nums">{observedAt ? <time dateTime={observedAt}>{formatIstTime(observedAt)}</time> : 'Unavailable'}</td>
                      <td className="px-4 py-3"><StatusPill label={operatorIncidentStatus(incident, updatedAt ?? Date.now())} tone={toneForStatus(incident.status)} /></td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </Card>
    </div>
  );
};
