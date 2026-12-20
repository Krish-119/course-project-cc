import React, { useCallback, useMemo } from 'react';
import { Link, useSearchParams } from 'react-router-dom';
import { useApplicationNames } from '../context/useApplicationNames';
import { useObservabilityFilter, type ObservabilityWindow } from '../context/ObservabilityContext';
import { applicationLabel } from '../presentation';
import type { ServiceRecord } from '../types/api';
import type { TelemetryWindow } from '../services/api';
import { SectionSubNav, formatIstTime } from './ui';

export const OBSERVABILITY_SUBNAV = [
  { label: 'Performance', to: '/metrics' },
  { label: 'Resource Usage', to: '/capacity' },
  { label: 'Application Logs', to: '/logs' },
  { label: 'Distributed Traces', to: '/traces' },
];

export const APPLICATIONS_SUBNAV = [
  { label: 'Applications', to: '/applications', activeMatch: (p: string) => p === '/applications' || p.startsWith('/applications/') },
  { label: 'Service Map', to: '/topology' },
  { label: 'Kubernetes Health', to: '/infrastructure' },
];

export const SETTINGS_SUBNAV = [
  { label: 'Settings & Access', to: '/settings' },
  { label: 'Models & Assistants', to: '/intelligence' },
  { label: 'Runbook Library', to: '/knowledge' },
  { label: 'Evaluation', to: '/evaluation' },
];

export function useIncidentsSubnav(incidentId?: string) {
  return [
    { label: 'Incident Inbox', to: '/incidents', activeMatch: (p: string) => p === '/incidents' || p.startsWith('/incidents/') },
    { label: 'Root Cause & Evidence', to: incidentId ? `/rca/${incidentId}` : '/rca', activeMatch: (p: string) => p === '/rca' || p.startsWith('/rca/') },
    { label: 'AI Investigation', to: incidentId ? `/investigation/${incidentId}` : '/investigation', activeMatch: (p: string) => p === '/investigation' || p.startsWith('/investigation/') },
    { label: 'Recommended Fixes', to: incidentId ? `/remediation/${incidentId}` : '/remediation', activeMatch: (p: string) => p === '/remediation' || p.startsWith('/remediation/') },
  ];
}

export function useTelemetryScope() {
  const [params, setParams] = useSearchParams();
  const { appId, setAppId, service, setService, windowMin, setWindowMin } = useObservabilityFilter();
  const linkedService = params.get('service');
  const incidentId = params.get('incident_id');
  const start = params.get('start_utc');
  const end = params.get('end_utc');
  const pinned = incidentId !== null || start !== null || end !== null;
  const startMs = Date.parse(start ?? '');
  const endMs = Date.parse(end ?? '');
  const hasRange = Boolean(start && end &&
    /(?:Z|[+-]\d{2}:\d{2})$/i.test(start) && /(?:Z|[+-]\d{2}:\d{2})$/i.test(end) &&
    endMs > startMs && endMs - startMs <= 86_400_000);
  const scopeError = pinned && !hasRange ? 'The link needs a valid start and end timestamp, up to 24 hours apart.'
    : (pinned || linkedService !== null) && !linkedService?.trim() ? 'The link does not identify a service.' : null;
  const queryWindow = useMemo<TelemetryWindow>(() => hasRange && start && end
    ? { window_minutes: Math.ceil((endMs - startMs) / 60_000), start_utc: start, end_utc: end }
    : { window_minutes: windowMin }, [end, endMs, hasRange, start, startMs, windowMin]);

  const resolveService = useCallback((inventory: ServiceRecord[]) => {
    if (linkedService !== null) return linkedService;
    const eligible = appId === 'ALL' ? inventory : inventory.filter((item) => item.app_id === appId);
    return eligible.find((item) => item.logical_name === service)?.logical_name
      ?? eligible.find((item) => item.logical_name === 'booking-gateway')?.logical_name
      ?? eligible[0]?.logical_name
      ?? '';
  }, [appId, linkedService, service]);

  function clearScope(nextService?: string) {
    if (nextService !== undefined) setService(nextService);
    const next = new URLSearchParams(params);
    for (const key of ['service', 'incident_id', 'start_utc', 'end_utc', 'trace_id']) next.delete(key);
    setParams(next, { replace: true });
  }

  const scopeQuery = pinned && !scopeError ? new URLSearchParams({
    service: linkedService ?? '', start_utc: start ?? '', end_utc: end ?? '',
    ...(incidentId ? { incident_id: incidentId } : {}),
  }).toString() : '';

  return {
    appId, setAppId, windowMin, setWindowMin, linkedService, incidentId, pinned,
    scopeError, queryWindow, resolveService, clearScope, scopeQuery,
  };
}

export const ObservabilityFilterBar: React.FC<{
  services: ServiceRecord[];
  showWindow?: boolean;
  showService?: boolean;
  observedAtUtc?: string | null;
  extraControls?: React.ReactNode;
}> = ({ services, showWindow = true, showService = true, observedAtUtc, extraControls }) => {
  const apps = useApplicationNames();
  const scope = useTelemetryScope();
  const linkedApp = services.find((item) => item.logical_name === scope.linkedService)?.app_id;
  const appId = scope.linkedService !== null ? linkedApp ?? 'ALL' : scope.appId;
  const filtered = appId === 'ALL' ? services : services.filter((item) => item.app_id === appId);
  const service = scope.resolveService(services);
  const appOptions = [...new Set([...apps.map((app) => app.app_id), ...services.map((item) => item.app_id)])];
  const subnav = OBSERVABILITY_SUBNAV.map((item) => ({
    ...item,
    to: scope.scopeQuery ? `${item.to}?${scope.scopeQuery}` : item.to,
    activeMatch: (path: string) => path === item.to,
  }));

  return (
    <div className="space-y-3">
      <SectionSubNav items={subnav} label="Observability views" />
      {scope.pinned ? (
        <div className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-blue-200 bg-blue-50 px-4 py-3 text-sm text-blue-950">
          <div>
            <p className="font-semibold">{scope.incidentId ? 'Incident evidence window' : 'Historical telemetry window'} · {service || 'No service specified'}</p>
            {scope.incidentId ? <Link to={`/incidents/${encodeURIComponent(scope.incidentId)}`} className="block break-all underline">Incident {scope.incidentId}</Link> : null}
            {!scope.scopeError && scope.queryWindow.start_utc && <p>{formatIstTime(scope.queryWindow.start_utc)} to {formatIstTime(scope.queryWindow.end_utc)}</p>}
          </div>
          <button type="button" onClick={() => {
            if (linkedApp && service) {
              scope.setAppId(linkedApp);
              scope.clearScope(service);
            } else {
              scope.clearScope();
            }
          }} className="rounded-md border border-blue-300 bg-white px-3 py-1.5 font-semibold">Clear to live</button>
        </div>
      ) : null}
      {scope.scopeError ? <p role="alert" className="rounded-lg border border-red-200 bg-red-50 p-3 text-sm text-red-900">{scope.scopeError}</p> : null}
      <div className="flex flex-wrap items-center gap-2.5 rounded-[10px] border border-[#E2E8F0] bg-white px-4 py-2.5">
        {!scope.pinned ? <>
          <label className="flex items-center gap-2 text-[12.5px] font-medium text-[#475569]">
            <span>Application</span>
            <select aria-label="Filter observability by application" value={appId}
              onChange={(event) => {
                scope.setAppId(event.target.value);
                scope.clearScope('');
              }}
              className="rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-[13px] text-slate-900">
              <option value="ALL">All monitored apps</option>
              {appId !== 'ALL' && !appOptions.includes(appId) ? <option value={appId}>{applicationLabel(appId, apps)}</option> : null}
              {appOptions.map((id) => <option key={id} value={id}>{applicationLabel(id, apps)}</option>)}
            </select>
          </label>
          {showService ? <label className="flex items-center gap-2 text-[12.5px] font-medium text-[#475569]">
            <span>Service</span>
            <select aria-label="Select observability service" value={service} disabled={!filtered.length}
              onChange={(event) => {
                if (scope.linkedService !== null) scope.setAppId(appId);
                scope.clearScope(event.target.value);
              }}
              className="max-w-full rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-[13px] text-slate-900">
              {!service ? <option value="">No services in this application</option> : null}
              {service && !filtered.some((item) => item.logical_name === service) ? <option value={service}>{service}</option> : null}
              {filtered.map((item) => <option key={item.service_id} value={item.logical_name}>
                {item.logical_name} ({applicationLabel(item.app_id, apps)})
              </option>)}
            </select>
          </label> : null}
          {showWindow ? <label className="flex items-center gap-2 text-[12.5px] font-medium text-[#475569]">
            <span>Time range</span>
            <select aria-label="Select observability time window" value={scope.windowMin}
              onChange={(event) => scope.setWindowMin(Number(event.target.value) as ObservabilityWindow)}
              className="rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-[13px] text-slate-900">
              <option value={15}>Last 15 min</option>
              <option value={60}>Last 1 hour</option>
              <option value={360}>Last 6 hours</option>
              <option value={1440}>Last 24 hours</option>
            </select>
          </label> : null}
        </> : null}
        {extraControls ? <div className="flex flex-wrap items-center gap-2">{extraControls}</div> : null}
        {observedAtUtc ? (
          <span className="ml-auto text-[12px] text-[#64748B] tabular-nums">
            Freshness: {formatIstTime(observedAtUtc)}
          </span>
        ) : null}
      </div>
    </div>
  );
};
