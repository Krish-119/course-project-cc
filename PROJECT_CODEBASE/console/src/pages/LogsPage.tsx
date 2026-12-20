import React, { useCallback, useEffect, useMemo, useState } from 'react';
import { Link } from 'react-router-dom';
import { RefreshCw } from 'lucide-react';
import {
  Card,
  CardHeader,
  EmptyState,
  ErrorBanner,
  LoadingSkeleton,
  NoteBanner,
  PageHeader,
  StatusPill,
  TechnicalDetails,
  formatIstTime,
  humanizeStatus,
  toneForStatus,
} from '../components/ui';
import { ObservabilityFilterBar, useTelemetryScope } from '../components/ObservabilityFilterBar';
import { useApplicationNames } from '../context/useApplicationNames';
import { applicationLabel } from '../presentation';
import { api } from '../services/api';
import type { ServiceRecord, TelemetryLogsResponse } from '../types/api';

interface ParsedLogRow {
  id: string;
  time: string;
  level: string;
  service: string;
  message: string;
  traceId?: string;
  labels: Record<string, string>;
  raw: string;
}

function parseEntry(entry: TelemetryLogsResponse['entries'][number], idx: number, fallbackService: string): ParsedLogRow {
  const ms = Math.floor(Number(entry.ts_ns) / 1e6);
  const time = Number.isFinite(ms) && ms > 0 ? formatIstTime(new Date(ms).toISOString()) : 'Not recorded';
  let parsed: Record<string, unknown> | null = null;
  try {
    parsed = JSON.parse(entry.line) as Record<string, unknown>;
  } catch {
    parsed = null;
  }
  const labels = entry.labels ?? {};
  const level = String(parsed?.level ?? parsed?.severity ?? labels.level ?? labels.severity ?? 'UNKNOWN').toUpperCase();
  const error = parsed?.error;
  const nestedMessage = error && typeof error === 'object' && 'message' in error ? error.message : undefined;
  const message = [parsed?.message, parsed?.msg, parsed?.body, nestedMessage, error]
    .find((value): value is string => typeof value === 'string' && value.trim().length > 0)
    ?? (parsed && typeof parsed === 'object' ? 'No message field in this structured log' : entry.line);
  const trace = parsed?.trace_id ?? labels.trace_id;
  const traceId = typeof trace === 'string' ? trace : undefined;
  return {
    id: `${entry.ts_ns}-${idx}`,
    time,
    level,
    service: String(parsed?.service ?? labels.service_name ?? labels.service ?? fallbackService),
    message,
    traceId,
    labels,
    raw: entry.line,
  };
}

export const LogsPage: React.FC = () => {
  const apps = useApplicationNames();
  const { queryWindow, resolveService, pinned, scopeQuery, scopeError, windowMin } = useTelemetryScope();
  const [services, setServices] = useState<ServiceRecord[]>([]);
  const service = resolveService(services);
  const [level, setLevel] = useState('ALL');
  const [query, setQuery] = useState('');
  const [logRes, setLogRes] = useState<TelemetryLogsResponse | null>(null);
  const [selectedRowId, setSelectedRowId] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const [refresh, setRefresh] = useState(0);
  const [error, setError] = useState<unknown>(null);

  const loadLogs = useCallback(
    async (signal?: AbortSignal) => {
      setLoading(true);
      setError(null);
      setLogRes(null);
      try {
        const svcList = await api.getServices(signal);
        if (signal?.aborted) return;
        setServices(svcList);
        const activeService = resolveService(svcList);
        if (!activeService || scopeError) return;
        const res = await api.getTelemetryLogs({
          ...queryWindow, service: activeService, level, limit: 100,
        }, signal);
        if (!signal?.aborted) setLogRes(res);
      } catch (err) {
        if (!signal?.aborted && !(err instanceof DOMException && err.name === 'AbortError')) {
          setError(err);
        }
      } finally {
        if (!signal?.aborted) setLoading(false);
      }
    },
    [queryWindow, resolveService, scopeError, level],
  );

  useEffect(() => {
    const controller = new AbortController();
    void loadLogs(controller.signal);
    return () => controller.abort();
  }, [loadLogs, refresh]);

  const rawRows = useMemo(
    () => (logRes?.entries ?? []).map((e, i) => parseEntry(e, i, service)),
    [logRes, service],
  );

  const rows = useMemo(() => {
    const q = query.trim().toLowerCase();
    if (!q) return rawRows;
    return rawRows.filter(
      (r) =>
        r.message.toLowerCase().includes(q) ||
        r.service.toLowerCase().includes(q) ||
        (r.traceId && r.traceId.toLowerCase().includes(q)),
    );
  }, [rawRows, query]);

  const selected = useMemo(
    () => rows.find((r) => r.id === selectedRowId) ?? rows[0] ?? null,
    [rows, selectedRowId],
  );

  const serviceAppMap = useMemo(() => {
    const m = new Map<string, string>();
    services.forEach((s) => m.set(s.logical_name, applicationLabel(s.app_id, apps)));
    return m;
  }, [services, apps]);

  function traceLink(traceId: string, targetService: string) {
    const params = new URLSearchParams(scopeQuery);
    params.set('service', pinned ? service : targetService);
    params.set('trace_id', traceId);
    return `/traces?${params}`;
  }

  return (
    <div className="space-y-5">
      <ObservabilityFilterBar
        services={services}
        observedAtUtc={logRes?.observed_at_utc}
        extraControls={
          <>
            <select
              aria-label="Filter logs by severity"
              value={level}
              onChange={(e) => setLevel(e.target.value)}
              className="rounded-[8px] border border-[#CBD5E1] bg-white px-2.5 py-1.5 text-[13px] text-[#0F172A]"
            >
              <option value="ALL">Severity: All</option>
              <option value="ERROR">Error only</option>
              <option value="WARNING">Warning only</option>
              <option value="INFO">Info only</option>
            </select>
            <input
              type="text"
              aria-label="Search loaded log messages or trace IDs"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="Search message, service, or trace ID..."
              className="min-w-[200px] rounded-[8px] border border-[#CBD5E1] bg-white px-3 py-1.5 text-[13px] text-[#0F172A]"
            />
          </>
        }
      />
      <PageHeader
        title="Application logs"
        subtitle="Read the message before the payload and jump to matching distributed traces when available."
        actions={
          <button
            type="button"
            disabled={loading}
            onClick={() => setRefresh((value) => value + 1)}
            className="inline-flex items-center gap-1.5 rounded-[8px] border border-[#CBD5E1] bg-white px-3 py-2 text-[13px] font-medium text-[#334155] hover:bg-[#F8FAFC]"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`} aria-hidden="true" />
            Refresh
          </button>
        }
      />

      {!pinned && !scopeError ? <NoteBanner label="Live query">
        {service || 'No service selected'} · Last {windowMin} minutes · Loki
      </NoteBanner> : null}

      {error ? <ErrorBanner error={error} onRetry={() => setRefresh((value) => value + 1)} /> : null}

      <div className="grid grid-cols-1 gap-4 xl:grid-cols-12">
        <Card className="xl:col-span-8">
          <CardHeader
            title="Log events"
            subtitle={logRes?.status === 'AVAILABLE' ? `Window ends ${formatIstTime(logRes.observed_at_utc)}` : undefined}
            right={
              <div className="flex items-center gap-2">
                <StatusPill
                  label={loading ? 'Loading' : error || logRes?.status === 'UNAVAILABLE' ? 'Unavailable' : !logRes ? 'No query' : rawRows.length ? humanizeStatus(logRes.status) : 'No data'}
                  tone={loading || !logRes && !error ? 'neutral' : error || logRes?.status === 'UNAVAILABLE' ? 'danger' : rawRows.length ? 'info' : 'warning'}
                />
                <span className="text-[12px] text-[#64748B] tabular-nums">{rows.length} shown</span>
              </div>
            }
          />
          {loading ? (
            <LoadingSkeleton rows={5} />
          ) : error || scopeError ? null : rows.length === 0 ? (
            <EmptyState
              title={
                logRes?.status === 'UNAVAILABLE'
                  ? 'Loki log backend unavailable'
                  : rawRows.length > 0
                    ? 'No logs matched your search filter'
                    : !service ? 'No services in this application' : 'No log events in this time window'
              }
              description={
                logRes?.status === 'UNAVAILABLE'
                  ? logRes.error || 'The Loki log proxy could not be reached. Missing logs are reported explicitly.'
                  : rawRows.length > 0
                    ? `${rawRows.length} log event(s) were returned by Loki, but none matched "${query}". Clear the search box to view them.`
                    : logRes ? `Loki returned no ${level === 'ALL' ? '' : `${level} `}events for ${service} in this window.` : 'Select an application with a monitored service.'
              }
            />
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left text-[13px]">
                <thead>
                  <tr className="border-b border-[#E2E8F0] text-[12px] font-medium text-[#64748B]">
                    <th className="px-4 py-2.5">Summary</th>
                    <th className="px-3 py-2.5">Application &amp; Service</th>
                    <th className="px-3 py-2.5">Severity</th>
                    <th className="px-4 py-2.5 text-right">Timestamp</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#F1F5F9]">
                  {rows.map((r) => {
                    const isSelected = selected?.id === r.id;
                    return (
                      <tr
                        key={r.id}
                        tabIndex={0}
                        aria-selected={isSelected}
                        onClick={() => setSelectedRowId(r.id)}
                        onKeyDown={(e) => {
                          if (e.key === 'Enter' || e.key === ' ') {
                            e.preventDefault();
                            setSelectedRowId(r.id);
                          }
                        }}
                        className={`cursor-pointer focus:outline-none focus:ring-2 focus:ring-inset focus:ring-[#1D4ED8] ${
                          isSelected ? 'bg-[#EFF6FF]/70' : 'hover:bg-[#F8FAFC]'
                        }`}
                      >
                        <td className="max-w-[360px] px-4 py-2.5 font-medium text-[#0F172A]">
                          <div className="truncate">{r.message}</div>
                        </td>
                        <td className="whitespace-nowrap px-3 py-2.5 text-[12.5px] text-[#334155]">
                          <div className="font-medium">{serviceAppMap.get(r.service) ?? 'Application unavailable'}</div>
                          <div className="font-mono text-[11.5px] text-[#64748B]">{r.service}</div>
                        </td>
                        <td className="px-3 py-2.5">
                          <StatusPill label={humanizeStatus(r.level)} tone={toneForStatus(r.level)} />
                        </td>
                        <td className="whitespace-nowrap px-4 py-2.5 text-right font-mono text-[11.5px] text-[#64748B] tabular-nums">
                          {r.time}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </Card>

        <Card className="xl:col-span-4">
          <CardHeader title="Log event details" subtitle="Readable summary first, original log payload below" />
          {!selected ? (
            <EmptyState title="No log event selected" description="Select any log row to inspect its summary and raw payload." />
          ) : (
            <div className="space-y-4 p-5">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <StatusPill label={humanizeStatus(selected.level)} tone={toneForStatus(selected.level)} />
                <span className="font-mono text-[11.5px] text-[#64748B]">{selected.time}</span>
              </div>

              <div>
                <p className="text-[12px] font-medium text-[#64748B]">
                  {serviceAppMap.get(selected.service) ?? 'Monitored service'} ·{' '}
                  <span className="font-mono">{selected.service}</span>
                </p>
                <p className="mt-1 rounded-[8px] border border-[#E2E8F0] bg-[#F8FAFC] p-3 text-[13px] font-medium text-[#0F172A]">
                  {selected.message}
                </p>
              </div>

              <div className="flex flex-col gap-1.5 text-[13px]">
                <Link
                  to={
                    selected.traceId
                      ? traceLink(selected.traceId, selected.service)
                      : `/traces?service=${encodeURIComponent(selected.service)}`
                  }
                  className="font-medium text-[#1D4ED8] hover:underline"
                >
                  {selected.traceId
                    ? `Check trace ${selected.traceId.slice(0, 12)}… →`
                    : 'Open distributed traces →'}
                </Link>
                <Link to="/rca" className="font-medium text-[#1D4ED8] hover:underline">
                  Open root cause analysis →
                </Link>
              </div>

              <TechnicalDetails label="Technical Details (original log & labels)">
                <div className="space-y-2 font-mono text-[11.5px]">
                  <div>service: {selected.service}</div>
                  <div>event_time: {selected.time}</div>
                  {selected.traceId ? <div>trace_id: {selected.traceId}</div> : null}
                  {Object.keys(selected.labels).length > 0 ? (
                    <div>labels: {JSON.stringify(selected.labels)}</div>
                  ) : null}
                  <pre className="overflow-x-auto whitespace-pre-wrap break-all rounded bg-white p-2 text-[#334155]">
                    {selected.raw}
                  </pre>
                </div>
              </TechnicalDetails>
            </div>
          )}
        </Card>
      </div>
    </div>
  );
};
