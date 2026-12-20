import React, { useCallback, useEffect, useMemo, useState } from 'react';
import { Link, useSearchParams } from 'react-router-dom';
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
  formatMs,
  formatUtcTime,
  humanizeStatus,
  toneForStatus,
} from '../components/ui';
import { ObservabilityFilterBar, useTelemetryScope } from '../components/ObservabilityFilterBar';
import { TraceWaterfall } from '../components/TraceWaterfall';
import { api } from '../services/api';
import type { AnalysisDetail, IncidentRecord, ServiceRecord, TelemetryTracesResponse } from '../types/api';
import { readableSpanOperation } from './pagePresentation';

function formatUnixNano(nanoStr?: string): string {
  if (!nanoStr) return '—';
  const ms = Math.floor(Number(nanoStr) / 1e6);
  if (!Number.isFinite(ms) || ms <= 0) return '—';
  return formatUtcTime(new Date(ms).toISOString());
}

export const TracesPage: React.FC = () => {
  const [searchParams, setSearchParams] = useSearchParams();
  const linkedTraceId = searchParams.get('trace_id') ?? '';
  const { queryWindow, resolveService, incidentId, pinned, scopeError, windowMin } = useTelemetryScope();

  const [services, setServices] = useState<ServiceRecord[]>([]);
  const service = resolveService(services);
  const [minDuration, setMinDuration] = useState(0);
  const [traceRes, setTraceRes] = useState<TelemetryTracesResponse | null>(null);
  const [savedAnalyses, setSavedAnalyses] = useState<Array<{ incident: IncidentRecord; analysis: AnalysisDetail }>>([]);
  const firstSummary = traceRes?.traces?.[0];
  const selectedTraceId = linkedTraceId || firstSummary?.traceID || firstSummary?.trace_id || '';
  const [selectedSpanIdx, setSelectedSpanIdx] = useState(0);
  const [loadingSpans, setLoadingSpans] = useState(false);
  const [spanSearchDone, setSpanSearchDone] = useState(false);
  const [spanSearchError, setSpanSearchError] = useState(false);
  const [loading, setLoading] = useState(true);
  const [refresh, setRefresh] = useState(0);
  const [error, setError] = useState<unknown>(null);

  const loadTraces = useCallback(
    async (signal?: AbortSignal) => {
      setLoading(true);
      setError(null);
      setTraceRes(null);
      try {
        const svcList = await api.getServices(signal);
        if (signal?.aborted) return;
        setServices(svcList);
        const activeService = resolveService(svcList);
        if (!activeService || scopeError) return;
        const res = await api.getTelemetryTraces({
          ...queryWindow, service: activeService, min_duration_ms: minDuration, limit: 25,
        }, signal);
        if (!signal?.aborted) setTraceRes(res);
      } catch (err) {
        if (!signal?.aborted && !(err instanceof DOMException && err.name === 'AbortError')) {
          setError(err);
        }
      } finally {
        if (!signal?.aborted) setLoading(false);
      }
    },
    [queryWindow, resolveService, scopeError, minDuration],
  );

  useEffect(() => {
    const controller = new AbortController();
    void loadTraces(controller.signal);
    return () => controller.abort();
  }, [loadTraces, refresh]);

  async function loadSavedSpans() {
    setLoadingSpans(true);
    setSpanSearchError(false);
    try {
      const recent = incidentId
        ? { items: [(await api.getIncidentDetail(incidentId)).incident] }
        : await api.getIncidents({ limit: 20 });
      const withAnalysis = recent.items.filter((item) => item.latest_analysis_id).slice(0, 8);
      const analyses = await Promise.all(withAnalysis.map(async (incident) => {
        try {
          const analysis = await api.getAnalysis(incident.latest_analysis_id!);
          return { incident, analysis };
        } catch {
          setSpanSearchError(true);
          return null;
        }
      }));
      setSavedAnalyses(analyses.filter((item): item is { incident: IncidentRecord; analysis: AnalysisDetail } => item !== null));
      setSpanSearchDone(true);
    } catch {
      setSpanSearchError(true);
    } finally {
      setLoadingSpans(false);
    }
  }

  const selectTrace = (traceId: string) => {
    setSelectedSpanIdx(0);
    const next = new URLSearchParams(searchParams);
    if (traceId) {
      next.set('trace_id', traceId);
    } else {
      next.delete('trace_id');
    }
    setSearchParams(next, { replace: true });
  };

  const selectedSummary = useMemo(
    () => (traceRes?.traces ?? []).find((t) => (t.traceID || t.trace_id) === selectedTraceId) ?? null,
    [traceRes, selectedTraceId],
  );

  // Match representative_trace.trace_id strictly and exactly — never substitute an unrelated latest trace.
  const matchedIncidentAnalysis = useMemo(() => {
    if (!selectedTraceId) return null;
    return (
      savedAnalyses.find(
        ({ incident, analysis }) => (!incidentId || incident.incident_id === incidentId) && analysis.representative_trace?.trace_id === selectedTraceId,
      ) ?? null
    );
  }, [incidentId, savedAnalyses, selectedTraceId]);

  const matchedTrace = matchedIncidentAnalysis?.analysis.representative_trace ?? null;
  const selectedSpan = matchedTrace?.spans?.[selectedSpanIdx] ?? null;

  return (
    <div className="space-y-5">
      <ObservabilityFilterBar
        services={services}
        observedAtUtc={traceRes?.observed_at_utc}
        extraControls={
          <select
            aria-label="Minimum duration filter"
            value={minDuration}
            onChange={(e) => setMinDuration(Number(e.target.value))}
            className="rounded-[8px] border border-[#CBD5E1] bg-white px-2.5 py-1.5 text-[13px] text-[#0F172A]"
          >
            <option value={0}>Duration: All</option>
            <option value={250}>Duration: &gt; 250 ms</option>
            <option value={500}>Duration: &gt; 500 ms</option>
          </select>
        }
      />
      <PageHeader
        title="Distributed traces"
        subtitle="See where a request spent its time, and inspect exact span waterfalls only when actual spans exist."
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
        {service || 'No service selected'} · Last {windowMin} minutes · Tempo
      </NoteBanner> : null}

      {error ? <ErrorBanner error={error} onRetry={() => setRefresh((value) => value + 1)} /> : null}

      <div className="grid grid-cols-1 gap-4 xl:grid-cols-12">
        {/* Matching trace summaries from Tempo proxy */}
        <Card className="xl:col-span-5">
          <CardHeader
            title="Trace summaries (Tempo proxy)"
            subtitle={traceRes?.status === 'AVAILABLE' ? `Window ends ${formatUtcTime(traceRes.observed_at_utc)}` : undefined}
            right={
              <StatusPill
                label={loading ? 'Loading' : error || traceRes?.status === 'UNAVAILABLE' ? 'Unavailable' : !traceRes ? 'No query' : traceRes.traces.length ? humanizeStatus(traceRes.status) : 'No data'}
                tone={loading || !traceRes && !error ? 'neutral' : error || traceRes?.status === 'UNAVAILABLE' ? 'danger' : traceRes?.traces.length ? 'info' : 'warning'}
              />
            }
          />
          {loading ? (
            <LoadingSkeleton rows={4} />
          ) : error || scopeError ? null : !traceRes?.traces || traceRes.traces.length === 0 ? (
            <EmptyState
              title={traceRes?.status === 'UNAVAILABLE' ? 'Tempo trace backend unavailable' : !service ? 'No services in this application' : 'No matching traces returned'}
              description={
                traceRes?.error ||
                (traceRes ? 'Tempo returned no traces matching this service, time window, and duration filter.' : 'Select an application with a monitored service.')
              }
            />
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left text-[13px]">
                <thead>
                  <tr className="border-b border-[#E2E8F0] text-[12px] font-medium text-[#64748B]">
                    <th className="px-4 py-2.5">Request</th>
                    <th className="px-3 py-2.5">Root service &amp; operation</th>
                    <th className="px-4 py-2.5 text-right">Duration</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#F1F5F9]">
                  {traceRes.traces.map((t, i) => {
                    const tid = t.traceID || t.trace_id || '';
                    const isSelected = Boolean(tid) && selectedTraceId === tid;
                    const hasSavedSpans = savedAnalyses.some(
                      ({ analysis }) => analysis.representative_trace?.trace_id === tid && analysis.representative_trace.spans.length > 0,
                    );
                    return (
                      <tr
                        key={tid || i}
                        onClick={() => tid && selectTrace(tid)}
                        className={`cursor-pointer ${isSelected ? 'bg-[#EFF6FF]' : 'hover:bg-[#F8FAFC]'}`}
                      >
                        <td className="px-4 py-2.5">
                          <button
                            type="button"
                            onClick={(e) => {
                              e.stopPropagation();
                              if (tid) selectTrace(tid);
                            }}
                            aria-pressed={isSelected}
                            className="rounded px-1 py-0.5 text-left font-mono text-[12px] font-semibold text-[#1D4ED8] hover:underline focus:outline-none focus:ring-2 focus:ring-[#1D4ED8]"
                          >
                            {t.rootTraceName || 'Unnamed request'}
                          </button>
                          {hasSavedSpans ? (
                            <div className="mt-0.5 text-[11px] font-medium text-[#166534]">Saved spans</div>
                          ) : null}
                        </td>
                        <td className="max-w-[200px] px-3 py-2.5 text-[#334155]">
                          <div className="truncate font-mono text-[11px] text-[#64748B]">{t.rootServiceName || service}</div>
                        </td>
                        <td className="px-4 py-2.5 text-right font-mono text-[12px] text-[#0F172A] tabular-nums">
                          {formatMs(t.durationMs)}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </Card>

        {/* Selected Trace Metadata + Exact Waterfall Match */}
        <Card className="xl:col-span-7">
          <CardHeader
            title="Request journey"
            subtitle="Inspect the request summary and look for matching saved spans."
            right={
              matchedTrace ? (
                <StatusPill label={`${matchedTrace.spans.length} spans matched`} tone="healthy" />
              ) : selectedTraceId && spanSearchDone ? (
                <StatusPill label="Summary only" tone="warning" />
              ) : null
            }
          />
          <div className="space-y-4 p-5">
            {selectedSummary || selectedTraceId ? (
              <dl className="grid grid-cols-1 gap-3 rounded-[8px] border border-[#E2E8F0] bg-[#F8FAFC] p-3.5 text-[12.5px] sm:grid-cols-2">
                <div>
                  <dt className="text-[#64748B]">Root service &amp; operation</dt>
                  <dd className="mt-0.5 font-medium text-[#0F172A]">
                    {selectedSummary?.rootServiceName || service} · {selectedSummary?.rootTraceName || 'Not provided by proxy'}
                  </dd>
                </div>
                <div>
                  <dt className="text-[#64748B]">Start time (UTC)</dt>
                  <dd className="mt-0.5 font-mono text-[#334155]">
                    {formatUnixNano(selectedSummary?.startTimeUnixNano)}
                  </dd>
                </div>
                <div>
                  <dt className="text-[#64748B]">Summary duration</dt>
                  <dd className="mt-0.5 font-mono font-semibold text-[#0F172A] tabular-nums">
                    {formatMs(selectedSummary?.durationMs ?? matchedTrace?.total_duration_ms)}
                  </dd>
                </div>
              </dl>
            ) : null}
            {selectedTraceId ? <TechnicalDetails label="Technical Details (trace ID)">{selectedTraceId}</TechnicalDetails> : null}

            {matchedTrace && matchedTrace.spans.length > 0 ? (
              <div className="space-y-3">
                {matchedIncidentAnalysis ? (
                  <p className="text-[12.5px] text-[#475569]">
                    Matched saved span waterfall from{' '}
                    <Link
                      to={`/incidents/${matchedIncidentAnalysis.incident.incident_id}`}
                      className="font-semibold text-[#1D4ED8] hover:underline"
                    >
                      incident {matchedIncidentAnalysis.incident.incident_id.slice(0, 12)}
                    </Link>
                    . Click any span bar below to inspect its service, operation, and evidence ID.
                  </p>
                ) : null}
                <TraceWaterfall
                  traceId={matchedTrace.trace_id}
                  totalDurationMs={matchedTrace.total_duration_ms}
                  spans={matchedTrace.spans}
                  selectedSpanIndex={selectedSpanIdx}
                  onSelectSpan={setSelectedSpanIdx}
                />
              </div>
            ) : selectedTraceId ? (
              <div className="space-y-2 text-[13px] text-[#475569]">
                <p>{spanSearchError ? 'Some saved analyses are unavailable.' : spanSearchDone
                  ? 'No matching spans were found in recent incident evidence.'
                  : 'Look up recent incident evidence to see whether it contains this request’s spans.'}</p>
                <button type="button" onClick={() => void loadSavedSpans()} disabled={loadingSpans}
                  className="rounded-[8px] border border-[#CBD5E1] px-3 py-1.5 font-medium text-[#1E3A5F] disabled:opacity-50">
                  {loadingSpans ? 'Looking up spans…' : 'Find saved spans'}
                </button>
              </div>
            ) : (
              <EmptyState
                title="No trace selected"
                description="Select a trace summary on the left (using mouse or keyboard Enter/Space) to inspect its metadata and any matching saved spans."
              />
            )}
          </div>
        </Card>
      </div>

      <div className="grid grid-cols-1 gap-4 xl:grid-cols-2">
        <Card>
          <CardHeader
            title={selectedSpan ? `Selected span · ${readableSpanOperation(selectedSpan.operation)}` : 'Selected span'}
          />
          {!selectedSpan ? (
            <EmptyState
              title="No span selected"
              description="When an exact matching span waterfall is loaded above, click any span bar to inspect its details."
            />
          ) : (
            <div className="space-y-3 p-5">
              <dl className="divide-y divide-[#F1F5F9] text-[13px]">
                <div className="flex justify-between py-2">
                  <dt className="text-[#64748B]">Meaning</dt>
                  <dd className="font-medium text-[#0F172A]">{readableSpanOperation(selectedSpan.operation)}</dd>
                </div>
                <div className="flex justify-between py-2">
                  <dt className="text-[#64748B]">Service</dt>
                  <dd className="font-mono font-medium text-[#0F172A]">{selectedSpan.service}</dd>
                </div>
                <div className="flex justify-between py-2">
                  <dt className="text-[#64748B]">Duration</dt>
                  <dd className="font-mono font-semibold text-[#0F172A] tabular-nums">
                    {formatMs(selectedSpan.duration_ms)}
                  </dd>
                </div>
                <div className="flex justify-between py-2">
                  <dt className="text-[#64748B]">Span status</dt>
                  <dd>
                    <StatusPill label={humanizeStatus(selectedSpan.status || 'UNKNOWN')} tone={toneForStatus(selectedSpan.status || 'UNKNOWN')} />
                  </dd>
                </div>
              </dl>
              <TechnicalDetails label="Technical Details (span identifiers)">
                <div className="space-y-1 font-mono text-[11.5px]">
                  <div>operation: {selectedSpan.operation}</div>
                  <div>start_offset_ms: {selectedSpan.start_offset_ms} ms</div>
                  <div>evidence_id: {selectedSpan.evidence_id || '—'}</div>
                  <div>span_id: {selectedSpan.span_id || '—'}</div>
                </div>
              </TechnicalDetails>
            </div>
          )}
        </Card>

        <Card>
          <CardHeader title="How to read trace spans" />
          <div className="space-y-2.5 p-5 text-[13px] text-[#475569]">
            <p>
              A long <span className="font-mono text-[#92400E]">db.pool.acquire</span> wait paired with fast{' '}
              <span className="font-mono text-[#166534]">db.sql.execute</span> and zero blocked PostgreSQL sessions
              points to client connection pool exhaustion, while long SQL execution with active DB lock waiters points
              to database lock contention.
            </p>
            <div className="flex flex-wrap gap-4 pt-1">
              <Link to="/logs" className="font-medium text-[#1D4ED8] hover:underline">
                View correlated logs →
              </Link>
              <Link to="/rca" className="font-medium text-[#1D4ED8] hover:underline">
                View root cause analysis →
              </Link>
            </div>
          </div>
        </Card>
      </div>
    </div>
  );
};
