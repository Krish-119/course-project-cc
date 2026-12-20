import React, { useCallback, useEffect, useMemo, useState } from 'react';
import { Link, useNavigate, useParams } from 'react-router-dom';
import { RefreshCw, ShieldAlert } from 'lucide-react';
import {
  Card,
  CardHeader,
  EmptyState,
  ErrorBanner,
  LoadingSkeleton,
  NoteBanner,
  PageHeader,
  SectionSubNav,
  StatusPill,
  TechnicalDetails,
  formatIstTime,
  formatUtcTime,
  humanizeStatus,
  severityLabel,
  toneForStatus,
} from '../components/ui';
import { useIncidentsSubnav } from '../components/ObservabilityFilterBar';
import { useApplicationNames } from '../context/useApplicationNames';
import { actionLabel, applicationLabel, copy, incidentTitle, mechanismLabel } from '../presentation';
import { defaultIncidentId, incidentOptionLabel, loadIncidentInbox, latestDetection, troubleshootPath, useIncidentTargets } from '../incidentHelpers';
import { buildTroubleshootingGuide } from '../troubleshooting';
import { IncidentEvidenceTiming } from '../components/IncidentVisibility';
import { TraceWaterfall } from '../components/TraceWaterfall';
import { api } from '../services/api';
import type { AnalysisDetail, IncidentRecord, RemediationActionRecord } from '../types/api';

export const RcaPage: React.FC = () => {
  const { incidentId: routeIncidentId } = useParams<{ incidentId?: string }>();
  const apps = useApplicationNames();
  const navigate = useNavigate();
  const [incidents, setIncidents] = useState<IncidentRecord[]>([]);
  const selectedIncidentId = routeIncidentId ?? '';
  const [incidentDetail, setIncidentDetail] = useState<IncidentRecord | null>(null);
  const [analysis, setAnalysis] = useState<AnalysisDetail | null>(null);
  const [actions, setActions] = useState<RemediationActionRecord[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<unknown>(null);

  const loadData = useCallback(
    async (signal?: AbortSignal) => {
      setLoading(true);
      setError(null);
      try {
        const { items: enriched } = await loadIncidentInbox({}, signal);
        if (signal?.aborted) return;
        setIncidents(enriched);
        const activeId = routeIncidentId || defaultIncidentId(enriched);
        if (activeId && !routeIncidentId) {
          navigate(`/rca/${activeId}`, { replace: true });
          return;
        }

        if (!activeId) {
          setIncidentDetail(null);
          setAnalysis(null);
          setActions([]);
          return;
        }

        const [detail, actionList] = await Promise.all([
          api.getIncidentDetail(activeId, signal),
          api.getIncidentActions(activeId, signal).catch(() => []),
        ]);
        if (signal?.aborted) return;
        setIncidentDetail(detail.incident);
        setActions(actionList.length > 0 ? actionList : detail.actions ?? []);
        if (signal?.aborted) return;
        if (!enriched.some((item) => item.incident_id === activeId)) setIncidents([detail.incident, ...enriched]);
        const aid = detail.latest_analysis?.analysis_id ?? detail.incident.latest_analysis_id;
        if (detail.latest_analysis && detail.latest_analysis.ranked_candidates) {
          setAnalysis(detail.latest_analysis);
        } else if (aid) {
          const fullAnalysis = await api.getAnalysis(aid, signal);
          if (!signal?.aborted) setAnalysis(fullAnalysis);
        } else {
          setAnalysis(null);
        }
      } catch (err) {
        if (!signal?.aborted && !(err instanceof DOMException && err.name === 'AbortError')) {
          setError(err);
        }
      } finally {
        if (!signal?.aborted) setLoading(false);
      }
    },
    [routeIncidentId, navigate],
  );

  useEffect(() => {
    const controller = new AbortController();
    void loadData(controller.signal);
    return () => controller.abort();
  }, [loadData]);

  const currentIncident = useMemo(
    () => incidentDetail?.incident_id === selectedIncidentId
      ? incidentDetail : incidents.find((i) => i.incident_id === selectedIncidentId) ?? null,
    [incidentDetail, incidents, selectedIncidentId],
  );
  const guide = currentIncident && !loading && !error
    ? buildTroubleshootingGuide({ incident: currentIncident, analysis, apps }) : null;

  const supportingIds = useMemo(
    () => new Set(analysis?.ranked_candidates?.[0]?.supporting_evidence_ids ?? []),
    [analysis],
  );
  const contradictingIds = useMemo(
    () => new Set(analysis?.ranked_candidates?.[0]?.contradicting_evidence_ids ?? []),
    [analysis],
  );

  const targets = useIncidentTargets(currentIncident?.app_id);
  const primaryAction = actions.find((action) => action.incident_id === selectedIncidentId && targets.matches(action.target_workload)) ?? null;
  const sev = severityLabel(currentIncident?.severity);
  const incidentsSubnav = useIncidentsSubnav();

  return (
    <div className="space-y-5">
      <SectionSubNav items={incidentsSubnav} label="Incident section navigation" />
      <PageHeader
        title="Root cause & evidence"
        subtitle={
          currentIncident
            ? `${incidentTitle(currentIncident, apps)} · Detected ${formatIstTime(latestDetection(currentIncident))}`
            : 'See why each cause is ranked and inspect supporting vs contradicting evidence.'
        }
        actions={
          <>
            {incidents.length > 0 ? (
              <select
                aria-label="Select incident for RCA"
                value={selectedIncidentId}
                onChange={(e) => navigate(`/rca/${e.target.value}`)}
                className="rounded-[8px] border border-[#CBD5E1] bg-white px-3 py-2 text-[13px] text-[#0F172A]"
              >
                {incidents.map((inc) => (
                  <option key={inc.incident_id} value={inc.incident_id}>
                    {incidentOptionLabel(inc, apps)}
                  </option>
                ))}
              </select>
            ) : null}
            <button
              type="button"
              onClick={() => void loadData()}
              className="inline-flex items-center gap-1.5 rounded-[8px] border border-[#CBD5E1] bg-white px-3 py-2 text-[13px] font-medium text-[#334155] hover:bg-[#F8FAFC]"
            >
              <RefreshCw className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`} aria-hidden="true" />
              Refresh
            </button>
            {currentIncident ? (
              <Link
                to={troubleshootPath(currentIncident.incident_id)}
                className="inline-flex items-center rounded-[8px] bg-[#1E3A5F] px-4 py-2 text-[13px] font-semibold text-white hover:bg-[#162C49]"
              >
                Troubleshoot this incident
              </Link>
            ) : null}
          </>
        }
      />

      <NoteBanner>
        Mark the diagnosis suspected, confirmed, or inconclusive. Separate observed symptoms from ranked causes and check what contradicts the leading cause. Ranking scores are not calibrated probabilities.
      </NoteBanner>

      {error ? <ErrorBanner error={error} onRetry={() => void loadData()} /> : null}

      {currentIncident ? (
        <div className="flex flex-wrap items-center gap-2 text-[12.5px] text-[#64748B]">
          <StatusPill label={sev.text} tone={sev.tone} />
          <StatusPill label={humanizeStatus(currentIncident.status)} tone={toneForStatus(currentIncident.status)} />
          <span>
            Affected operation: <strong className="font-mono text-[#0F172A]" title={currentIncident.operation}>{currentIncident.operation === 'continuous-observer' ? copy.observer : currentIncident.operation}</strong>
          </span>
          <span>|</span>
          <span>{applicationLabel(currentIncident.app_id, apps)}</span>
        </div>
      ) : null}

      {currentIncident && !loading && !error ? <>
        <IncidentEvidenceTiming incident={currentIncident} analysis={analysis} />
        <div className="flex flex-wrap gap-4 text-[13px] font-medium text-[#1D4ED8]">
          <Link className="hover:underline" to={`/investigation/${selectedIncidentId}`}>AI investigation</Link>
          <Link className="hover:underline" to={`/remediation/${selectedIncidentId}`}>Recommended fixes</Link>
          <Link className="hover:underline" to={`/history/${selectedIncidentId}`}>Recovery history</Link>
        </div>
      </> : null}
      {guide ? (
        <Card className="space-y-2 p-5 text-[13px] text-[#334155]">
          <h2 className="text-[15px] font-semibold text-[#0F172A]">What happened</h2>
          <p>{guide.whatHappened}</p>
          <p>{guide.whyItHappened}</p>
          {guide.observations.length ? (
            <ul className="list-disc space-y-1 pl-5">
              {guide.observations.map((fact, index) => <li key={index}>{fact}</li>)}
            </ul>
          ) : null}
        </Card>
      ) : null}
      {!loading && !error && analysis?.decision === 'INSUFFICIENT_EVIDENCE' ? (
        <div role="alert" className="rounded-[10px] border border-[#FDE68A] bg-[#FFFBEB] p-4 text-[#92400E]">
          <div className="flex items-center gap-2 text-[14px] font-semibold">
            <ShieldAlert className="h-4 w-4 shrink-0" aria-hidden="true" />
            <span>Cause still unknown</span>
          </div>
          <p className="mt-1 text-[13px]">
            Gather more evidence before choosing a corrective action.
          </p>
          {analysis.abstention_reasons && analysis.abstention_reasons.length > 0 ? (
            <TechnicalDetails label="Diagnosis checks"><ul className="mt-2 list-disc pl-5 text-[12.5px]">
              {analysis.abstention_reasons.map((r) => (
                <li key={r}>{r}</li>
              ))}
            </ul></TechnicalDetails>
          ) : null}
        </div>
      ) : null}

      {loading ? (
        <Card>
          <LoadingSkeleton rows={5} />
        </Card>
      ) : error ? (
        <Card>
          <EmptyState
            title="Root cause analysis unavailable"
            description="Operations API is unreachable; diagnostic candidates and evidence snapshots are unknown."
          />
        </Card>
      ) : !analysis ? (
        <Card>
          <EmptyState
            title="No completed root cause analysis available"
            description="Select an incident with a completed analysis run or trigger analysis from the Incident Workspace."
          />
        </Card>
      ) : (
        <>
          <div className="grid grid-cols-1 gap-4 xl:grid-cols-12">
            {/* Left column: Probable Underlying Cause + Correlated Evidence */}
            <div className="space-y-4 xl:col-span-7">
              <Card>
                <CardHeader
                  title="From observed problem to suspected cause"
                  right={
                    <StatusPill
                      label={analysis.decision === 'DIAGNOSED' ? 'Suspected' : 'Inconclusive'}
                      tone={analysis.decision === 'DIAGNOSED' ? 'info' : 'warning'}
                    />
                  }
                />
                <div className="space-y-4 p-5">
                  <div className="rounded-[8px] border-l-[3px] border-[#1E3A5F] bg-[#F8FAFC] p-4">
                    <p className="text-[11px] font-semibold uppercase tracking-[0.06em] text-[#64748B]">
                      Leading hypothesis
                    </p>
                    <h3 className="mt-1 text-[20px] font-semibold text-[#0F172A]">
                      {mechanismLabel(analysis.causal_chain.failure_mechanism)}
                    </h3>
                    <p className="mt-1.5 text-[13.5px] leading-relaxed text-[#475569]">
                      {analysis.causal_chain.probable_underlying_cause}
                    </p>
                  </div>

                  <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
                    <div>
                      <p className="text-[12px] text-[#64748B]">Observed problem</p>
                      <p className="mt-0.5 font-semibold text-[#0F172A]">{currentIncident ? incidentTitle(currentIncident, apps) : analysis.causal_chain.symptom}</p>
                    </div>
                    <div>
                      <p className="text-[12px] text-[#64748B]">Affected component</p>
                      <p className="mt-0.5 font-semibold text-[#0F172A]">{analysis.causal_chain.affected_component}</p>
                    </div>
                    <div>
                      <p className="text-[12px] text-[#64748B]">Likely origin</p>
                      <p className="mt-0.5 font-semibold text-[#0F172A]">
                        {analysis.causal_chain.originating_component || 'Unresolved'}
                      </p>
                    </div>
                    <div>
                      <p className="text-[12px] text-[#64748B]">Evidence coverage</p>
                      <p className="mt-0.5 font-semibold text-[#0F172A] tabular-nums">
                        {analysis.ranked_candidates[0] ? `${analysis.ranked_candidates[0].corroborating_modalities} supporting sources · ${Math.round(analysis.ranked_candidates[0].coverage * 100)}% coverage` : 'Unavailable'}
                      </p>
                    </div>
                  </div>
                  {currentIncident ? <Link className="inline-block font-medium text-[#1D4ED8] hover:underline" to={`/incidents/${currentIncident.incident_id}`}>Open incident evidence and next steps</Link> : null}
                </div>
              </Card>

              <Card>
                <CardHeader
                  title="Correlated evidence"
                  right={
                    <span className="font-mono text-[12px] text-[#64748B]">
                      Frozen {formatUtcTime(analysis.analysis_cutoff_utc)}
                    </span>
                  }
                />
                {!analysis.evidence_items || analysis.evidence_items.length === 0 ? (
                  <EmptyState
                    title="No evidence items listed"
                    description="Correlated metrics, logs, traces, and DB wait snapshots appear here once populated by Context Builder."
                  />
                ) : (
                  <div className="overflow-x-auto">
                    <table className="w-full text-left text-[13.5px]">
                      <thead>
                        <tr className="border-b border-[#E2E8F0] text-[12px] font-medium text-[#64748B]">
                          <th className="px-5 py-2.5">Signal</th>
                          <th className="px-4 py-2.5">Observation</th>
                          <th className="px-4 py-2.5">Role</th>
                          <th className="px-5 py-2.5 text-right">Reference</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-[#F1F5F9]">
                        {analysis.evidence_items.map((ev) => {
                          const isContra = contradictingIds.has(ev.evidence_id);
                          const isSupport = supportingIds.has(ev.evidence_id);
                          return (
                            <tr key={ev.evidence_id} className="hover:bg-[#F8FAFC]">
                              <td className="px-5 py-3 capitalize text-[#334155]">{ev.modality}</td>
                              <td className="px-4 py-3 text-[#0F172A]">
                                <span className="font-medium">{ev.measure}:</span>{' '}
                                <span className="font-mono text-[12.5px]">{ev.value_text ?? '—'}</span>{' '}
                                <span className="text-[#64748B]">{ev.unit}</span>
                              </td>
                              <td className="px-4 py-3">
                                {isContra ? (
                                  <StatusPill label="Contradicting" tone="danger" />
                                ) : isSupport ? (
                                  <StatusPill label="Supporting" tone="healthy" />
                                ) : (
                                  <StatusPill label="Context" tone="neutral" />
                                )}
                              </td>
                              <td className="px-5 py-3 text-right font-mono text-[12.5px] text-[#1D4ED8]">
                                {ev.evidence_id}
                              </td>
                            </tr>
                          );
                        })}
                      </tbody>
                    </table>
                  </div>
                )}
              </Card>
            </div>

            {/* Right column: Competing Hypotheses + Request Trace Waterfall */}
            <div className="space-y-4 xl:col-span-5">
              <Card>
                <CardHeader
                  title={copy.rankedCauses}
                  right={
                    <TechnicalDetails>
                      model: {analysis.model_version_id}
                      {analysis.if_backend ? ` · IF: ${analysis.if_backend}` : ''}
                      <p>Analysis ID {analysis.analysis_id} · Mechanism {analysis.causal_chain.failure_mechanism}</p>
                      <p>SHA-256 {analysis.context_digest}</p>
                    </TechnicalDetails>
                  }
                />
                <div className="space-y-4 p-5">
                  {analysis.ranked_candidates.map((cand) => (
                    <div key={`${cand.component_uid}-${cand.mechanism_id}`} className="space-y-1.5">
                      <div className="flex items-center justify-between gap-2">
                        <div className="min-w-0">
                          <p className="text-[13.5px] font-semibold text-[#0F172A]">{mechanismLabel(cand.mechanism_id)}</p>
                          <p className="text-[12px] text-[#64748B]">{cand.component_uid}</p>
                        </div>
                        <div className="flex shrink-0 items-center gap-2">
                          <span className="font-mono text-[12.5px] font-semibold text-[#0F172A] tabular-nums">
                            {cand.ranking_score.toFixed(4)}
                          </span>
                          <StatusPill
                            label={`Rank ${cand.rank_pos}`}
                            tone={cand.rank_pos === 1 ? 'info' : 'neutral'}
                          />
                        </div>
                      </div>
                      <div className="h-2 w-full rounded-full bg-[#F1F5F9]">
                        <div
                          className={`h-2 rounded-full ${cand.rank_pos === 1 ? 'bg-[#3B6EA5]' : 'bg-[#94A3B8]'}`}
                          style={{ width: `${Math.min(100, Math.max(4, cand.ranking_score * 100))}%` }}
                        />
                      </div>
                      <p className="text-[12px] text-[#64748B]">
                        {cand.rationale || `${cand.corroborating_modalities} supporting evidence sources · ${cand.contradicting_evidence_ids.length} conflicting references`}
                      </p>
                      <TechnicalDetails>
                        <p>{cand.mechanism_id} · ranking_score {cand.ranking_score} · rule score {cand.rule_score ?? 'Unavailable'} · contradiction score {cand.contradiction_score}</p>
                        <p>Supporting references {cand.supporting_evidence_ids.join(', ') || 'None recorded'}</p>
                        <p>Conflicting references {cand.contradicting_evidence_ids.join(', ') || 'None recorded'}</p>
                      </TechnicalDetails>
                    </div>
                  ))}
                  <p className="border-t border-[#F1F5F9] pt-3 text-[12px] font-medium text-[#64748B]">
                    The ranker uses the score to order possible causes. Ranking scores are not calibrated probabilities.
                  </p>
                </div>
              </Card>

              <Card>
                <CardHeader
                  title={
                    analysis.representative_trace
                      ? `Request trace · ${Math.round(analysis.representative_trace.total_duration_ms)} ms`
                      : 'Request trace'
                  }
                  right={
                    <Link to="/traces" className="text-[12.5px] font-medium text-[#1D4ED8] hover:underline">
                      Open traces ›
                    </Link>
                  }
                />
                <div className="p-5">
                  {analysis.representative_trace && analysis.representative_trace.spans.length > 0 ? (
                    <TraceWaterfall
                      traceId={analysis.representative_trace.trace_id}
                      totalDurationMs={analysis.representative_trace.total_duration_ms}
                      spans={analysis.representative_trace.spans}
                      compact
                    />
                  ) : (
                    <EmptyState
                      title="No representative trace attached"
                      description="When Tempo spans are captured for the incident window, db.pool.acquire (amber) vs. db.sql.execute (green) bars render here."
                    />
                  )}
                </div>
              </Card>
            </div>
          </div>

          {/* Proposed Correction Strip */}
          <Card className="px-5 py-4">
            {primaryAction ? (
              <div className="flex flex-wrap items-center justify-between gap-4">
                <div>
                  <p className="text-[14px] font-semibold text-[#0F172A]">
                    Proposed correction · {actionLabel(primaryAction.action_type)}
                  </p>
                  <p className="mt-0.5 text-[12.5px] text-[#64748B]">
                    Target: {primaryAction.target_namespace}/{primaryAction.target_workload} · executes only after pool
                    budget, revision, and policy checks pass.
                  </p>
                </div>
                <div className="flex items-center gap-3">
                  <StatusPill label={humanizeStatus(primaryAction.state)} tone={toneForStatus(primaryAction.state)} />
                  <Link
                    to={`/remediation/${currentIncident?.incident_id ?? ''}`}
                    className="rounded-[8px] bg-[#1E3A5F] px-3.5 py-2 text-[13px] font-semibold text-white hover:bg-[#162C49]"
                  >
                    Inspect action
                  </Link>
                </div>
              </div>
            ) : (
              <div className="flex flex-wrap items-center justify-between gap-2 text-[13px] text-[#64748B]">
                <span>
                  No automated correction proposed for this analysis (observe-only, abstained, or non-auto mechanism).
                </span>
              </div>
            )}
          </Card>
        </>
      )}
    </div>
  );
};
