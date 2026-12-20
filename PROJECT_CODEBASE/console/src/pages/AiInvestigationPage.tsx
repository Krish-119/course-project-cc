import React, { useCallback, useEffect, useState } from 'react';
import { Link, useNavigate, useParams } from 'react-router-dom';
import { AlertTriangle, ArrowRight, CheckCircle2, ExternalLink, RefreshCw, Shield } from 'lucide-react';
import {
  Card,
  CardHeader,
  EmptyState,
  ErrorBanner,
  LoadingSkeleton,
  NoteBanner,
  PageHeader,
  RecoveryWorkflowStrip,
  SectionSubNav,
  StatusPill,
  TechnicalDetails,
  toneForStatus,
} from '../components/ui';
import { useIncidentsSubnav } from '../components/ObservabilityFilterBar';
import { useApplicationNames } from '../context/useApplicationNames';
import { incidentTitle, mechanismLabel, readableIdentifier, statusLabel } from '../presentation';
import { IncidentEvidenceTiming } from '../components/IncidentVisibility';
import { defaultIncidentId, incidentOptionLabel, knowledgeCitationPath, loadIncidentInbox } from '../incidentHelpers';
import { api } from '../services/api';
import type { AnalysisDetail, IncidentRecord } from '../types/api';

export const AiInvestigationPage: React.FC = () => {
  const { incidentId: routeIncidentId } = useParams<{ incidentId?: string }>();
  const apps = useApplicationNames();
  const navigate = useNavigate();
  const [incidents, setIncidents] = useState<IncidentRecord[]>([]);
  const selectedIncidentId = routeIncidentId ?? '';
  const [incident, setIncident] = useState<IncidentRecord | null>(null);
  const [analysis, setAnalysis] = useState<AnalysisDetail | null>(null);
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
          navigate(`/investigation/${activeId}`, { replace: true });
          return;
        }

        if (!activeId) {
          setAnalysis(null);
          return;
        }
        const detail = await api.getIncidentDetail(activeId, signal);
        if (signal?.aborted) return;
        if (!enriched.some((item) => item.incident_id === activeId)) setIncidents([detail.incident, ...enriched]);
        setIncident(detail.incident);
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

  const inv = analysis?.agent_investigation;
  const isCompleted = inv?.agent_status === 'COMPLETED';
  const hypotheses = inv?.hypotheses ?? inv?.hypotheses_json ?? [];
  const incidentsSubnav = useIncidentsSubnav();

  return (
    <div className="space-y-5">
      <SectionSubNav items={incidentsSubnav} label="Incident section navigation" />
      <PageHeader
        title="AI investigation"
        subtitle={incident ? incidentTitle(incident, apps) : "See what Ollama recommends and why."}
        actions={
          <>
            {incidents.length > 0 ? (
              <select
                aria-label="Select incident for AI investigation"
                value={selectedIncidentId}
                onChange={(e) => navigate(`/investigation/${e.target.value}`)}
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
          </>
        }
      />

      <NoteBanner>
        Ollama can explain and propose only. The app still shows the rules-based diagnosis when Ollama is unavailable.
      </NoteBanner>

      {error ? <ErrorBanner error={error} onRetry={() => void loadData()} /> : null}

      {incident && !loading && !error ? <>
        <IncidentEvidenceTiming incident={incident} analysis={analysis} />
        <RecoveryWorkflowStrip activeStage="evidence" completedStages={['detect']} note="Read-only AI explanation" />
        <Link to={`/incidents/${selectedIncidentId}#ai-investigation`} className="inline-block text-[13px] font-medium text-[#1D4ED8] hover:underline">Open investigation in incident workspace</Link>
      </> : null}
      {loading ? (
        <Card>
          <LoadingSkeleton rows={4} />
        </Card>
      ) : error ? (
        <Card>
          <EmptyState
            title="Investigation trail unavailable"
            description="Operations API is unreachable; hypothesis trail and RAG citations are currently unknown."
          />
        </Card>
      ) : !analysis ? (
        <Card>
          <EmptyState
            title="No investigation trail available"
            description="Choose an incident with a completed analysis to see any recorded assistant findings or fallback status."
          />
        </Card>
      ) : (
        <>
          {!isCompleted ? (
            <div
              role="status"
              className="flex items-start gap-3 rounded-[10px] border border-[#BFDBFE] bg-[#EFF6FF] p-4 text-[#1E40AF]"
            >
              <AlertTriangle className="mt-0.5 h-5 w-5 shrink-0" aria-hidden="true" />
              <div>
                <p className="text-[14px] font-semibold">{inv ? statusLabel(inv.agent_status) : 'No local assistant result recorded'}</p>
                <p className="mt-0.5 text-[13px] text-[#1E3A8A]">
                  The core diagnosis below comes from incident evidence and the platform’s ranking and safety rules.
                </p>
              </div>
            </div>
          ) : null}

          <div className="grid grid-cols-1 gap-4 xl:grid-cols-12">
            {/* Left 4-Step Tool Budget Trail (04_investigation.png) */}
            <Card className="xl:col-span-5">
              <CardHeader
                title="Assistant activity"
                right={
                  <span className="font-mono text-[12px] text-[#64748B] tabular-nums">
                    {inv?.tool_calls_used === undefined ? 'Tool usage unavailable' : `${inv.tool_calls_used} of 6 tool calls`}
                  </span>
                }
              />
              <div className="space-y-3 p-5">
                <div className="flex items-center justify-between">
                  <StatusPill
                    label={inv ? statusLabel(inv.agent_status) : 'No recorded status'}
                    tone={toneForStatus(inv?.agent_status)}
                  />
                  {inv?.elapsed_ms ? (
                    <span className="font-mono text-[12px] text-[#64748B] tabular-nums">{inv.elapsed_ms} ms</span>
                  ) : null}
                </div>

                {inv?.steps?.length ? <ol className="divide-y divide-[#F1F5F9]">
                  {inv.steps.map((step) => (
                    <li key={step.step} className="flex items-center justify-between py-3 text-[13.5px]">
                      <div className="flex items-center gap-2.5">
                        <CheckCircle2
                          className={`h-4 w-4 shrink-0 ${
                            step.status === 'COMPLETE' ? 'text-[#166534]' : 'text-[#94A3B8]'
                          }`}
                          aria-hidden="true"
                        />
                        <div className="font-medium text-[#0F172A]">{step.step}. {readableIdentifier(step.tool_name)}{step.summary ? <p className="text-[12px] font-normal text-[#475569]">{step.summary}</p> : null}</div>
                      </div>
                      <span className="text-[12px] text-[#64748B]">{statusLabel(step.status)}</span>
                    </li>
                  ))}
                </ol> : <p className="text-[13px] text-[#64748B]">No tool activity was recorded for this analysis.</p>}
                <TechnicalDetails><p>Analysis ID {analysis.analysis_id} · Incident ID {analysis.incident_id}</p><p>Assistant status {inv?.agent_status ?? 'Unavailable'} · Model {inv?.model_name ?? 'Unavailable'}</p></TechnicalDetails>

                <div className="flex items-center gap-2 rounded-[8px] border border-[#DBEAFE] bg-[#F0F7FF] px-3.5 py-2.5 text-[12.5px] text-[#1E3A5F]">
                  <Shield className="h-4 w-4 shrink-0" aria-hidden="true" />
                  <span>Read-only tools only. Zero Kubernetes write RBAC or shell access.</span>
                </div>
              </div>
            </Card>

            {/* Right Investigation Findings & Knowledge Retrieved */}
            <Card className="xl:col-span-7">
              <CardHeader
                title="Investigation findings"
                right={
                  <span className="text-[12px] text-[#64748B]">
                    {inv?.model_name ?? 'Model name unavailable'}
                  </span>
                }
              />
              <div className="space-y-5 p-5">
                <div className="rounded-[8px] border-l-[3px] border-[#1E3A5F] bg-[#F8FAFC] p-4">
                  <p className="text-[13.5px] font-semibold text-[#0F172A]">
                    Core diagnosis · {mechanismLabel(analysis.causal_chain.failure_mechanism)}
                  </p>
                  <p className="mt-1.5 text-[13.5px] leading-relaxed text-[#475569]">
                    {analysis.causal_chain.probable_underlying_cause}
                  </p>
                </div>
                {inv?.operator_summary ? <section><h3 className="font-semibold">Local Assistant Findings</h3><p className="mt-1 text-[13px] text-[#475569]">{inv.operator_summary}</p></section> : null}

                <div>
                  <h3 className="text-[14px] font-semibold text-[#0F172A]">{hypotheses.length ? 'Alternatives evaluated by the assistant' : 'Alternatives ranked by the core model'}</h3>
                  {hypotheses.length === 0 ? (
                    <div className="mt-2 divide-y divide-[#F1F5F9] rounded-[8px] border border-[#E2E8F0]">
                      {analysis.ranked_candidates.slice(1).map((cand) => (
                        <div
                          key={`${cand.component_uid}-${cand.mechanism_id}`}
                          className="flex flex-wrap items-center justify-between gap-2 px-4 py-3 text-[13px]"
                        >
                          <span className="font-medium text-[#0F172A]">{mechanismLabel(cand.mechanism_id)}</span>
                          <span className="text-[#475569] tabular-nums">
                            Rank {cand.rank_pos} · score {cand.ranking_score.toFixed(4)} · contradiction{' '}
                            {cand.contradiction_score.toFixed(2)}
                          </span>
                        </div>
                      ))}
                      {analysis.ranked_candidates.length > 1 ? <p className="px-4 py-3 text-[12px] text-[#64748B]">Ranking scores are not calibrated probabilities.</p> : null}
                      {analysis.ranked_candidates.length <= 1 ? (
                        <p className="px-4 py-3 text-[13px] text-[#64748B]">No competing alternatives recorded.</p>
                      ) : null}
                    </div>
                  ) : (
                    <div className="mt-2 divide-y divide-[#F1F5F9] rounded-[8px] border border-[#E2E8F0]">
                      {hypotheses.map((h, i) => (
                        <div
                          key={`${h.hypothesis}-${i}`}
                          className="flex flex-wrap items-center justify-between gap-2 px-4 py-3 text-[13px]"
                        >
                          <div>
                            <p className="font-medium text-[#0F172A]">{h.hypothesis}</p>
                            <p className="text-[12px] text-[#64748B]">{h.rationale}</p>
                          </div>
                          <StatusPill label={h.status} tone={toneForStatus(h.status)} />
                        </div>
                      ))}
                    </div>
                  )}
                </div>

                <div>
                  <h3 className="text-[14px] font-semibold text-[#0F172A]">{isCompleted && inv?.citations_valid ? 'Cited knowledge and runbooks' : 'Retrieved knowledge references'}</h3>
                  {inv?.cited_chunk_ids?.length ? <p className="text-[12px] text-[#475569]">{inv.citations_valid ? 'The platform validated these citations.' : 'Citation validation did not pass.'}</p> : null}
                  {inv?.cited_chunk_ids && inv.cited_chunk_ids.length > 0 ? (
                    <ul className="mt-2 divide-y divide-[#F1F5F9] rounded-[8px] border border-[#E2E8F0]">
                      {inv.cited_chunk_ids.map((chunkId) => (
                        <li key={chunkId} className="flex items-center justify-between px-4 py-2.5 text-[13px]">
                          <span className="font-mono text-[#0F172A]">{chunkId}</span>
                          {knowledgeCitationPath(chunkId) ? <Link
                            to={knowledgeCitationPath(chunkId)!}
                            className="inline-flex items-center gap-1 text-[12.5px] font-medium text-[#1D4ED8] hover:underline"
                          >
                            Open source document
                            <ExternalLink className="h-3 w-3" aria-hidden="true" />
                          </Link> : null}
                        </li>
                      ))}
                    </ul>
                  ) : (
                    <p className="mt-1.5 text-[13px] text-[#64748B]">
                      No runbook chunk citations attached to this analysis run.
                    </p>
                  )}
                </div>

                <div className="pt-1">
                  <Link
                    to={`/rca/${selectedIncidentId}`}
                    className="inline-flex items-center gap-1.5 rounded-[8px] bg-[#1E3A5F] px-4 py-2 text-[13px] font-semibold text-white hover:bg-[#162C49]"
                  >
                    <span>Review diagnosis</span>
                    <ArrowRight className="h-3.5 w-3.5" aria-hidden="true" />
                  </Link>
                </div>
              </div>
            </Card>
          </div>
        </>
      )}
    </div>
  );
};
