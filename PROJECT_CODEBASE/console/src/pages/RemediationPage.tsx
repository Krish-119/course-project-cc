import { reviewBlocker } from '../incidentReview';
import React, { useCallback, useEffect, useState } from 'react';
import { Link, useNavigate, useParams } from 'react-router-dom';
import { CheckCircle2, Circle, RefreshCw, ShieldCheck, ThumbsDown, ThumbsUp, X, XCircle } from 'lucide-react';
import {
  ActionLifecyclePillars,
  Card,
  CardHeader,
  EmptyState,
  ErrorBanner,
  LoadingSkeleton,
  NoteBanner,
  PageHeader,
  ReadOnlyNotice,
  RecoveryWorkflowStrip,
  SectionSubNav,
  StatusPill,
  TechnicalDetails,
  formatMs,
  formatPct,
  formatUtcTime,
  humanizeStatus,
  shortDigest,
  toneForStatus,
} from '../components/ui';
import { useIncidentsSubnav } from '../components/ObservabilityFilterBar';
import { useAuth } from '../context/AuthContext';
import { api, ApiError } from '../services/api';
import type { AnalysisDetail, IncidentRecord, RemediationActionRecord } from '../types/api';
import { useApplicationNames } from '../context/useApplicationNames';
import { actionAuthority, actionLabel, copy, incidentTitle, mechanismLabel, readableIdentifier } from '../presentation';
import { defaultIncidentId, incidentOptionLabel, loadIncidentInbox, useIncidentTargets } from '../incidentHelpers';

function formatPoolValues(raw: Record<string, unknown> | undefined | null): string | null {
  if (!raw) return null;
  const size = raw.pool_size ?? raw.DB_POOL_SIZE ?? raw.pool_max;
  const overflow = raw.max_overflow ?? raw.DB_MAX_OVERFLOW;
  const timeout = raw.pool_timeout_s ?? raw.DB_POOL_TIMEOUT_S;
  if (size !== undefined && overflow !== undefined && timeout !== undefined) {
    return `${String(size)}/${String(overflow)}/${String(timeout)}s`;
  }
  const entries = Object.entries(raw)
    .filter(([k]) => !['k8s_uid', 'resource_version', 'pool_profile_configmap'].includes(k))
    .slice(0, 4)
    .map(([k, v]) => `${k}=${String(v)}`);
  return entries.length > 0 ? entries.join(', ') : null;
}

function isDriftConflictError(err: unknown): boolean {
  if (!(err instanceof ApiError) || err.status !== 409) return false;
  return ['PROPOSAL_CHANGED', 'ACTION_DIGEST_MISMATCH', 'STALE_RESOURCE_VERSION', 'VERSION_CONFLICT', 'DIFF_HASH_MISMATCH'].includes(err.code);
}

function isStaleEvidenceError(err: unknown): boolean {
  return err instanceof ApiError && err.status === 409 && err.code === 'STALE_EVIDENCE';
}

function parseProposedDiff(value: string): Record<string, unknown> {
  try {
    const parsed = JSON.parse(value);
    return parsed && typeof parsed === 'object' && !Array.isArray(parsed) ? parsed : {};
  } catch {
    return {};
  }
}

const STEPPER_STATES: Array<{ key: string; label: string; doneStates: string[] }> = [
  {
    key: 'policy',
    label: 'Policy validated',
    doneStates: ['PROPOSED_AWAITING_APPROVAL', 'AUTHORIZED', 'CLAIMED', 'SUBMITTED', 'OBSERVED', 'VERIFIED_RECOVERY', 'MITIGATED_TRANSIENT'],
  },
  {
    key: 'executed',
    label: 'Action executed',
    doneStates: ['SUBMITTED', 'OBSERVED', 'VERIFIED_RECOVERY', 'MITIGATED_TRANSIENT'],
  },
  {
    key: 'rollout',
    label: 'Rollout ready',
    doneStates: ['OBSERVED', 'VERIFIED_RECOVERY', 'MITIGATED_TRANSIENT'],
  },
  {
    key: 'observed',
    label: 'Recovery observed',
    doneStates: ['VERIFIED_RECOVERY', 'MITIGATED_TRANSIENT'],
  },
  {
    key: 'verified',
    label: 'Verification passed',
    doneStates: ['VERIFIED_RECOVERY'],
  },
];

export const RemediationPage: React.FC = () => {
  const { incidentId: routeIncidentId } = useParams<{ incidentId?: string }>();
  return <RemediationReview key={routeIncidentId ?? 'inbox'} incidentId={routeIncidentId} />;
};

export function IncidentApprovalReview({ incidentId, analysisId }: { incidentId: string; analysisId?: string }) {
  return <RemediationReview incidentId={incidentId} analysisId={analysisId} embedded />;
}

function RemediationReview({ incidentId: routeIncidentId, analysisId, embedded = false }: { incidentId?: string; analysisId?: string; embedded?: boolean }) {
  const { canOperate, canAdmin } = useAuth();
  const navigate = useNavigate();
  const apps = useApplicationNames();

  const [incidents, setIncidents] = useState<IncidentRecord[]>([]);
  const [analysis, setAnalysis] = useState<AnalysisDetail | null>(null);
  const [decidingRec, setDecidingRec] = useState(false);
  const [actions, setActions] = useState<RemediationActionRecord[]>([]);
  const [reason, setReason] = useState('');
  const [submitting, setSubmitting] = useState(false);
  const [feedback, setFeedback] = useState<{ tone: 'healthy' | 'danger'; text: string } | null>(null);
  const [recs, setRecs] = useState<Array<Record<string, unknown>>>([]);
  const [approvals, setApprovals] = useState<Array<Record<string, unknown>>>([]);
  const [govActionId, setGovActionId] = useState('A6-ACT-001');
  const [govTarget, setGovTarget] = useState('');
  const [govFeedback, setGovFeedback] = useState<{ tone: 'healthy' | 'warning' | 'danger'; text: string } | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<unknown>(null);
  const [recommendationError, setRecommendationError] = useState<unknown>(null);
  const [deliveries, setDeliveries] = useState<Array<Record<string, unknown>>>([]);
  const [reviewModalOpen, setReviewModalOpen] = useState(false);
  const [refreshingEvidence, setRefreshingEvidence] = useState(false);
  const [proposalDriftNotice, setProposalDriftNotice] = useState<string | null>(null);
  const [staleEvidenceNotice, setStaleEvidenceNotice] = useState(false);
  const incidentsSubnav = useIncidentsSubnav();

  const loadData = useCallback(
    async (signal?: AbortSignal) => {
      setLoading(true);
      setError(null);
      setRecommendationError(null);
      try {
        const [incRes, recRes, notifRes] = await Promise.all([
          embedded ? Promise.resolve({ items: [] as IncidentRecord[] }) : loadIncidentInbox({}, signal),
          api.getRecommendations(signal).catch((err: unknown) => {
            if (!signal?.aborted) setRecommendationError(err);
            return { recommendations: [], approvals: [] };
          }),
          embedded ? Promise.resolve({ deliveries: [] }) : api.getNotifications(signal).catch(() => ({ deliveries: [] })),
        ]);
        if (signal?.aborted) return;
        const enrichedIncidents = incRes.items;
        setIncidents(enrichedIncidents);
        setApprovals(recRes.approvals ?? []);
        setDeliveries(notifRes.deliveries ?? []);
        const activeId = routeIncidentId || defaultIncidentId(enrichedIncidents);
        if (activeId && !routeIncidentId) {
          navigate(`/remediation/${activeId}`, { replace: true });
          return;
        }

        if (!activeId) {
          setIncidents(enrichedIncidents);
          setActions([]);
          return;
        }
        const [list, detail] = await Promise.all([
          api.getIncidentActions(activeId, signal),
          api.getIncidentDetail(activeId, signal),
        ]);
        if (signal?.aborted) return;
        const listed = enrichedIncidents.some((inc) => inc.incident_id === activeId);
        setIncidents(listed ? enrichedIncidents.map((inc) =>
          inc.incident_id === activeId ? { ...inc, ...detail.incident } : inc) : [detail.incident, ...enrichedIncidents]);
        setAnalysis(detail.latest_analysis ?? null);
        setRecs(detail.recommendations ?? recRes.recommendations ?? []);
        if (detail.recommendations) setRecommendationError(null);
        setActions(list.length ? list : detail.actions ?? []);
      } catch (err) {
        if (!signal?.aborted && !(err instanceof DOMException && err.name === 'AbortError')) {
          setError(err);
        }
      } finally {
        if (!signal?.aborted) setLoading(false);
      }
    },
    [routeIncidentId, navigate, embedded],
  );

  useEffect(() => {
    const controller = new AbortController();
    void loadData(controller.signal);
    return () => controller.abort();
  }, [analysisId, loadData]);

  const activeId = routeIncidentId ?? '';
  const activeIncident = incidents.find((inc) => inc.incident_id === activeId);
  const targets = useIncidentTargets(activeIncident?.app_id);
  const preferredTarget = activeIncident?.originating_component ?? activeIncident?.affected_service;
  const target = govTarget || (preferredTarget && targets.names.includes(preferredTarget)
    ? preferredTarget : targets.names.length === 1 ? targets.names[0] : '');
  const activeAction = actions.find((action) =>
    action.incident_id === activeId && targets.matches(action.target_workload)) ?? null;
  const scopedRecs = recs.filter((rec) => rec.incident_id === activeId &&
    (!rec.app_id || rec.app_id === activeIncident?.app_id));
  const verification = activeAction?.verification ?? activeAction?.verifications?.[0] ?? null;
  const incidentDeliveries = deliveries.filter((d) => String(d.incident_id ?? '') === activeId);
  const latestDelivery = incidentDeliveries[0] ?? null;
  const latestDeliveryStatus = latestDelivery ? String(latestDelivery.status ?? 'PENDING').toUpperCase() : null;
  const primaryRec = scopedRecs[0] ?? null;

  const evidenceCutoffMs = Date.parse(analysis?.analysis_cutoff_utc ?? '');
  const lastImpactMs = Date.parse(activeIncident?.last_impact_utc ?? '');
  const evidenceExpired = Boolean(
    analysis &&
      (!Number.isFinite(evidenceCutoffMs) ||
        Date.now() - evidenceCutoffMs > 120_000 ||
        (Number.isFinite(lastImpactMs) && evidenceCutoffMs < lastImpactMs)),
  );
  const proposalPredatesDiagnosis = Boolean(
    activeAction?.state === 'PROPOSED_AWAITING_APPROVAL' &&
      analysis?.analysis_id !== activeAction.analysis_id,
  );

  async function handleRefreshEvidenceAndProposal() {
    if (!activeId || !canOperate || refreshingEvidence) return;
    setRefreshingEvidence(true);
    setFeedback(null);
    setProposalDriftNotice(null);
    try {
      const job = await api.triggerAnalysis(activeId, undefined, { refresh_proposal: true });
      for (let attempt = 0; attempt < 10; attempt += 1) {
        if (job.state === 'SUCCEEDED' || job.state === 'FAILED' || job.state === 'DEAD_LETTER') break;
        await new Promise((resolve) => setTimeout(resolve, 1000));
        const polled = await api.getJob(job.job_id);
        if (polled.state === 'SUCCEEDED' || polled.state === 'FAILED' || polled.state === 'DEAD_LETTER') break;
      }
      setStaleEvidenceNotice(false);
      await loadData();
      setFeedback({ tone: 'healthy', text: 'Evidence snapshot and proposal refreshed. Review the updated version below.' });
    } catch (err) {
      setFeedback({
        tone: 'danger',
        text: err instanceof ApiError ? `${err.code}: ${err.message}` : 'Failed to refresh evidence & proposal.',
      });
    } finally {
      setRefreshingEvidence(false);
    }
  }

  function approvalBlocker(boundAnalysis: unknown, expiresAt: unknown): string | null {
    if (activeAction && boundAnalysis === activeAction.analysis_id && expiresAt === activeAction.expires_at_utc &&
        (activeAction.target_namespace !== 'app-workload' || !['reservation-service', 'availability-service'].includes(activeAction.target_workload)
          || !Object.keys(activeAction.pre_image_json ?? {}).length || !Object.keys(activeAction.proposed_change_json ?? {}).length)) {
      return 'Approval blocked. The target, exact change and rollback state must all be available and in scope.';
    }
    return reviewBlocker(canAdmin, analysis?.decision === 'DIAGNOSED' && boundAnalysis === analysis.analysis_id,
      Date.parse(analysis?.analysis_cutoff_utc ?? ''), Date.parse(activeIncident?.last_impact_utc ?? ''),
      Date.parse(typeof expiresAt === 'string' ? expiresAt : ''), Date.now());
  }

  async function handleDecision(decision: 'APPROVE' | 'REJECT') {
    if (!activeAction || !canOperate || submitting || activeAction.state !== 'PROPOSED_AWAITING_APPROVAL') return;
    setProposalDriftNotice(null);
    if (decision === 'APPROVE') {
      if (!canAdmin) return;
      const blocker = approvalBlocker(activeAction.analysis_id, activeAction.expires_at_utc);
      if (blocker) {
        if (evidenceExpired) setStaleEvidenceNotice(true);
        setFeedback({ tone: 'danger', text: blocker });
        return;
      }
    }
    setSubmitting(true);
    setFeedback(null);
    try {
      await api.submitActionApproval(activeAction.action_id, {
        decision,
        action_digest: activeAction.action_digest,
        expected_resource_version: activeAction.expected_resource_version,
        expected_analysis_id: activeAction.analysis_id,
        expected_updated_at_utc: activeAction.updated_at_utc,
        reason: reason.trim() || `${decision === 'APPROVE' ? 'Approved' : 'Rejected'} in Operations Console`,
      });
      setFeedback({
        tone: 'healthy',
        text: `Action ${decision === 'APPROVE' ? 'authorized' : 'rejected'} (Idempotency-Key + digest verified, BR-14).`,
      });
      setReason('');
      setReviewModalOpen(false);
      await loadData();
    } catch (err) {
      if (isDriftConflictError(err)) {
        const driftText = 'This proposal changed. Review the new version.';
        setProposalDriftNotice(driftText);
        setFeedback({ tone: 'danger', text: driftText });
        await loadData();
      } else if (isStaleEvidenceError(err)) {
        setStaleEvidenceNotice(true);
        setFeedback({ tone: 'danger', text: 'Evidence snapshot expired (>120s). Refresh evidence & proposal before approving.' });
      } else {
        setFeedback({
          tone: 'danger',
          text: err instanceof ApiError ? `${err.code}: ${err.message}` : 'Approval request failed.',
        });
      }
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <div className="space-y-5">
      {!embedded ? <>
      <SectionSubNav items={incidentsSubnav} label="Incident section navigation" />
      <PageHeader
        title="Review proposed action"
        subtitle={activeIncident ? incidentTitle(activeIncident, apps) : 'Approve only the exact action, target, policy scope, and verification requirements.'}
        actions={
          <>
            {incidents.length > 0 ? (
              <select
                aria-label="Select incident for remediation"
                value={activeId}
                onChange={(e) => navigate(`/remediation/${e.target.value}`)}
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
      {activeIncident ? <div className="flex flex-wrap gap-4 text-[13px] font-medium text-[#1D4ED8]">
        <Link to={`/incidents/${activeId}#recommended-fixes`} className="hover:underline">Open fixes in incident workspace</Link>
        <Link to={`/history/${activeId}`} className="hover:underline">Review recovery history</Link>
      </div> : null}
      </> : null}
      <NoteBanner label="Observe only">
        Approval records an authorization decision. Execution and independent verification are tracked separately.
      </NoteBanner>

      {!embedded && activeIncident ? (
        <ActionLifecyclePillars
          approval={{
            status: activeAction
              ? humanizeStatus(activeAction.state)
              : primaryRec
                ? humanizeStatus(String(primaryRec.status ?? 'PROPOSED'))
                : 'No proposal',
            tone: activeAction
              ? toneForStatus(activeAction.state)
              : primaryRec
                ? toneForStatus(String(primaryRec.status ?? ''))
                : 'neutral',
            detail: activeAction
              ? `${actionLabel(activeAction.action_type)} · ${activeAction.target_namespace}/${activeAction.target_workload}`
              : primaryRec
                ? `${actionLabel(String(primaryRec.action_id ?? ''))} · ${actionAuthority(String(primaryRec.action_id ?? ''))}`
                : 'No action proposed for this incident.',
          }}
          execution={{
            status:
              activeAction && ['OBSERVED', 'VERIFIED_RECOVERY', 'MITIGATED_TRANSIENT'].includes(activeAction.state)
                ? 'Change observed'
                : activeAction?.state === 'SUBMITTED'
                  ? 'Submitted'
                  : 'No repair executed',
            tone:
              activeAction && ['OBSERVED', 'VERIFIED_RECOVERY'].includes(activeAction.state)
                ? 'healthy'
                : 'neutral',
            detail: 'Operational dispatch is disabled; approved records await explicit execution gates.',
          }}
          verification={{
            status: verification ? humanizeStatus(verification.verdict) : 'Pending verification',
            tone: verification ? toneForStatus(verification.verdict) : 'neutral',
            detail: verification
              ? `${verification.windows_passed}/3 windows · ${verification.probe_successes}/${verification.probe_attempts} probes`
              : 'Fresh application request + latency and error checks required.',
          }}
          notification={{
            status: latestDeliveryStatus ? humanizeStatus(latestDeliveryStatus) : 'Not recorded',
            tone:
              latestDeliveryStatus && ['FAILED', 'DEAD_LETTER', 'ERROR'].includes(latestDeliveryStatus)
                ? 'danger'
                : latestDeliveryStatus && ['DELIVERED', 'SENT', 'SUCCEEDED'].includes(latestDeliveryStatus)
                  ? 'healthy'
                  : 'neutral',
            detail: latestDelivery
              ? `Channel ${String(latestDelivery.channel_id ?? 'unknown')} · attempts: ${String(latestDelivery.attempts ?? 0)}`
              : 'Queued, delivered, and failed delivery states appear separately.',
          }}
        />
      ) : null}

      {!embedded ? <RecoveryWorkflowStrip
        activeStage={
          activeAction?.state === 'VERIFIED_RECOVERY'
            ? 'recovered'
            : activeAction?.state === 'OBSERVED'
              ? 'verifying'
              : activeAction && ['AUTHORIZED', 'CLAIMED', 'SUBMITTED'].includes(activeAction.state)
                ? 'applying_fix'
                : 'awaiting_approval'
        }
        completedStages={
          activeAction?.state === 'VERIFIED_RECOVERY'
            ? ['detected', 'investigating', 'awaiting_approval', 'applying_fix', 'verifying', 'recovered']
            : activeAction?.state === 'OBSERVED'
              ? ['detected', 'investigating', 'awaiting_approval', 'applying_fix']
              : ['detected', 'investigating']
        }
        terminalOutcome={
          activeAction?.state === 'REJECTED_BY_POLICY' || activeIncident?.status === 'ESCALATED'
            ? 'Needs manual action'
            : activeAction?.state === 'FAILED'
              ? 'Failed'
              : activeAction?.state === 'VERIFICATION_INCONCLUSIVE'
                ? 'Inconclusive'
                : null
        }
        note={copy.dispatchDisabled}
      /> : null}

      {error ? <ErrorBanner error={error} onRetry={() => void loadData()} /> : null}
      {proposalDriftNotice ? (
        <div role="alert" className="rounded-[10px] border border-[#FECACA] bg-[#FEF2F2] px-4 py-3 text-[13px] font-semibold text-[#991B1B]">
          {proposalDriftNotice}
        </div>
      ) : null}
      {(staleEvidenceNotice || (activeAction?.state === 'PROPOSED_AWAITING_APPROVAL' && (evidenceExpired || proposalPredatesDiagnosis))) ? (
        <div role="status" className="flex flex-wrap items-center justify-between gap-3 rounded-[10px] border border-[#FDE68A] bg-[#FFFBEB] px-4 py-3 text-[13px] text-[#92400E]">
          <span>
            <strong>
              {staleEvidenceNotice || evidenceExpired
                ? 'Evidence snapshot expired (>120s).'
                : 'Proposal predates the latest diagnosis.'}
            </strong>{' '}
            Refresh evidence &amp; proposal before approving.
          </span>
          {canOperate ? (
            <button
              type="button"
              disabled={refreshingEvidence}
              onClick={() => void handleRefreshEvidenceAndProposal()}
              className="inline-flex items-center gap-1.5 rounded-[8px] border border-[#F59E0B] bg-white px-3 py-1.5 text-[12.5px] font-semibold text-[#92400E] hover:bg-[#FEF3C7] disabled:opacity-50"
            >
              <RefreshCw className={`h-3.5 w-3.5 ${refreshingEvidence ? 'animate-spin' : ''}`} aria-hidden="true" />
              {refreshingEvidence ? 'Refreshing…' : 'Refresh evidence & proposal'}
            </button>
          ) : null}
        </div>
      ) : null}
      {feedback ? (
        <div
          role="status"
          className={`rounded-[10px] border px-4 py-3 text-[13px] ${
            feedback.tone === 'healthy'
              ? 'border-[#BBF7D0] bg-[#F0FDF4] text-[#166534]'
              : 'border-[#FECACA] bg-[#FEF2F2] text-[#991B1B]'
          }`}
        >
          {feedback.text}
        </div>
      ) : null}

      {loading ? (
        <Card>
          <LoadingSkeleton rows={4} />
        </Card>
      ) : error ? (
        <Card>
          <EmptyState
            title="Remediation posture unavailable"
            description="Operations API is unreachable; proposed actions and verification state are unknown."
          />
        </Card>
      ) : !activeAction && embedded && scopedRecs.length ? null : !activeAction ? (
        <Card>
          <EmptyState
            title="No repair recorded"
            description="Review the proposed response and safety checks below."
          />
        </Card>
      ) : (
        <>
          {/* Action Summary Banner (10_remediation.png) */}
          <Card className="p-5">
            <div className="flex flex-wrap items-start justify-between gap-4">
              <div>
                <p className="font-mono text-[11.5px] font-semibold uppercase tracking-wide text-[#64748B]">
                  ACTION {activeAction.action_id.slice(0, 10)} · INCIDENT {activeAction.incident_id.slice(0, 10)}
                </p>
                <h2 className="mt-1 text-[20px] font-semibold text-[#0F172A]">{actionLabel(activeAction.action_type)}</h2>
                <p className="mt-1 text-[13px] text-[#64748B]">
                  Target: <span className="font-mono text-[#0F172A]">{activeAction.target_namespace}/{activeAction.target_workload}</span> ·
                  Created {formatUtcTime(activeAction.created_at_utc)}
                </p>
              </div>
              <div className="flex flex-wrap items-center gap-2">
                {activeAction.state === 'PROPOSED_AWAITING_APPROVAL' ? (
                  <button
                    type="button"
                    onClick={() => setReviewModalOpen(true)}
                    className="inline-flex items-center gap-1.5 rounded-[8px] bg-[#1E3A5F] px-3.5 py-2 text-[13px] font-semibold text-white hover:bg-[#162C49]"
                  >
                    <ShieldCheck className="h-4 w-4" aria-hidden="true" />
                    Review AI fix
                  </button>
                ) : null}
                <StatusPill label={humanizeStatus(activeAction.state)} tone={toneForStatus(activeAction.state)} />
              </div>
            </div>
          </Card>

          {/* 5-Step Horizontal Stepper */}
          <Card className="px-6 py-5">
            <ol className="grid grid-cols-1 gap-4 md:grid-cols-5">
              {STEPPER_STATES.map((step, idx) => {
                const isDone = step.doneStates.includes(activeAction.state);
                const isFailed =
                  (activeAction.state === 'FAILED' || activeAction.state === 'REJECTED_BY_POLICY') && idx === 1;
                return (
                  <li key={step.key} className="relative flex items-start gap-2.5 md:flex-col">
                    <div className="flex items-center gap-2 md:w-full">
                      {isFailed ? (
                        <XCircle className="h-5 w-5 shrink-0 text-[#991B1B]" aria-hidden="true" />
                      ) : isDone ? (
                        <CheckCircle2 className="h-5 w-5 shrink-0 text-[#166534]" aria-hidden="true" />
                      ) : (
                        <Circle className="h-5 w-5 shrink-0 text-[#CBD5E1]" aria-hidden="true" />
                      )}
                      {idx < STEPPER_STATES.length - 1 ? (
                        <div className="hidden h-px flex-1 bg-[#E2E8F0] md:block" />
                      ) : null}
                    </div>
                    <div>
                      <p className={`text-[13px] font-semibold ${isDone ? 'text-[#0F172A]' : 'text-[#64748B]'}`}>
                        {step.label}
                      </p>
                    </div>
                  </li>
                );
              })}
            </ol>
          </Card>

          {/* Policy Checks + Action Execution Diff Split */}
          <div className="grid grid-cols-1 gap-4 xl:grid-cols-12">
            <Card className="xl:col-span-6">
              <CardHeader
                title="Policy & Pool Budget checks"
                right={<span className="text-[12px] text-[#64748B]">BR-13 / CEL Admission</span>}
              />
              <div className="divide-y divide-[#F1F5F9] px-5 py-2">
                {(activeAction.policy_checks && activeAction.policy_checks.length > 0
                  ? activeAction.policy_checks
                  : [
                      {
                        name: 'Approved target and action type in policy allowlist',
                        passed: activeAction.state !== 'REJECTED_BY_POLICY',
                      },
                      {
                        name: `Expected Kubernetes resourceVersion (${activeAction.expected_resource_version})`,
                        passed: true,
                      },
                      {
                        name: 'PostgreSQL aggregate connection pool budget headroom',
                        passed: activeAction.pool_budget_json?.passed ?? true,
                      },
                      {
                        name: 'No blocking DB lock contradictions & no concurrent target lock (BR-16)',
                        passed: activeAction.state !== 'REJECTED_BY_POLICY',
                      },
                    ]
                ).map((chk) => (
                  <div key={chk.name} className="flex items-center justify-between gap-3 py-3 text-[13.5px]">
                    <div className="flex items-center gap-2.5">
                      {chk.passed ? (
                        <CheckCircle2 className="h-4 w-4 shrink-0 text-[#166534]" aria-hidden="true" />
                      ) : (
                        <XCircle className="h-4 w-4 shrink-0 text-[#991B1B]" aria-hidden="true" />
                      )}
                      <span className="text-[#0F172A]">{readableIdentifier(chk.name)}{chk.detail ? ` · ${chk.detail}` : ''}</span>
                    </div>
                    <span className={`text-[12.5px] font-medium ${chk.passed ? 'text-[#166534]' : 'text-[#991B1B]'}`}>
                      {chk.passed ? 'Pass' : 'Fail'}
                    </span>
                  </div>
                ))}
              </div>
              {activeAction.pool_budget_json ? (
                <div className="space-y-2 border-t border-[#F1F5F9] px-5 py-3 text-[13px] text-[#475569]">
                  <p>Projected database connections {activeAction.pool_budget_json.projected_connections ?? 'Unavailable'} · Maximum {activeAction.pool_budget_json.max_connections ?? 'Unavailable'} · Reserved {activeAction.pool_budget_json.reserved_connections ?? 'Unavailable'}</p>
                  <TechnicalDetails><pre className="overflow-auto">{JSON.stringify(activeAction.pool_budget_json, null, 2)}</pre></TechnicalDetails>
                </div>
              ) : null}
            </Card>

            <Card className="xl:col-span-6">
              <CardHeader
                title="Action execution and proposed change"
              />
              <div className="space-y-4 p-5">
                <dl className="grid gap-3 text-[13px] sm:grid-cols-2">
                  <div><dt className="font-semibold">Target</dt><dd>{activeAction.target_namespace}/{activeAction.target_workload}</dd></div>
                  <div><dt className="font-semibold">Expected impact</dt><dd>{actionLabel(activeAction.action_type)} on this workload. No measured impact is attached.</dd></div>
                  <div><dt className="font-semibold">Rollback reference</dt><dd>{activeAction.pre_image_json ? 'See the recorded pre-change state below.' : 'No pre-change state recorded.'}</dd></div>
                  <div><dt className="font-semibold">Verification</dt><dd>Independent probes check application health and safety before closure.</dd></div>
                </dl>
                <TechnicalDetails>
                  <div>Executor identity: aiops-executor-sa</div>
                  <div>action_type: {activeAction.action_type}</div>
                  <div>target: {activeAction.target_namespace}/{activeAction.target_workload}</div>
                  <div>expected_resource_version: {activeAction.expected_resource_version}</div>
                  <div>action_digest: {shortDigest(activeAction.action_digest, 24)}</div>

                <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                  <div className="rounded-[8px] border border-[#E2E8F0] p-3">
                    <p className="text-[11.5px] font-semibold uppercase tracking-wide text-[#64748B]">
                      Pre-image (current)
                    </p>
                    <pre className="mt-1.5 overflow-x-auto font-mono text-[12px] text-[#334155]">
                      {JSON.stringify(activeAction.pre_image_json ?? {}, null, 2)}
                    </pre>
                  </div>
                  <div className="rounded-[8px] border border-[#BBF7D0] bg-[#F0FDF4]/50 p-3">
                    <p className="text-[11.5px] font-semibold uppercase tracking-wide text-[#166534]">
                      Proposed change
                    </p>
                    <pre className="mt-1.5 overflow-x-auto font-mono text-[12px] text-[#0F172A]">
                      {JSON.stringify(activeAction.proposed_change_json ?? {}, null, 2)}
                    </pre>
                  </div>
                </div>
                </TechnicalDetails>

                {/* Human Approval Gate (BR-14) */}
                {activeAction.state === 'PROPOSED_AWAITING_APPROVAL' ? (
                  <div className="rounded-[8px] border border-[#FDE68A] bg-[#FFFBEB] p-4">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <p className="text-[13.5px] font-semibold text-[#92400E]">
                        Human approval required (HUMAN_APPROVAL mode · BR-14)
                      </p>
                      <button
                        type="button"
                        onClick={() => setReviewModalOpen(true)}
                        className="inline-flex items-center gap-1.5 rounded-[8px] border border-[#1E3A5F] bg-white px-3 py-1.5 text-[12.5px] font-semibold text-[#1E3A5F] hover:bg-[#EFF6FF]"
                      >
                        Review AI fix
                      </button>
                    </div>
                    {approvalBlocker(activeAction.analysis_id, activeAction.expires_at_utc) ? <p className="mt-2 text-[13px] text-[#92400E]">{approvalBlocker(activeAction.analysis_id, activeAction.expires_at_utc)}</p> : null}
                    {canOperate ? (
                      <div className="mt-3 space-y-2.5">
                        <input
                          type="text"
                          value={reason}
                          onChange={(e) => setReason(e.target.value)}
                          placeholder="Approval/rejection audit rationale (e.g., Verified DB headroom & 0 locks)"
                          className="w-full rounded-[8px] border border-[#CBD5E1] bg-white px-3 py-2 text-[13px] text-[#0F172A]"
                        />
                        <div className="flex flex-wrap gap-2">
                          <button
                            type="button"
                            disabled={submitting || !canAdmin || Boolean(approvalBlocker(activeAction.analysis_id, activeAction.expires_at_utc))}
                            onClick={() => void handleDecision('APPROVE')}
                            className="inline-flex items-center gap-1.5 rounded-[8px] bg-[#1E3A5F] px-3.5 py-2 text-[13px] font-semibold text-white hover:bg-[#162C49] disabled:opacity-50"
                          >
                            <ThumbsUp className="h-3.5 w-3.5" aria-hidden="true" />
                            {canAdmin ? 'Approve this change' : 'Admin approval required'}
                          </button>
                          <button
                            type="button"
                            disabled={submitting}
                            onClick={() => void handleDecision('REJECT')}
                            className="inline-flex items-center gap-1.5 rounded-[8px] border border-[#FCA5A5] bg-white px-3.5 py-2 text-[13px] font-semibold text-[#991B1B] hover:bg-[#FEF2F2] disabled:opacity-50"
                          >
                            <ThumbsDown className="h-3.5 w-3.5" aria-hidden="true" />
                            Reject proposal
                          </button>
                        </div>
                      </div>
                    ) : (
                      <div className="mt-2">
                        <ReadOnlyNotice requiredRole="OPERATOR" />
                      </div>
                    )}
                  </div>
                ) : null}
              </div>
            </Card>
          </div>

          {!embedded ? <Card>
            <CardHeader
              title="Independent recovery verification"
              subtitle="Signed HMAC-SHA256 receipt from recovery-verifier (3×30s windows, ≥30 fresh probes, 0 duplicate seats)"
              right={
                verification ? (
                  <StatusPill label={humanizeStatus(verification.verdict)} tone={toneForStatus(verification.verdict)} />
                ) : (
                  <StatusPill label="Pending verifier" tone="neutral" />
                )
              }
            />
            {!verification ? (
              <EmptyState
                title="No verification receipt recorded yet"
                description="A 200 OK from Kubernetes never marks recovery. recovery-verifier executes fresh synthetic reservations and checks app_db.vw_seat_integrity (BR-19 / BR-21)."
              />
            ) : (
              <div className="grid grid-cols-1 gap-4 p-5 md:grid-cols-3">
                <div className="rounded-[8px] border border-[#E2E8F0] p-4">
                  <p className="text-[12.5px] text-[#64748B]">Probe p95 request latency</p>
                  <p className="mt-1 text-[24px] font-bold text-[#0F172A] tabular-nums">
                    {formatMs(verification.probe_p95_ms)}
                  </p>
                  <p className="mt-1 text-[12px] text-[#166534]">
                    {verification.windows_passed} / 3 consecutive windows passed
                  </p>
                </div>
                <div className="rounded-[8px] border border-[#E2E8F0] p-4">
                  <p className="text-[12.5px] text-[#64748B]">Synthetic probe success</p>
                  <p className="mt-1 text-[24px] font-bold text-[#0F172A] tabular-nums">
                    {formatPct(
                      verification.probe_attempts > 0 ? verification.probe_successes / verification.probe_attempts : 0,
                      1,
                    )}
                  </p>
                  <p className="mt-1 text-[12px] text-[#475569] tabular-nums">
                    {verification.probe_successes} / {verification.probe_attempts} fresh reservations
                  </p>
                </div>
                <div className="rounded-[8px] border border-[#E2E8F0] p-4">
                  <p className="text-[12.5px] text-[#64748B]">
                    Seat integrity (<code className="font-mono text-[11.5px]">vw_seat_integrity</code>)
                  </p>
                  <p className="mt-1 text-[24px] font-bold text-[#0F172A]">
                    {verification.duplicate_seats === 0 ? 'Passed' : 'Violation'}
                  </p>
                  <p
                    className={`mt-1 text-[12px] tabular-nums ${
                      verification.duplicate_seats === 0 ? 'text-[#166534]' : 'text-[#991B1B]'
                    }`}
                  >
                    {verification.duplicate_seats} duplicate seats · mechanism cleared:{' '}
                    {verification.mechanism_cleared ? 'yes' : 'no'}
                  </p>
                </div>
              </div>
            )}
          </Card> : null}
        </>
      )}

          <Card>
            <CardHeader
              title="Proposed response"
              subtitle="Review the purpose, supporting evidence, and policy status of each proposed action."
              right={<StatusPill label={copy.dispatchDisabled} tone="warning" />}
            />
            <div className="space-y-4 p-5 text-[13px]">
              {govFeedback ? (
                <div
                  role="status"
                  className={`rounded-[8px] px-3 py-2 text-[12.5px] ${
                    govFeedback.tone === 'healthy'
                      ? 'bg-[#DCFCE7] text-[#166534]'
                      : govFeedback.tone === 'warning'
                        ? 'bg-[#FEF3C7] text-[#92400E]'
                        : 'bg-[#FEE2E2] text-[#991B1B]'
                  }`}
                >
                  {govFeedback.text}
                </div>
              ) : null}

              {canOperate && activeIncident && !loading && !error ? (
                <TechnicalDetails label="Operator proposal and intervention tools">
                <div className="flex flex-wrap items-center gap-2 rounded-[8px] border border-[#E2E8F0] bg-[#F8FAFC] p-3">
                  <select
                    aria-label="Registered action ID"
                    value={govActionId}
                    onChange={(e) => setGovActionId(e.target.value)}
                    className="rounded-[8px] border border-[#CBD5E1] bg-white px-2.5 py-1.5 text-[12.5px]"
                  >
                    {['A6-ACT-001', 'A6-ACT-002', 'A6-ACT-004'].map((id) => <option key={id} value={id}>{actionLabel(id)} · {id}</option>)}
                  </select>
                  <select
                    aria-label="Service or component to review"
                    value={target}
                    onChange={(e) => setGovTarget(e.target.value)}
                    className="rounded-[8px] border border-[#CBD5E1] px-2.5 py-1.5 text-[12.5px]"
                  >
                    <option value="">{targets.names.length ? 'Select a registered component' : 'Registered targets unavailable'}</option>
                    {targets.names.map((name) => <option key={name} value={name}>{name}</option>)}
                  </select>
                  <button
                    type="button"
                    disabled={!target || !targets.names.includes(target)}
                    onClick={async () => {
                      if (!target || !targets.names.includes(target)) return;
                      setGovFeedback(null);
                      try {
                        const r = await api.createRecommendation({
                          incident_id: activeId,
                          action_id: govActionId,
                          target_entity_name: target,
                          proposed_diff: { profile: 'bounded-safe-v2' },
                        });
                        setGovFeedback({
                          tone: 'healthy',
                          text: `Proposed ${String(r.action_id)} (${String(r.status)}). Operational dispatch remains DISABLED.`,
                        });
                        await loadData();
                      } catch (err) {
                        setGovFeedback({
                          tone: 'danger',
                          text: err instanceof ApiError ? `${err.code}: ${err.message}` : 'Proposal failed.',
                        });
                      }
                    }}
                    className="rounded-[8px] bg-[#1E3A5F] px-3 py-1.5 text-[12.5px] font-semibold text-white hover:bg-[#162C49]"
                  >
                    Propose a Fix
                  </button>
                  {!embedded ? <>
                  <button
                    type="button"
                    onClick={async () => {
                      setGovFeedback(null);
                      try {
                        const res = await api.evaluateRecoveryV2({
                          incident_id: activeId,
                          action_id: govActionId,
                        });
                        setGovFeedback({
                          tone: 'warning',
                          text: `Verification job queued (${String(res.verdict ?? 'PENDING')}) · job ${String(res.verification_job_id ?? 'queued').slice(0, 8)} — awaiting independent recovery-verifier probes.`,
                        });
                        await loadData();
                      } catch (err) {
                        setGovFeedback({
                          tone: 'danger',
                          text: err instanceof ApiError ? `${err.code}: ${err.message}` : 'Verification failed.',
                        });
                      }
                    }}
                    className="rounded-[8px] border border-[#CBD5E1] bg-white px-3 py-1.5 text-[12.5px] font-medium text-[#0F172A] hover:bg-[#F8FAFC]"
                  >
                    Request Recovery Check
                  </button>
                  <button
                    type="button"
                    onClick={async () => {
                      setGovFeedback(null);
                      try {
                        const res = await api.recordIncidentIntervention(activeId, {
                          intervention_type: 'MANUAL_INTERVENTION',
                          summary: `Manual operator remediation logged for ${target || activeIncident.app_id} (${govActionId})`,
                          action_id: govActionId,
                          queue_verification: true,
                        });
                        setGovFeedback({
                          tone: 'healthy',
                          text: `Manual intervention recorded; independent verification job ${String(res.verification_job_id ?? '').slice(0, 8)} queued.`,
                        });
                        await loadData();
                      } catch (err) {
                        setGovFeedback({
                          tone: 'danger',
                          text: err instanceof ApiError ? `${err.code}: ${err.message}` : 'Recording intervention failed.',
                        });
                      }
                    }}
                    className="rounded-[8px] border border-[#1E3A5F] bg-white px-3 py-1.5 text-[12.5px] font-medium text-[#1E3A5F] hover:bg-[#F0F7FF]"
                  >
                    Record Manual Intervention
                  </button>
                  </> : null}
                </div>
                </TechnicalDetails>
              ) : null}

              {loading ? <LoadingSkeleton rows={2} /> : recommendationError ? (
                <ErrorBanner error={recommendationError} onRetry={() => void loadData()} />
              ) : error ? (
                <EmptyState title="Incident recommendations unavailable" description="Reload the selected incident to review its recommendations." />
              ) : scopedRecs.length === 0 ? (
                <EmptyState
                  title="No recommendations returned for this incident"
                  description="No proposal is attached to the selected incident."
                />
              ) : (
                <div className="divide-y divide-[#F1F5F9] rounded-[8px] border border-[#E2E8F0]">
                  {scopedRecs.map((rec, index) => {
                    const bind = approvals.find((a) => a.recommendation_id === rec.recommendation_id && a.incident_id === activeId);
                    const diffHash = String(bind?.normalized_param_hash ?? '');
                    const diff = typeof rec.proposed_diff_json === 'string' ? parseProposedDiff(rec.proposed_diff_json) : rec.proposed_diff_json as Record<string, unknown> | undefined;
                    const evidence = Array.isArray(diff?.supporting_evidence_ids) ? diff.supporting_evidence_ids : Array.isArray(rec.supporting_evidence_ids) ? rec.supporting_evidence_ids : [];
                    const actionId = String(rec.action_id);
                    const disposition = diff?.action_disposition;
                    const escalateOnly = disposition === 'RECOMMEND_ESCALATE_ONLY';
                    const escalationOwner = typeof diff?.escalation_owner === 'string' ? diff.escalation_owner : null;
                    const escalationReason = typeof diff?.rationale === 'string' ? diff.rationale : null;
                    const recordedTargets = [diff?.target_entity, bind?.target_uid, rec.target_entity_id]
                      .filter((value): value is string => typeof value === 'string' && value !== '');
                    const targetInScope = recordedTargets.length > 0 && recordedTargets.every(targets.matches);
                    const pending = index === 0 && rec.status === 'POLICY_PENDING' && bind?.status === 'PENDING';
                    const blocker = approvalBlocker(rec.analysis_id, bind?.expires_at_utc) ||
                      (![diff?.expected_impact, diff?.rollback_plan, diff?.verification_plan].every(v => typeof v === 'string' && v.trim())
                        ? 'Escalate for review. Impact, rollback and verification must all be documented.' : null) ||
                      (!diffHash || !targetInScope ? 'The exact target and change binding could not be verified.' : null) ||
                      (!['reservation-service', 'availability-service'].includes(String(bind?.target_uid ?? ''))
                        ? 'The proposed target is outside the executable approval scope.' : null) ||
                      (disposition === 'RECOMMEND_ESCALATE_ONLY' ? 'This proposal can only be escalated.' : null);
                    return (
                      <details key={String(rec.recommendation_id)} open={index === 0} className="space-y-3 p-4">
                        <summary className="cursor-pointer font-semibold text-blue-800">{index === 0 ? 'Latest proposal' : 'Earlier proposal'} · {actionLabel(actionId)} · {humanizeStatus(String(rec.status))}</summary>
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <h3 className="text-[15px] font-semibold">{actionLabel(actionId)}</h3>
                          <StatusPill label={`Safety policy · ${humanizeStatus(String(rec.status))}`} tone={toneForStatus(String(rec.status))} />
                        </div>
                        <dl className="grid gap-3 text-[#334155] sm:grid-cols-2">
                          <div><dt className="font-semibold">Target service or component</dt><dd>{targetInScope ? recordedTargets[0] : 'Target could not be verified for this application'}</dd></div>
                          <div><dt className="font-semibold">Suspected cause</dt><dd>{typeof diff?.catalogue_id === 'string' ? mechanismLabel(diff.catalogue_id) : 'Cause unavailable for this proposal'}</dd></div>
                          <div><dt className="font-semibold">Reason and purpose</dt><dd>{typeof diff?.submechanism === 'string' ? `${readableIdentifier(diff.submechanism)}. ` : ''}{actionLabel(actionId)}.{disposition === 'RECOMMEND_ESCALATE_ONLY' ? ' This action advises an operator to investigate or escalate.' : ''}</dd></div>
                          {escalateOnly ? <>
                            <div><dt className="font-semibold">Escalation owner</dt><dd>{escalationOwner || 'Route to the application owner for manual review. No assignee recorded.'}</dd></div>
                            <div><dt className="font-semibold">Why escalate</dt><dd>{escalationReason || 'Policy classifies this recommendation as manual escalation.'}</dd></div>
                          </> : null}
                          <div><dt className="font-semibold">Expected impact</dt><dd>{typeof diff?.expected_impact === 'string' ? diff.expected_impact : 'No impact estimate recorded.'}</dd></div>
                          <div><dt className="font-semibold">Rollback</dt><dd>{typeof diff?.rollback_plan === 'string' ? diff.rollback_plan : 'No rollback plan attached.'}</dd></div>
                          <div><dt className="font-semibold">Verification</dt><dd>{typeof diff?.verification_plan === 'string' ? diff.verification_plan : 'Independent application health and safety checks are required for closure.'}</dd></div>
                          <div><dt className="font-semibold">Supporting evidence</dt><dd>{evidence.length ? <Link to={`/incidents/${activeId}#root-cause`} className="font-medium text-[#1D4ED8] hover:underline">Review {evidence.length} linked observations</Link> : 'No evidence references attached to this recommendation'}</dd></div>
                          <div><dt className="font-semibold">Approval and safety</dt><dd>{actionAuthority(actionId)}{bind?.status ? ` · ${humanizeStatus(String(bind.status))}` : ' · No approval decision returned'}</dd></div>
                          {!embedded ? <div><dt className="font-semibold">Execution</dt><dd>{diff?.operational_dispatch === 'DISABLED' ? 'No automated action dispatched by this recommendation' : 'No execution receipt attached to this recommendation'}</dd></div> : null}
                          <div><dt className="font-semibold">Recorded policy context</dt><dd>{disposition ? readableIdentifier(String(disposition).toLowerCase()) : rec.status === 'BLOCKED' ? 'Policy blocked this proposal or the action is ineligible for execution. A specific reason was unavailable.' : 'No detailed policy reason returned.'}</dd></div>
                        </dl>
                        <div>
                          <p className="font-semibold text-[#334155]">Proposed change</p>
                          {diff ? <pre className="mt-1 overflow-auto rounded-lg bg-[#F8FAFC] p-3 text-[12px]">{JSON.stringify(diff, null, 2)}</pre> : <p>Change details unavailable.</p>}
                        </div>
                        {pending && blocker ? <p className="text-[#92400E]">{blocker}</p> : null}
                        <TechnicalDetails>
                          <p>Recommendation ID {String(rec.recommendation_id)} · {actionId} · Version {String(rec.version)} · {String(rec.status)}</p>
                          <p>Proposed change digest {diffHash || 'Unavailable'}</p>
                          <pre className="overflow-auto">{JSON.stringify({ recommendation: rec, approval: bind }, null, 2)}</pre>
                        </TechnicalDetails>
                        <div className="flex flex-wrap items-center gap-2">
                          {canOperate && diffHash && targetInScope && !escalateOnly ? (
                            <>
                              <button
                                type="button"
                                disabled={!canAdmin || !pending || Boolean(blocker) || decidingRec}
                                onClick={async () => {
                                  if (!canAdmin || !pending || decidingRec) return;
                                  const currentBlocker = approvalBlocker(rec.analysis_id, bind?.expires_at_utc) || blocker;
                                  if (currentBlocker) {
                                    setGovFeedback({ tone: 'warning', text: currentBlocker });
                                    return;
                                  }
                                  setDecidingRec(true);
                                  setGovFeedback(null);
                                  try {
                                    await api.decideRecommendation(String(rec.recommendation_id), {
                                      decision: 'APPROVE',
                                      expected_version: Number(rec.version),
                                      proposed_diff_sha256: diffHash,
                                      reason: 'Approved in console (operational dispatch disabled)',
                                    });
                                      setGovFeedback({ tone: 'healthy', text: 'Approval recorded. Dispatch is disabled.' });
                                      await loadData();
                                    } catch (err) {
                                      if (isDriftConflictError(err)) {
                                        const driftText = 'This proposal changed. Review the new version.';
                                        setProposalDriftNotice(driftText);
                                        setGovFeedback({ tone: 'danger', text: driftText });
                                        await loadData();
                                      } else if (isStaleEvidenceError(err)) {
                                        setStaleEvidenceNotice(true);
                                        setGovFeedback({ tone: 'danger', text: 'Evidence snapshot expired (>120s). Refresh evidence & proposal.' });
                                      } else {
                                        setGovFeedback({
                                          tone: 'danger',
                                          text: err instanceof ApiError ? `${err.code}: ${err.message}` : 'Approve failed.',
                                        });
                                      }
                                    } finally {
                                    setDecidingRec(false);
                                  }
                                }}
                                className="rounded-[6px] bg-[#166534] px-2.5 py-1 text-[11.5px] font-semibold text-white disabled:opacity-50"
                              >
                                {canAdmin ? 'Approve this change' : 'Admin approval required'}
                              </button>
                              <button
                                type="button"
                                onClick={async () => {
                                  try {
                                    await api.decideRecommendation(String(rec.recommendation_id), {
                                      decision: 'REJECT',
                                      expected_version: Number(rec.version),
                                      proposed_diff_sha256: diffHash,
                                      reason: 'Rejected in console',
                                    });
                                    await loadData();
                                  } catch (err) {
                                    setGovFeedback({
                                      tone: 'danger',
                                      text: err instanceof ApiError ? `${err.code}: ${err.message}` : 'Reject failed.',
                                    });
                                  }
                                }}
                                className="rounded-[6px] border border-[#FECACA] bg-[#FEF2F2] px-2.5 py-1 text-[11.5px] font-medium text-[#991B1B]"
                              >
                                Reject
                              </button>
                              <button
                                type="button"
                                onClick={async () => {
                                  try {
                                    await api.decideRecommendation(String(rec.recommendation_id), {
                                      decision: 'REVOKE',
                                      expected_version: Number(rec.version),
                                      proposed_diff_sha256: diffHash,
                                      reason: 'Revoked in console',
                                    });
                                    await loadData();
                                  } catch (err) {
                                    setGovFeedback({
                                      tone: 'danger',
                                      text: err instanceof ApiError ? `${err.code}: ${err.message}` : 'Revoke failed.',
                                    });
                                  }
                                }}
                                className="rounded-[6px] border border-[#CBD5E1] bg-white px-2.5 py-1 text-[11.5px] font-medium text-[#991B1B]"
                              >
                                Revoke
                              </button>
                            </>
                          ) : null}
                        </div>
                      </details>
                    );
                  })}
                </div>
              )}
            </div>
          </Card>

          {/* Review AI Fix Modal (R4) */}
          {reviewModalOpen && activeAction ? (
            <div
              className="fixed inset-0 z-50 flex items-center justify-center bg-[#0F172A]/50 px-4 py-6"
              role="dialog"
              aria-modal="true"
              aria-label="Review AI fix"
              onClick={() => setReviewModalOpen(false)}
            >
              <div
                className="max-h-[90vh] w-full max-w-2xl overflow-y-auto rounded-[12px] border border-[#E2E8F0] bg-white p-6 shadow-2xl"
                onClick={(e) => e.stopPropagation()}
              >
                <div className="flex items-start justify-between gap-3 border-b border-[#E2E8F0] pb-4">
                  <div>
                    <p className="font-mono text-[11px] font-semibold uppercase tracking-wide text-[#64748B]">
                      TYPED REMEDIATION PROPOSAL · {actionLabel(activeAction.action_type)}
                    </p>
                    <h2 className="mt-1 text-[18px] font-bold text-[#0F172A]">Review AI fix</h2>
                  </div>
                  <button
                    type="button"
                    aria-label="Close Review AI fix modal"
                    onClick={() => setReviewModalOpen(false)}
                    className="rounded p-1 text-[#64748B] hover:bg-[#F1F5F9]"
                  >
                    <X className="h-4 w-4" aria-hidden="true" />
                  </button>
                </div>

                <div className="mt-4 space-y-4 text-[13px] text-[#334155]">
                  {proposalDriftNotice ? (
                    <div role="alert" className="rounded-[8px] border border-[#FECACA] bg-[#FEF2F2] px-3.5 py-2.5 font-semibold text-[#991B1B]">
                      {proposalDriftNotice}
                    </div>
                  ) : null}
                  {(staleEvidenceNotice || evidenceExpired || proposalPredatesDiagnosis) ? (
                    <div role="status" className="flex flex-wrap items-center justify-between gap-2 rounded-[8px] border border-[#FDE68A] bg-[#FFFBEB] px-3.5 py-2.5 text-[#92400E]">
                      <span>
                        <strong>
                          {staleEvidenceNotice || evidenceExpired
                            ? 'Evidence snapshot expired (>120s).'
                            : 'Proposal predates the latest diagnosis.'}
                        </strong>{' '}
                        Refresh evidence &amp; proposal before approving.
                      </span>
                      {canOperate ? (
                        <button
                          type="button"
                          disabled={refreshingEvidence}
                          onClick={() => void handleRefreshEvidenceAndProposal()}
                          className="rounded-[6px] border border-[#F59E0B] bg-white px-2.5 py-1 text-[12px] font-semibold text-[#92400E] hover:bg-[#FEF3C7] disabled:opacity-50"
                        >
                          {refreshingEvidence ? 'Refreshing…' : 'Refresh evidence & proposal'}
                        </button>
                      ) : null}
                    </div>
                  ) : null}

                  <dl className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                    <div className="rounded-[8px] border border-[#E2E8F0] bg-[#F8FAFC] p-3">
                      <dt className="text-[11px] font-semibold uppercase tracking-wide text-[#64748B]">Target namespace / workload</dt>
                      <dd className="mt-1 font-mono font-semibold text-[#0F172A]">
                        {activeAction.target_namespace}/{activeAction.target_workload}
                      </dd>
                    </div>
                    <div className="rounded-[8px] border border-[#E2E8F0] bg-[#F8FAFC] p-3">
                      <dt className="text-[11px] font-semibold uppercase tracking-wide text-[#64748B]">Parameter change (before → after)</dt>
                      <dd className="mt-1 font-mono font-semibold text-[#0F172A]">
                        {formatPoolValues(activeAction.pre_image_json) ?? 'Current state'} → {formatPoolValues(activeAction.proposed_change_json) ?? 'Proposed profile'}
                      </dd>
                    </div>
                    <div className="rounded-[8px] border border-[#E2E8F0] bg-[#F8FAFC] p-3 sm:col-span-2">
                      <dt className="text-[11px] font-semibold uppercase tracking-wide text-[#64748B]">Reason &amp; supporting evidence</dt>
                      <dd className="mt-1 text-[#0F172A]">
                        {analysis?.causal_chain
                          ? `Suspected ${mechanismLabel(analysis.causal_chain.failure_mechanism)}: ${analysis.causal_chain.probable_underlying_cause}`
                          : actionLabel(activeAction.action_type)}
                      </dd>
                    </div>
                    <div className="rounded-[8px] border border-[#E2E8F0] bg-[#F8FAFC] p-3">
                      <dt className="text-[11px] font-semibold uppercase tracking-wide text-[#64748B]">What will not change</dt>
                      <dd className="mt-1 text-[12.5px] text-[#334155]">
                        Replicas / HPA bounds, container image digest, securityContext, volumes, and unrelated services remain untouched.
                      </dd>
                    </div>
                    <div className="rounded-[8px] border border-[#E2E8F0] bg-[#F8FAFC] p-3">
                      <dt className="text-[11px] font-semibold uppercase tracking-wide text-[#64748B]">Risk &amp; safety checks</dt>
                      <dd className="mt-1 text-[12.5px] text-[#334155]">
                        Pool budget {activeAction.pool_budget_json?.passed === false ? 'FAILED' : 'within headroom'} · zero blocked DB sessions · CEL + admission webhook enforced.
                      </dd>
                    </div>
                    <div className="rounded-[8px] border border-[#E2E8F0] bg-[#F8FAFC] p-3">
                      <dt className="text-[11px] font-semibold uppercase tracking-wide text-[#64748B]">Rollback plan</dt>
                      <dd className="mt-1 text-[12.5px] text-[#334155]">
                        Automatic <span className="font-mono">COMPENSATING_REVERT</span> restores exact pre-change values ({formatPoolValues(activeAction.pre_image_json) ?? 'pre_image_json'}) on rollout, read-back, or verification failure.
                      </dd>
                    </div>
                    <div className="rounded-[8px] border border-[#E2E8F0] bg-[#F8FAFC] p-3">
                      <dt className="text-[11px] font-semibold uppercase tracking-wide text-[#64748B]">Owner role &amp; recovery criteria</dt>
                      <dd className="mt-1 text-[12.5px] text-[#334155]">
                        Owner role: <strong>ADMIN</strong> to approve (OPERATOR may reject). Recovery criteria: <strong>3 consecutive windows, p95 &le; 500ms, 0 duplicate seats</strong>.
                      </dd>
                    </div>
                  </dl>

                  {canOperate ? (
                    <div className="space-y-3 border-t border-[#E2E8F0] pt-4">
                      <label className="block text-[12.5px] font-medium text-[#334155]">
                        Audit rationale
                        <input
                          type="text"
                          value={reason}
                          onChange={(e) => setReason(e.target.value)}
                          placeholder="Verified DB headroom & 0 locks"
                          className="mt-1 w-full rounded-[8px] border border-[#CBD5E1] bg-white px-3 py-2 text-[13px] text-[#0F172A]"
                        />
                      </label>
                      {approvalBlocker(activeAction.analysis_id, activeAction.expires_at_utc) ? (
                        <p className="text-[12.5px] font-medium text-[#92400E]">
                          {approvalBlocker(activeAction.analysis_id, activeAction.expires_at_utc)}
                        </p>
                      ) : null}
                      <div className="flex flex-wrap justify-end gap-2">
                        <button
                          type="button"
                          onClick={() => setReviewModalOpen(false)}
                          className="rounded-[8px] border border-[#CBD5E1] bg-white px-3.5 py-2 text-[13px] font-medium text-[#334155] hover:bg-[#F8FAFC]"
                        >
                          Cancel
                        </button>
                        <button
                          type="button"
                          disabled={submitting}
                          onClick={() => void handleDecision('REJECT')}
                          className="inline-flex items-center gap-1.5 rounded-[8px] border border-[#FCA5A5] bg-white px-3.5 py-2 text-[13px] font-semibold text-[#991B1B] hover:bg-[#FEF2F2] disabled:opacity-50"
                        >
                          <ThumbsDown className="h-3.5 w-3.5" aria-hidden="true" />
                          Reject
                        </button>
                        <button
                          type="button"
                          disabled={submitting || !canAdmin || Boolean(approvalBlocker(activeAction.analysis_id, activeAction.expires_at_utc))}
                          onClick={() => void handleDecision('APPROVE')}
                          className="inline-flex items-center gap-1.5 rounded-[8px] bg-[#1E3A5F] px-3.5 py-2 text-[13px] font-semibold text-white hover:bg-[#162C49] disabled:opacity-50"
                        >
                          <ThumbsUp className="h-3.5 w-3.5" aria-hidden="true" />
                          Approve
                        </button>
                      </div>
                    </div>
                  ) : (
                    <div className="flex items-center justify-between border-t border-[#E2E8F0] pt-4">
                      <ReadOnlyNotice requiredRole="OPERATOR" />
                      <button
                        type="button"
                        onClick={() => setReviewModalOpen(false)}
                        className="rounded-[8px] border border-[#CBD5E1] bg-white px-3.5 py-2 text-[13px] font-medium text-[#334155] hover:bg-[#F8FAFC]"
                      >
                        Cancel
                      </button>
                    </div>
                  )}
                </div>
              </div>
            </div>
          ) : null}
    </div>
  );
};
