import { assistantState } from '../incidentReview';
import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { Link, useLocation, useParams } from 'react-router-dom';
import {
  AlertTriangle,
  ArrowLeft,
  BookOpen,
  Check,
  CheckCircle2,
  Clock,
  Download,
  MessageSquare,
  RefreshCw,
  RotateCw,
  Send,
  ShieldAlert,
  ShieldCheck,
  Wrench,
} from 'lucide-react';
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
  SafeMarkdown,
  SeverityBadge,
  StatusPill,
  TechnicalDetails,
  formatMs,
  formatUtcTime,
  formatIstTime,
  humanizeStatus,
  shortDigest,
  toneForStatus,
} from '../components/ui';
import { IncidentApprovalReview } from './RemediationPage';
import { TraceWaterfall } from '../components/TraceWaterfall';
import { SavedIncidentEvidence } from '../components/SavedIncidentEvidence';
import { useApplicationNames } from '../context/useApplicationNames';
import {
  actionAuthority,
  actionLabel,
  applicationLabel,
  copy,
  incidentNextStep,
  incidentTitle,
  mechanismLabel,
  observedSymptomLabel,
  readableIdentifier,
  statusLabel,
} from '../presentation';
import { buildLifecycleStages, buildTroubleshootingGuide } from '../troubleshooting';
import { ACTIVE_INCIDENT_STATUSES, currentRecommendation, knowledgeCitationPath, recommendationDiff, useIncidentTargets, useVisibilityPolling } from '../incidentHelpers';
import { useAuth } from '../context/AuthContext';
import { api, ApiError } from '../services/api';
import type {
  AgentHypothesis,
  AnalysisDetail,
  AnalysisJobRecord,
  AskConversationTurn,
  AskIncidentResponse,
  AskQuickAction,
  EvidenceItem,
  ContextBundleSnapshot,
  EvidenceSnapshotSummary,
  IncidentDetailResponse,
  IncidentRecord,
  IncidentTimelineEvent,
  KnowledgeDocumentRecord,
  RecoveryAttributionRecord,
  RemediationActionRecord,
  StateTransitionRecord,
} from '../types/api';

const ORDER_PROCESSOR_STATUS = `docker exec aiops-course-local-control-plane kubectl --kubeconfig=/etc/kubernetes/admin.conf -n app-workload exec deployment/order-processor -- python -c "import urllib.request; print(urllib.request.urlopen('http://127.0.0.1:8010/orders/stats', timeout=3).read().decode())"`;

const ASK_QUICK_BUTTONS: ReadonlyArray<{ action: AskQuickAction; label: string }> = [
  { action: 'what_failed', label: 'What failed?' },
  { action: 'how_do_you_know', label: 'How do you know?' },
  { action: 'what_next', label: 'What should I try next?' },
  { action: 'can_system_fix', label: 'Can the system fix this?' },
];

function repairabilityTone(status: AskIncidentResponse['repairability_status']): 'healthy' | 'warning' | 'neutral' {
  if (status === 'Ready to repair') return 'healthy';
  if (status === 'Manual action needed') return 'warning';
  return 'neutral';
}

function runtimeStateTone(state: AskIncidentResponse['runtime_state']): 'healthy' | 'warning' | 'neutral' {
  if (state === 'COMPLETED') return 'healthy';
  if (state === 'TIMEOUT_FALLBACK' || state === 'UNAVAILABLE_FALLBACK') return 'warning';
  return 'neutral';
}

function stageBadgeTone(state: 'done' | 'active' | 'abstained' | 'failed' | 'pending'): 'healthy' | 'info' | 'warning' | 'danger' | 'neutral' {
  if (state === 'done') return 'healthy';
  if (state === 'active') return 'info';
  if (state === 'abstained') return 'warning';
  if (state === 'failed') return 'danger';
  return 'neutral';
}

export const IncidentWorkspacePage: React.FC = () => {
  const { incidentId } = useParams<{ incidentId: string }>();
  const { hash } = useLocation();
  const { canOperate } = useAuth();
  const apps = useApplicationNames();

  const [detail, setDetail] = useState<IncidentDetailResponse | null>(null);
  const [analysis, setAnalysis] = useState<AnalysisDetail | null>(null);
  const [actions, setActions] = useState<RemediationActionRecord[]>([]);
  const [recommendations, setRecommendations] = useState<Array<Record<string, unknown>>>([]);
  const [attributions, setAttributions] = useState<RecoveryAttributionRecord[]>([]);
  const [timeline, setTimeline] = useState<IncidentTimelineEvent[]>([]);
  const [snapshots, setSnapshots] = useState<EvidenceSnapshotSummary[]>([]);
  const [stateTransitions, setStateTransitions] = useState<StateTransitionRecord[]>([]);
  const [knowledgeDocs, setKnowledgeDocs] = useState<KnowledgeDocumentRecord[]>([]);
  const [channels, setChannels] = useState<Array<Record<string, unknown>>>([]);
  const [deliveries, setDeliveries] = useState<Array<Record<string, unknown>> | null>(null);
  const [savedEvidence, setSavedEvidence] = useState<{ analysisId: string; bundle: ContextBundleSnapshot } | null>(null);
  const [loadingBundle, setLoadingBundle] = useState(false);
  const [bundleError, setBundleError] = useState<string | null>(null);

  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const [busyAction, setBusyAction] = useState<string | null>(null);
  const [feedback, setFeedback] = useState<{ tone: 'healthy' | 'warning' | 'danger'; text: string } | null>(null);
  const [copyStatus, setCopyStatus] = useState('');
  const [interventionSummary, setInterventionSummary] = useState('');
  const [closureNotes, setClosureNotes] = useState('');
  const [queuedVerificationId, setQueuedVerificationId] = useState<string | null>(null);
  const [investigationJob, setInvestigationJob] = useState<AnalysisJobRecord | null>(null);
  const [investigationError, setInvestigationError] = useState<string | null>(null);
  const [askQuestion, setAskQuestion] = useState('');
  const [askLoading, setAskLoading] = useState(false);
  const [askError, setAskError] = useState<unknown>(null);
  const [historyAI, setHistoryAI] = useState<AskIncidentResponse[]>([]);
  const [askResponse, setAskResponse] = useState<AskIncidentResponse | null>(null);
  const [lastAskRequest, setLastAskRequest] = useState<{ question?: string; quickAction?: AskQuickAction } | null>(null);
  const askAbortRef = useRef<AbortController | null>(null);
  const investigationSubmit = useRef<string | null>(null);
  const routeIdRef = useRef(incidentId);
  routeIdRef.current = incidentId;
  const inFlightRef = useRef(false);
  const analysisRef = useRef<AnalysisDetail | null>(null);

  const loadWorkspace = useCallback(
    async (signal?: AbortSignal, silent = false) => {
      if (!incidentId) return;
      if (inFlightRef.current && silent) return;
      if (!silent) {
        setLoading(true);
        setError(null);
      } else {
        setRefreshing(true);
      }
      inFlightRef.current = true;
      try {
        const [incDetail, actionList, timelineData, notifRes] = await Promise.all([
          api.getIncidentDetail(incidentId, signal),
          api.getIncidentActions(incidentId, signal).catch(() => []),
          api.getIncidentTimeline(incidentId, signal).catch(() => null),
          api.getNotifications(signal).catch(() => null),
        ]);
        if (signal?.aborted || routeIdRef.current !== incidentId) return;

        setDetail(incDetail);
        setActions(actionList.length > 0 ? actionList : incDetail.actions ?? []);
        setChannels(notifRes?.channels ?? []);
        setDeliveries(notifRes ? (notifRes.deliveries ?? []).filter((d) => String(d.incident_id ?? '') === incidentId) : null);
        const mergedRecs =
          timelineData?.recommendations && timelineData.recommendations.length > 0
            ? timelineData.recommendations
            : incDetail.recommendations ?? [];
        setRecommendations(mergedRecs);
        setAttributions(timelineData?.recovery_attributions ?? []);
        setTimeline(timelineData?.timeline ?? []);
        setSnapshots(timelineData?.snapshots ?? []);
        setStateTransitions(timelineData?.state_transitions ?? []);

        const analysisId = incDetail.latest_analysis?.analysis_id ?? incDetail.incident.latest_analysis_id;
        let resolvedAnalysis: AnalysisDetail | null = null;
        if (incDetail.latest_analysis && incDetail.latest_analysis.ranked_candidates) {
          resolvedAnalysis = incDetail.latest_analysis;
        } else if (analysisId && analysisId === analysisRef.current?.analysis_id) {
          resolvedAnalysis = analysisRef.current;
        } else if (analysisId) {
          resolvedAnalysis = await api.getAnalysis(analysisId, signal);
        }
        if (signal?.aborted || routeIdRef.current !== incidentId) return;
        analysisRef.current = resolvedAnalysis;
        setAnalysis(resolvedAnalysis);
        setError(null);
      } catch (err) {
        if (routeIdRef.current === incidentId && !(err instanceof DOMException && err.name === 'AbortError')) {
          setError(err);
        }
      } finally {
        inFlightRef.current = false;
        if (!signal?.aborted && routeIdRef.current === incidentId) {
          setLoading(false);
          setRefreshing(false);
        }
      }
    },
    [incidentId],
  );

  useEffect(() => {
    const controller = new AbortController();
    setDetail(null);
    setAnalysis(null);
    analysisRef.current = null;
    setFeedback(null);
    setCopyStatus('');
    setSavedEvidence(null);
    setLoadingBundle(false);
    setBundleError(null);
    setInterventionSummary('');
    setClosureNotes('');
    setQueuedVerificationId(null);
    setInvestigationJob(null);
    setInvestigationError(null);
    askAbortRef.current?.abort();
    setAskQuestion('');
    setAskLoading(false);
    setAskError(null);
    setHistoryAI([]);
    setAskResponse(null);
    void loadWorkspace(controller.signal, false);
    return () => {
      controller.abort();
      askAbortRef.current?.abort();
    };
  }, [loadWorkspace]);

  const incidentRaw = detail?.incident.incident_id === incidentId ? detail?.incident : undefined;
  const investigationPending = investigationJob?.incident_id === incidentId &&
    (investigationJob?.state === 'QUEUED' || investigationJob?.state === 'RUNNING');
  const shouldAutoPoll = Boolean(
    incidentRaw && ACTIVE_INCIDENT_STATUSES.has(incidentRaw.status) && busyAction === null && !investigationPending,
  );
  useVisibilityPolling(
    async (signal) => {
      await loadWorkspace(signal, true);
    },
    10_000,
    shouldAutoPoll,
  );

  async function handleAck() {
    if (!detail) return;
    setBusyAction('ack');
    setFeedback(null);
    try {
      await api.acknowledgeIncident(detail.incident.incident_id, detail.incident.state_version);
      setFeedback({ tone: 'healthy', text: 'Incident acknowledged and recorded in audit_events (BR-09).' });
      await loadWorkspace(undefined, true);
    } catch (err) {
      setFeedback({
        tone: 'danger',
        text: err instanceof ApiError ? `${err.code}: ${err.message}` : 'Acknowledgment failed.',
      });
    } finally {
      setBusyAction(null);
    }
  }

  useVisibilityPolling(async (signal) => {
    if (!investigationJob || investigationJob.incident_id !== incidentId) return;
    try {
      const job = await api.getJob(investigationJob.job_id, signal);
      if (signal.aborted) return;
      if (job.state === 'SUCCEEDED') await loadWorkspace(undefined, true);
      if (signal.aborted || routeIdRef.current !== incidentId) return;
      setInvestigationJob(job);
      setInvestigationError(null);
    } catch (err) {
      if (!signal.aborted) {
        setInvestigationError(err instanceof ApiError
          ? `${err.code}: ${err.message}`
          : 'Job status unavailable. This page will retry the status check.');
      }
    }
  }, 2000, investigationPending);

  async function handleReanalyze() {
    if (!incidentId || !canOperate || busyAction || investigationPending || investigationSubmit.current) return;
    investigationSubmit.current = incidentId;
    setBusyAction('reanalyze');
    setInvestigationError(null);
    setInvestigationJob(null);
    try {
      const job = await api.triggerAnalysis(incidentId, undefined, { refresh_proposal: true });
      if (routeIdRef.current !== incidentId) return;
      setInvestigationJob(job);
      if (job.state === 'SUCCEEDED') await loadWorkspace(undefined, true);
    } catch (err) {
      if (routeIdRef.current === incidentId) {
        setInvestigationError(err instanceof ApiError ? `${err.code}: ${err.message}` : 'Investigation could not be queued.');
      }
    } finally {
      investigationSubmit.current = null;
      setBusyAction(null);
    }
  }

  async function handleRecordManualRestoreAndVerify() {
    if (!detail) return;
    setBusyAction('intervention');
    setFeedback(null);
    const recActionId = typeof activeRec?.action_id === 'string' ? activeRec.action_id : undefined;
    const recId = typeof activeRec?.recommendation_id === 'string' ? activeRec.recommendation_id : undefined;
    const mech = analysis?.causal_chain?.failure_mechanism;
    const target = [analysis?.causal_chain?.originating_component, analysis?.causal_chain?.affected_component]
      .find(targets.matches) ?? detail.incident.app_id;
    const summaryText =
      interventionSummary.trim() ||
      `Operator manually restored ${target}${mech ? ` (${mech})` : ''}; starting independent 3-window verification.`;

    try {
      const res = await api.recordIncidentIntervention(detail.incident.incident_id, {
        intervention_type: 'MANUAL_INTERVENTION',
        summary: summaryText,
        action_id: recActionId,
        recommendation_id: recId,
        queue_verification: true,
      });
      setInterventionSummary('');
      setQueuedVerificationId(typeof res.verification_job_id === 'string' ? res.verification_job_id : null);
      setFeedback({
        tone: 'healthy',
        text: 'Manual restoration recorded. Keep representative healthy traffic running while verification gathers evidence.',
      });
      await loadWorkspace(undefined, true);
    } catch (err) {
      setFeedback({
        tone: 'danger',
        text: err instanceof ApiError ? `${err.code}: ${err.message}` : 'Recording manual intervention failed.',
      });
    } finally {
      setBusyAction(null);
    }
  }

  async function handleRequestRecoveryCheck() {
    if (!detail) return;
    setBusyAction('verify');
    setFeedback(null);
    const recActionId = typeof activeRec?.action_id === 'string' ? activeRec.action_id : undefined;
    try {
      const res = await api.evaluateRecoveryV2({
        incident_id: detail.incident.incident_id,
        action_id: recActionId,
      });
      setQueuedVerificationId(typeof res.verification_job_id === 'string' ? res.verification_job_id : null);
      setFeedback({ tone: 'warning', text: 'Recovery check queued. This page refreshes as the verifier records results.' });
      await loadWorkspace(undefined, true);
    } catch (err) {
      setFeedback({
        tone: 'danger',
        text: err instanceof ApiError ? `${err.code}: ${err.message}` : 'Verification request failed.',
      });
    } finally {
      setBusyAction(null);
    }
  }

  async function handleAuthorizedResolution(disposition: 'RESOLVED_MANUAL' | 'CLOSED') {
    if (!detail) return;
    const notes = closureNotes.trim();
    if (notes.length < 3) {
      setFeedback({ tone: 'danger', text: 'Enter at least 3 characters of verification/closure notes before recording resolution.' });
      return;
    }
    setBusyAction(disposition);
    setFeedback(null);
    try {
      await api.reviewIncident(detail.incident.incident_id, {
        disposition,
        notes,
        expected_state_version: detail.incident.state_version,
      });
      setClosureNotes('');
      setFeedback({
        tone: 'healthy',
        text: `Incident status updated to ${statusLabel(disposition)} and recorded in audit_events (BR-21).`,
      });
      await loadWorkspace(undefined, true);
    } catch (err) {
      setFeedback({
        tone: 'danger',
        text: err instanceof ApiError ? `${err.code}: ${err.message}` : 'Incident resolution failed.',
      });
    } finally {
      setBusyAction(null);
    }
  }

  async function handleAskAi(opts: { question?: string; quickAction?: AskQuickAction }) {
    if (!incidentId) return;
    const trimmed = (opts.question ?? '').trim();
    if (!trimmed && !opts.quickAction) return;
    setLastAskRequest({ question: trimmed || undefined, quickAction: opts.quickAction });
    askAbortRef.current?.abort();
    const ctrl = new AbortController();
    askAbortRef.current = ctrl;
    setAskLoading(true);
    setAskError(null);
    try {
      const priorTurns = askResponse ? [...historyAI.slice(-4), askResponse] : historyAI.slice(-4);
      const conversationHistory: AskConversationTurn[] = priorTurns.flatMap((turn) => [
        { role: 'user' as const, content: turn.question.slice(0, 500) },
        { role: 'assistant' as const, content: turn.answer.slice(0, 1200) },
      ]);
      const res = await api.askIncident(
        incidentId,
        {
          question: trimmed || undefined,
          quick_action: opts.quickAction,
          conversation_history: conversationHistory.length > 0 ? conversationHistory : undefined,
        },
        ctrl.signal,
      );
      if (ctrl.signal.aborted || routeIdRef.current !== incidentId) return;
      if (askResponse) setHistoryAI(prev => [...prev.slice(-4), askResponse]);
      setAskResponse({ ...res, question: trimmed || res.question });
      if (!opts.quickAction && trimmed) {
        setAskQuestion('');
      }
    } catch (err) {
      if (ctrl.signal.aborted || routeIdRef.current !== incidentId) return;
      if (!(err instanceof DOMException && err.name === 'AbortError')) {
        setAskError(err);
      }
    } finally {
      if (!ctrl.signal.aborted && routeIdRef.current === incidentId) {
        setAskLoading(false);
      }
    }
  }

  function scrollToEvidenceAnchor(anchor: string) {
    const id = anchor.startsWith('#') ? anchor.slice(1) : anchor;
    if (!id) return;
    const decodedId = decodeURIComponent(id);
    const target = document.getElementById(id) ?? document.getElementById(decodedId);
    if (!target) return;
    target.closest('details')?.setAttribute('open', '');
    target.focus({ preventScroll: true });
    target.scrollIntoView({ behavior: 'smooth', block: 'center' });
  }


  const analysisId = analysis?.analysis_id;
  const loadBundle = useCallback(async (signal?: AbortSignal) => {
    if (!analysisId) return;
    setLoadingBundle(true);
    setBundleError(null);
    try {
      const data = await api.getAnalysisBundle(analysisId, signal);
      if (!signal?.aborted) setSavedEvidence({ analysisId, bundle: data });
    } catch (err) {
      if (!signal?.aborted) {
        setBundleError(err instanceof ApiError
          ? `Saved evidence unavailable (${err.code}). ${err.message}`
          : 'Saved evidence could not be loaded. Try again.');
      }
    } finally {
      if (!signal?.aborted) setLoadingBundle(false);
    }
  }, [analysisId]);



  useEffect(() => {
    const controller = new AbortController();
    void api.getKnowledgeDocuments(controller.signal)
      .then((docs) => { if (!controller.signal.aborted) setKnowledgeDocs(docs); })
      .catch(() => { if (!controller.signal.aborted) setKnowledgeDocs([]); });
    return () => controller.abort();
  }, []);

  const bundle = savedEvidence && savedEvidence.analysisId === analysis?.analysis_id ? savedEvidence.bundle : null;

  const incident: IncidentRecord | undefined = useMemo(() => {
    if (!incidentRaw) return undefined;
    return {
      ...incidentRaw,
      failure_mechanism: incidentRaw.failure_mechanism ?? analysis?.causal_chain?.failure_mechanism ?? null,
      latest_decision: incidentRaw.latest_decision ?? analysis?.decision ?? null,
      affected_service: incidentRaw.affected_service ?? analysis?.causal_chain?.affected_component ?? undefined,
    };
  }, [analysis, incidentRaw]);

  useEffect(() => {
    if (loading || !incident?.incident_id || !hash) return;
    const target = document.getElementById(hash.slice(1));
    if (hash === '#saved-evidence') target?.querySelector('details')?.setAttribute('open', '');
    target?.closest('details')?.setAttribute('open', '');
    target?.focus({ preventScroll: true });
    target?.scrollIntoView();
  }, [hash, incident?.incident_id, loading]);

  const latestBreachAt = Math.max(
    Date.parse(incident?.last_impact_utc || incident?.first_impact_utc || incident?.created_at_utc || '') || 0,
    ...timeline.filter((event) => ['SLI_BREACH', 'REPEAT_BREACH', 'OBSERVER_EVIDENCE_SHIFT_REANALYSIS'].includes(event.event_type))
      .map((event) => Date.parse(event.occurred_at_utc) || 0),
  );
  const lastRestoration = timeline
    .filter((event) => ['MANUAL_INTERVENTION', 'OPERATOR_RESTORE', 'NATIVE_K8S_SCALING', 'FAULT_EXPIRED_CLEANUP'].includes(event.event_type))
    .sort((a, b) => Date.parse(b.occurred_at_utc) - Date.parse(a.occurred_at_utc))[0];
  const restoreAt = Date.parse(lastRestoration?.occurred_at_utc ?? '') || 0;
  const restoration = restoreAt >= latestBreachAt ? lastRestoration : undefined;
  const latestReceipt = attributions[0] ?? null;
  const observedAt = latestReceipt?.supporting_records_json?.evidence?.observed_at_utc;
  const latestAttribution = latestReceipt && Date.parse(latestReceipt.created_at_utc) > latestBreachAt &&
    Date.parse(latestReceipt.created_at_utc) >= restoreAt &&
    (!observedAt || (Date.parse(observedAt) > latestBreachAt && Date.parse(observedAt) >= restoreAt))
    ? latestReceipt : null;
  const currentAttributions = useMemo(() => latestAttribution ? [latestAttribution] : [], [latestAttribution]);

  const targets = useIncidentTargets(incident?.app_id);
  const scopedActions = actions.filter((action) =>
    action.incident_id === incident?.incident_id && targets.matches(action.target_workload));
  const scopedRecommendations = recommendations.filter((item) => {
    const target = recommendationDiff(item)?.target_entity ?? item.target_entity_id;
    return item.incident_id === incident?.incident_id &&
      (!item.app_id || item.app_id === incident?.app_id) && (!target || targets.matches(target));
  });
  const hypotheses = (analysis?.agent_investigation?.hypotheses ?? analysis?.agent_investigation?.hypotheses_json ?? []) as Array<AgentHypothesis & {
    component_uid?: string | null;
    verdict?: string;
    supporting_evidence_ids?: string[];
    contradicting_evidence_ids?: string[];
    cited_chunk_ids?: string[];
  }>;
  const validatedCitations = analysis?.agent_investigation?.citations_valid
    ? analysis.agent_investigation.cited_chunk_ids : [];
  const troubleshooting = useMemo(
    () =>
      incident
        ? buildTroubleshootingGuide({
            incident,
            analysis,
            apps,
            recommendations: scopedRecommendations,
            actions: scopedActions,
            snapshots,
            attributions: currentAttributions,
            knowledgeDocs,
          })
        : null,
    [analysis, apps, currentAttributions, incident, knowledgeDocs, scopedActions, scopedRecommendations, snapshots],
  );

  const lifecycleStages = useMemo(
    () =>
      incident
        ? buildLifecycleStages({
            incident,
            analysis,
            recommendations,
            actions,
            attributions: currentAttributions,
            timeline: timeline.filter((event) => Date.parse(event.occurred_at_utc) >= latestBreachAt ||
              !['MANUAL_INTERVENTION', 'OPERATOR_RESTORE'].includes(event.event_type)),
            stateTransitions,
          })
        : [],
    [actions, analysis, currentAttributions, incident, latestBreachAt, recommendations, stateTransitions, timeline],
  );

  const activeRec = currentRecommendation(scopedRecommendations);

  const queuedLocally = Boolean(queuedVerificationId &&
    !attributions.some((receipt) => receipt.supporting_records_json?.job_id === queuedVerificationId));
  const verificationRunning = Boolean(incident?.verification_in_progress || incident?.status === 'VERIFYING');
  const latestVerdict = latestAttribution?.supporting_records_json?.verdict ?? null;
  const latestSafeToClose = !queuedLocally && !verificationRunning && latestVerdict === 'VERIFIED_RECOVERY' &&
    latestAttribution?.supporting_records_json?.safe_to_close === true;
  const isResolved = Boolean(incident && ['RESOLVED_VERIFIED', 'RESOLVED_MANUAL', 'CLOSED'].includes(incident.status));
  const recoveryStatus = isResolved ? 'Incident resolved'
    : verificationRunning ? 'Verifying recovery'
    : queuedLocally ? 'Waiting for healthy telemetry'
    : latestSafeToClose ? 'Recovery verified'
    : latestVerdict ? statusLabel(latestVerdict)
    : restoration ? 'Restoration recorded'
    : 'No recovery outcome recorded';
  const checkEntries = Object.entries(latestAttribution?.supporting_records_json?.checks ?? {});
  const probeWindows = latestAttribution?.supporting_records_json?.evidence?.observed_windows ?? [];
  const promWindows = latestAttribution?.supporting_records_json?.evidence?.independent_metrics?.windows ?? [];
  const recoveryStep = isResolved ? 4
    : verificationRunning ? 2
    : queuedLocally ? 1
    : latestVerdict ? 3
    : restoration ? 0
    : -1;

  const summaryCutoff = analysis?.analysis_cutoff_utc;
  const summaryEvidenceEarlier = Date.parse(summaryCutoff ?? '') < latestBreachAt;
  const matchingSnapshots = snapshots.filter((snapshot) =>
    snapshot.incident_id === incidentId &&
    Date.parse(snapshot.analysis_cutoff_utc) === Date.parse(summaryCutoff ?? ''));
  const recommendationSnapshot = recommendations.find((rec) => rec.analysis_id === analysis?.analysis_id && rec.incident_id === incidentId);
  const proposedSnapshotId = recommendationSnapshot ? recommendationDiff(recommendationSnapshot)?.evidence_snapshot_id : null;
  const snapshotId = analysis?.bundle_s3_uri?.match(/^pg:\/\/evidence_snapshots\/(.+)$/)?.[1]
    ?? (typeof proposedSnapshotId === 'string' ? proposedSnapshotId : undefined);
  const analysisSnapshot = snapshotId ? matchingSnapshots.find((snapshot) => snapshot.snapshot_id === snapshotId)
    : matchingSnapshots.length === 1 ? matchingSnapshots[0] : undefined;
  const windowStart = analysisSnapshot?.window_start_utc ?? bundle?.window_start_utc;
  const windowEnd = analysisSnapshot?.window_end_utc ?? bundle?.window_end_utc;
  const needsBundleWindow = !analysisSnapshot && Boolean(analysis?.evidence_items?.length && analysis.bundle_s3_uri);
  useEffect(() => {
    if (!needsBundleWindow) return;
    const controller = new AbortController();
    void loadBundle(controller.signal);
    return () => controller.abort();
  }, [loadBundle, needsBundleWindow]);

  function observationLink(observation: EvidenceItem) {
    const modality = observation.modality.toLowerCase();
    const route = ['metric', 'metrics', 'db_stat'].includes(modality) ? 'metrics'
      : ['log', 'logs', 'k8s_event'].includes(modality) ? 'logs'
      : ['trace', 'traces'].includes(modality) ? 'traces' : null;
    if (!route || !incidentId || !observation.component_uid || observation.component_uid === 'unknown' ||
        typeof windowStart !== 'string' || typeof windowEnd !== 'string' ||
        !Number.isFinite(Date.parse(windowStart)) || !(Date.parse(windowEnd) > Date.parse(windowStart))) return null;
    const params = new URLSearchParams({
      service: observation.component_uid,
      incident_id: incidentId,
      start_utc: windowStart,
      end_utc: windowEnd,
    });
    return { path: `/${route}?${params}`, label: `Open ${route}` };
  }

  const reviewRecovery = isResolved || verificationRunning || queuedLocally || Boolean(restoration) || latestSafeToClose;
  const recoverySteps = [
    { label: 'Restoration recorded', detail: restoration ? formatIstTime(restoration.occurred_at_utc) : 'No restoration recorded after the latest detection' },
    { label: 'Collecting healthy evidence', detail: recoveryStep === 1 ? 'Waiting for a verifier result. Keep representative healthy traffic running.' : 'Three fresh observation windows required' },
    { label: 'Verifying recovery', detail: verificationRunning ? 'Verifier in progress. Window results appear on the receipt.' : 'Independent probe, traffic, health and safety checks' },
    { label: 'Verification result', detail: latestVerdict ? statusLabel(latestVerdict) : 'Awaiting a recorded result' },
    { label: 'Authorized closure', detail: isResolved ? statusLabel(incident?.status) : latestSafeToClose ? 'Ready for operator review' : 'Awaiting verified recovery' },
  ];

  const primaryAction = scopedActions[0] ?? null;
  const effectiveVerdict = primaryAction?.state === 'PROPOSED_AWAITING_APPROVAL' ? null : latestVerdict;
  const latestDelivery = deliveries?.[0] ?? null;
  const latestDeliveryStatus = latestDelivery ? String(latestDelivery.status ?? 'UNKNOWN').toUpperCase() : null;
  const latestChannel = channels.find((channel) => channel.channel_id === latestDelivery?.channel_id);
  const notificationReason = latestDelivery?.event_type ?? latestDelivery?.reason;
  const notificationError = latestDelivery?.error_class;

  const approvalPillar = useMemo(() => {
    if (primaryAction) {
      const approvalStatus = primaryAction.approved_at_utc ? 'Approved' : primaryAction.state === 'PROPOSED_AWAITING_APPROVAL' ? 'Awaiting approval' : 'No approval recorded';
      return {
        status: approvalStatus,
        tone: primaryAction.approved_at_utc ? 'healthy' as const : 'neutral' as const,
        detail: `${actionLabel(primaryAction.action_type)} on ${primaryAction.target_workload} (${copy.dispatchDisabled})`,
      };
    }
    if (activeRec) {
      return {
        status: humanizeStatus(String(activeRec.status ?? 'PROPOSED')),
        tone: toneForStatus(String(activeRec.status ?? 'PROPOSED')),
        detail: `${actionLabel(String(activeRec.action_id ?? ''))} · ${actionAuthority(String(activeRec.action_id ?? ''))}`,
      };
    }
    return {
      status: 'No action proposed',
      tone: 'neutral' as const,
      detail: summaryEvidenceEarlier ? 'Repair blocked until fresh evidence is collected.' : 'Read-only checks recommended first.',
    };
  }, [activeRec, primaryAction, summaryEvidenceEarlier]);

  const executionPillar = useMemo(() => {
    if (restoration) {
      return {
        status: 'Manual restoration recorded',
        tone: 'info' as const,
        detail: `Recorded ${formatIstTime(restoration.occurred_at_utc)}. Independent check required to confirm recovery.`,
      };
    }
    if (primaryAction && ['OBSERVED', 'VERIFIED_RECOVERY', 'MITIGATED_TRANSIENT'].includes(primaryAction.state)) {
      return {
        status: 'Change applied',
        tone: 'healthy' as const,
        detail: `Observed on ${primaryAction.target_namespace}/${primaryAction.target_workload}.`,
      };
    }
    if (primaryAction?.state === 'FAILED') {
      return {status: 'Failed', tone: 'danger' as const, detail: 'Review the recorded failure before considering another change.'};
    }
    if (primaryAction?.state === 'REJECTED_BY_POLICY') {
      return {status: 'Blocked', tone: 'warning' as const, detail: 'The safety policy rejected this action.'};
    }
    if (primaryAction?.state === 'CLAIMED' || primaryAction?.state === 'SUBMITTED') {
      return {
        status: primaryAction.state === 'CLAIMED' ? 'Running' : 'Change submitted',
        tone: 'info' as const,
        detail: primaryAction.state === 'CLAIMED' ? 'Executor claimed the action.' : 'Waiting for workload rollout observation.',
      };
    }
    return {
      status: 'No execution recorded',
      tone: 'neutral' as const,
      detail: 'Automatic repairs are disabled in this lab.',
    };
  }, [primaryAction, restoration]);

  const verificationPillar = useMemo(() => {
    if (verificationRunning || queuedLocally) {
      return {
        status: 'Verifying',
        tone: 'info' as const,
        detail: queuedLocally && !verificationRunning ? 'Queued; waiting for the independent verifier.' : 'Collecting three independent observation windows. No current receipt yet.',
      };
    }
    if (latestAttribution) {
      return {
        status: latestSafeToClose && latestVerdict === 'VERIFIED_RECOVERY' ? 'Recovered' : latestVerdict ? humanizeStatus(latestVerdict) : 'Recorded',
        tone: latestSafeToClose ? ('healthy' as const) : ('warning' as const),
        detail: `${probeWindows.length}/3 HTTP probe windows · checked ${formatIstTime(latestAttribution.created_at_utc)}`,
      };
    }
    if (latestReceipt) {
      return {
        status: 'Earlier check only',
        tone: 'warning' as const,
        detail: `Earlier check (${formatIstTime(latestReceipt.created_at_utc)}) predates latest occurrence.`,
      };
    }
    return {
      status: 'No current result',
      tone: 'neutral' as const,
      detail: 'Fresh application request + latency/error verification required to close.',
    };
  }, [latestAttribution, latestReceipt, latestSafeToClose, latestVerdict, probeWindows.length, queuedLocally, verificationRunning]);

  const notificationPillar = useMemo(() => {
    if (!deliveries) return { status: 'Delivery status unavailable', tone: 'warning' as const, detail: 'Refresh the incident to retry the notification read.' };
    if (!latestDelivery || !latestDeliveryStatus) {
      return {
        status: 'No delivery recorded',
        tone: 'neutral' as const,
        detail: 'Outbox alerts appear here separately from approval and execution.',
      };
    }
    const isFailed = ['FAILED', 'DEAD_LETTER', 'ERROR'].includes(latestDeliveryStatus);
    const isDelivered = ['DELIVERED', 'SENT', 'SUCCEEDED'].includes(latestDeliveryStatus);
    return {
      status: isFailed ? 'Delivery failed' : humanizeStatus(latestDeliveryStatus),
      tone: isFailed ? ('danger' as const) : isDelivered ? ('healthy' as const) : ('info' as const),
      detail: [
        `Channel ${String(latestDelivery.channel_id ?? 'unknown')}${typeof latestChannel?.channel_type === 'string' ? ` (${readableIdentifier(latestChannel.channel_type.toLowerCase())})` : ''}`,
        `${String(latestDelivery.attempts ?? 'Unknown')} attempts`,
        typeof notificationReason === 'string' ? readableIdentifier(notificationReason.toLowerCase()) : 'Trigger unavailable',
        typeof notificationError === 'string' ? readableIdentifier(notificationError.toLowerCase()) : null,
      ].filter(Boolean).join(' · '),
    };
  }, [deliveries, latestChannel, latestDelivery, latestDeliveryStatus, notificationReason, notificationError]);

  return (
    <div className="space-y-5">
      <div className="flex items-center gap-2 text-[13px]">
        <Link to="/incidents" className="inline-flex items-center gap-1 text-[#1D4ED8] hover:underline">
          <ArrowLeft className="h-3.5 w-3.5" aria-hidden="true" />
          Back to incidents
        </Link>
      </div>

      <PageHeader
        title={incident ? incidentTitle(incident, apps) : 'Incident workspace'}
        subtitle=""
        actions={<>
          <button
            type="button"
            onClick={() => {
              const target = document.getElementById('ask-ai') ?? document.getElementById('ai-investigation');
              target?.scrollIntoView({ behavior: 'smooth', block: 'start' });
              const input = document.getElementById('ask-ai-input');
              if (input instanceof HTMLElement) input.focus({ preventScroll: true });
            }}
            className="inline-flex items-center gap-2 rounded-lg bg-blue-700 px-5 py-2.5 text-base font-semibold text-white hover:bg-blue-800 focus-visible:ring-4"
          >
            <MessageSquare className="h-4 w-4" aria-hidden="true" />
            Ask AI
          </button>
          <details className="rounded-lg border border-slate-300 bg-white px-3 py-2">
            <summary className="cursor-pointer text-sm font-semibold text-slate-700">Incident controls</summary>
            <div className="mt-3 flex flex-wrap gap-2">

            <button
              type="button"
              onClick={() => void loadWorkspace(undefined, false)}
              className="inline-flex items-center gap-1.5 rounded-[8px] border border-[#CBD5E1] bg-white px-3 py-2 text-[13px] font-medium text-[#334155] hover:bg-[#F8FAFC]"
            >
              <RefreshCw className={`h-3.5 w-3.5 ${loading || refreshing ? 'animate-spin' : ''}`} aria-hidden="true" />
              Refresh
            </button>
            {canOperate && incident ? (
              <div className="flex flex-wrap items-center gap-2">
                <button
                  type="button"
                  disabled={busyAction !== null || Boolean(incident.acknowledged_by)}
                  onClick={() => void handleAck()}
                  className="inline-flex items-center gap-1.5 rounded-[8px] border border-[#CBD5E1] bg-white px-3.5 py-2 text-[13px] font-medium text-[#0F172A] hover:bg-[#F8FAFC] disabled:opacity-50"
                >
                  <Check className="h-3.5 w-3.5" aria-hidden="true" />
                  {incident.acknowledged_by ? 'Acknowledged' : 'Acknowledge'}
                </button>
              </div>
            ) : (
              <ReadOnlyNotice requiredRole="OPERATOR" />
            )}
            </div>
          </details></>
        }
      />

      {error ? <ErrorBanner error={error} onRetry={() => void loadWorkspace(undefined, false)} /> : null}
      {feedback ? (
        <div
          role="status"
          className={`rounded-[10px] border px-4 py-3 text-[13px] ${
            feedback.tone === 'healthy'
              ? 'border-[#BBF7D0] bg-[#F0FDF4] text-[#166534]'
              : feedback.tone === 'warning'
                ? 'border-[#FDE68A] bg-[#FFFBEB] text-[#92400E]'
                : 'border-[#FECACA] bg-[#FEF2F2] text-[#991B1B]'
          }`}
        >
          {feedback.text}
        </div>
      ) : null}

      {loading ? (
        <Card>
          <LoadingSkeleton rows={5} />
        </Card>
      ) : error ? (
        <Card>
          <EmptyState
            title={error instanceof ApiError && error.status === 404 ? 'Incident not found' : 'Incident workspace unavailable'}
            description={
              error instanceof ApiError && error.status === 404
                ? 'Verify the incident ID or return to the incident inbox.'
                : 'Operations API is unreachable; incident details and evidence cannot be loaded.'
            }
          />
        </Card>
      ) : !incident ? (
        <Card>
          <EmptyState title="Incident not found" description="Verify the incident ID or return to the incident inbox." />
        </Card>
      ) : (
        <>
          <section id="problem-detected" tabIndex={-1} aria-labelledby="problem-detected-title" className="scroll-mt-5 rounded-[10px] border border-[#E2E8F0] bg-white p-5 space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <h2 id="problem-detected-title" className="text-[18px] font-semibold text-[#0F172A]">Incident summary</h2>
              <div className="flex flex-wrap items-center gap-2">
                <SeverityBadge severity={incident.severity} />
                <StatusPill label={incident.status === "ACTION_PENDING" ? "Needs review" : humanizeStatus(incident.status)} tone={toneForStatus(incident.status)} />
              </div>
            </div>

            {(() => {
              const affectedSvc =
                incident.affected_service && incident.affected_service !== 'unknown'
                  ? incident.affected_service
                  : analysis?.causal_chain?.affected_component || 'Service unconfirmed';
              const scopeEndIso =
                typeof windowEnd === 'string' && Number.isFinite(Date.parse(windowEnd))
                  ? windowEnd
                  : incident.last_impact_utc || incident.created_at_utc;
              const scopeStartIso =
                typeof windowStart === 'string' && Number.isFinite(Date.parse(windowStart))
                  ? windowStart
                  : new Date(Math.max(0, (Date.parse(scopeEndIso) || Date.now()) - 15 * 60_000)).toISOString();
              const scopedQuery =
                affectedSvc !== 'Service unconfirmed' && Number.isFinite(Date.parse(scopeStartIso)) && Date.parse(scopeEndIso) > Date.parse(scopeStartIso)
                  ? new URLSearchParams({
                      service: affectedSvc,
                      incident_id: incident.incident_id,
                      start_utc: scopeStartIso,
                      end_utc: scopeEndIso,
                    }).toString()
                  : '';
              const isConfirmedCause = Boolean(isResolved && latestSafeToClose && analysis?.decision === 'DIAGNOSED');
              const causeStatus = !analysis
                ? 'Unconfirmed (analysis pending)'
                : analysis.decision === 'INSUFFICIENT_EVIDENCE'
                  ? 'Inconclusive (insufficient evidence)'
                  : isConfirmedCause
                    ? `Confirmed: ${mechanismLabel(analysis.causal_chain.failure_mechanism)}`
                    : `Suspected: ${mechanismLabel(analysis.causal_chain.failure_mechanism)}`;

              return (
                <dl className="grid grid-cols-1 gap-3 md:grid-cols-2 lg:grid-cols-5 text-[13px]">
                  <div className="rounded-[8px] border border-[#E2E8F0] bg-[#F8FAFC] p-3">
                    <dt className="text-[11px] font-semibold uppercase tracking-wide text-[#64748B]">What happened</dt>
                    <dd className="mt-1 font-semibold text-[#0F172A]">{observedSymptomLabel(incident)}</dd>
                    <dd className="mt-1 text-[12px] text-[#475569]">Last observed {formatIstTime(incident.last_impact_utc || incident.first_impact_utc)}</dd>
                  </div>
                  <div className="rounded-[8px] border border-[#E2E8F0] bg-[#F8FAFC] p-3">
                    <dt className="text-[11px] font-semibold uppercase tracking-wide text-[#64748B]">What is affected</dt>
                    <dd className="mt-1 font-semibold text-[#0F172A]">{applicationLabel(incident.app_id, apps)}</dd>
                    <dd className="mt-1 font-mono text-[12px] text-[#334155]">{incident.affected_service && incident.affected_service !== 'unknown' ? incident.affected_service : 'Service unconfirmed'}</dd>
                  </div>
                  <div className="rounded-[8px] border border-[#E2E8F0] bg-[#F8FAFC] p-3">
                    <dt className="text-[11px] font-semibold uppercase tracking-wide text-[#64748B]">Likely cause</dt>
                    <dd className="mt-1 font-semibold text-[#0F172A]">{causeStatus}</dd>
                    <dd className="mt-1 text-[12px] text-[#475569]">
                      {isConfirmedCause ? 'Confirmed by independent verification' : 'Suspected until independent checks pass'}
                    </dd>
                  </div>
                  <div className="rounded-[8px] border border-[#E2E8F0] bg-[#F8FAFC] p-3">
                    <dt className="text-[11px] font-semibold uppercase tracking-wide text-[#64748B]">Evidence</dt>
                    <dd className="mt-1 text-[12.5px] text-[#0F172A]">
                      {analysis
                        ? `${analysis.evidence_items?.length ?? 0} dated item(s) · cutoff ${formatIstTime(analysis.analysis_cutoff_utc)}`
                        : 'Awaiting evidence snapshot'}
                    </dd>
                    {scopedQuery ? (
                      <dd className="mt-1.5 flex flex-wrap gap-2 text-[12px] font-semibold text-[#1D4ED8]">
                        <Link to={`/metrics?${scopedQuery}`} className="underline">Metrics</Link>
                        <Link to={`/logs?${scopedQuery}`} className="underline">Logs</Link>
                        <Link to={`/traces?${scopedQuery}`} className="underline">Traces</Link>
                      </dd>
                    ) : null}
                  </div>
                  <div className="rounded-[8px] border border-[#E2E8F0] bg-[#F8FAFC] p-3">
                    <dt className="text-[11px] font-semibold uppercase tracking-wide text-[#64748B]">Next step</dt>
                    <dd className="mt-1 font-medium text-[#0F172A]">{incidentNextStep(incident.status)}</dd>
                    {primaryAction?.state === 'PROPOSED_AWAITING_APPROVAL' ? (
                      <dd className="mt-1">
                        <Link to="#recommended-fixes" className="text-[12px] font-semibold text-[#1D4ED8] underline">
                          Review AI fix →
                        </Link>
                      </dd>
                    ) : null}
                  </div>
                </dl>
              );
            })()}

            <div className="flex flex-wrap items-center gap-2">
              <Link to={reviewRecovery ? '#recovery' : '#root-cause'}
                className="inline-flex rounded-lg bg-[#1E3A5F] px-3 py-2 text-[13px] font-semibold text-white hover:bg-[#162C49]">
                {reviewRecovery ? 'Review recovery' : 'Review causes and evidence'}
              </Link>
              <Link to="#confirmation-check"
                className="inline-flex rounded-lg border border-[#CBD5E1] bg-white px-3 py-2 text-[13px] font-semibold text-[#1E3A5F] hover:bg-[#F8FAFC]">
                See how to confirm the cause
              </Link>
            </div>
          </section>

          <RecoveryWorkflowStrip
            activeStage={
              isResolved
                ? 'recovered'
                : verificationRunning || effectiveVerdict
                  ? 'verifying'
                  : primaryAction && ['AUTHORIZED', 'CLAIMED', 'SUBMITTED', 'OBSERVED'].includes(primaryAction.state)
                    ? 'applying_fix'
                    : primaryAction?.state === 'PROPOSED_AWAITING_APPROVAL' || activeRec
                      ? 'awaiting_approval'
                      : analysis
                        ? 'awaiting_approval'
                        : 'investigating'
            }
            completedStages={[
              'detected',
              ...(analysis ? (['investigating'] as const) : []),
              ...(primaryAction?.approved_at_utc ? (['awaiting_approval'] as const) : []),
              ...(primaryAction && ['OBSERVED', 'VERIFIED_RECOVERY', 'MITIGATED_TRANSIENT'].includes(primaryAction.state) ? (['applying_fix'] as const) : []),
              ...(latestSafeToClose ? (['verifying'] as const) : []),
              ...(isResolved ? (['recovered'] as const) : []),
            ]}
            terminalOutcome={
              incident.status === 'ESCALATED' || primaryAction?.state === 'REJECTED_BY_POLICY'
                ? 'Needs manual action'
                : effectiveVerdict === 'FAILED' || primaryAction?.state === 'FAILED'
                  ? 'Failed'
                  : effectiveVerdict === 'INCONCLUSIVE'
                    ? 'Inconclusive'
                    : null
            }
          />

          <nav aria-label="Jump to incident section" className="flex flex-wrap gap-x-5 gap-y-2 border-b border-slate-200 pb-3 text-sm font-semibold text-blue-800">
            {Object.entries({'ai-investigation':'AI investigation','troubleshooting':'Troubleshooting','recommended-fixes':'Action review',...(!reviewRecovery && {recovery:'Recovery'})}).map(([id,label]) =>
              <Link key={id} to={'#'+id}>{label}</Link>)}
          </nav>
          <section id="root-cause" tabIndex={-1} aria-label="Suspected causes and evidence" className="scroll-mt-5 space-y-4">
            {summaryEvidenceEarlier ? <NoteBanner tone="warning" label="Older evidence">
              Evidence ends at {formatIstTime(summaryCutoff)}, before the latest failure. Run a new investigation to collect fresh evidence before reviewing an approval.
            </NoteBanner> : null}

          {analysis?.decision === 'INSUFFICIENT_EVIDENCE' ? (
            <div
              role="alert"
              className="rounded-[10px] border border-[#FDE68A] bg-[#FFFBEB] p-4 text-[#92400E]"
            >
              <div className="flex items-center gap-2 text-[14px] font-semibold">
                <ShieldAlert className="h-4 w-4 shrink-0" aria-hidden="true" />
                <span>Insufficient Evidence to Diagnose</span>
              </div>
              <p className="mt-1 text-[13px]">
                The available evidence did not meet the checks needed to identify a cause. Review the evidence before choosing a corrective action.
              </p>
              {analysis.abstention_reasons && analysis.abstention_reasons.length > 0 ? (
                <TechnicalDetails label="Diagnosis checks"><ul className="mt-2 list-disc pl-5 text-[12.5px]">
                  {analysis.abstention_reasons.map((reason) => (
                    <li key={reason}>{reason}</li>
                  ))}
                </ul></TechnicalDetails>
              ) : null}
            </div>
          ) : null}

            {            !analysis ? (
              <Card>
                <EmptyState
                  title="No completed analysis run yet"
                  description="An analysis job is either queued in ops_db.durable_jobs or has not been triggered."
                />
              </Card>
            ) : (
              <div className="grid grid-cols-1 gap-4 xl:grid-cols-12">
                <Card className="xl:col-span-7">
                  <CardHeader
                    title="Suspected causes"
                    subtitle={`Ranked from evidence through ${formatIstTime(analysis.analysis_cutoff_utc)}`}
                  />
                  <div className="space-y-4 p-5">
                    {analysis.ranked_candidates.length === 0 ? <p className="text-[13px] text-[#475569]">No candidates ranked.</p> : null}
                    {analysis.ranked_candidates.map((cand) => (
                      <div key={`${cand.component_uid}-${cand.mechanism_id}`} className="space-y-1.5">
                        <div className="flex items-center justify-between gap-2 text-[13.5px]">
                          <div>
                            <span className="font-semibold text-[#0F172A]">{mechanismLabel(cand.mechanism_id)}</span>
                            <span className="block text-sm text-slate-600">{cand.component_uid}</span>
                          </div>
                          <div className="flex items-center gap-2">
                            <span className="font-mono text-[12.5px] font-semibold text-[#0F172A] tabular-nums">
                              Score {cand.ranking_score.toFixed(3)}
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
                        {cand.rationale ? <p className="text-[12px] text-[#475569]">{cand.rationale}</p> : null}
                        <div className="space-y-1.5 text-sm text-slate-700">
                          <p className="text-[11.5px] font-semibold uppercase tracking-wide text-[#64748B]">Supporting evidence</p>
                          {(analysis.evidence_items ?? []).some((ev) => cand.supporting_evidence_ids.includes(ev.evidence_id)) ? (
                            <ul className="space-y-1">
                              {(analysis.evidence_items ?? []).filter((ev) => cand.supporting_evidence_ids.includes(ev.evidence_id)).slice(0, 2).map((ev) => {
                                const observation = ev.measure.toLowerCase() === 'dns_lookup_error' && Number(ev.value_text) === 1 ? 'Name lookup failed'
                                  : ev.measure.toLowerCase() === 'dns_direct_ip_ok' && Number(ev.value_text) === 1 ? 'Direct IP connection succeeded'
                                  : ev.measure.toLowerCase() === 'server_exception_count' && ev.value_text != null ? `${Number(ev.value_text)} server exceptions`
                                  : [readableIdentifier(ev.measure), ev.value_text ?? 'No data', ev.unit].filter(Boolean).join(' ');
                                const link = observationLink(ev);
                                return <li key={ev.evidence_id}>
                                  {observation} · <time dateTime={ev.event_utc}>{formatIstTime(ev.event_utc)}</time>{' '}
                                  {link ? <Link to={link.path} className="font-semibold text-blue-800 underline">{link.label}</Link> : null}
                                </li>;
                              })}
                            </ul>
                          ) : <p>No matching measurement attached.</p>}
                          <div className="pt-1">
                            <p className="text-[11.5px] font-semibold uppercase tracking-wide text-[#92400E]">Missing evidence</p>
                            {cand.missing_evidence && cand.missing_evidence.length > 0 ? (
                              <ul className="list-disc pl-5 text-[12.5px] text-[#92400E]">
                                {cand.missing_evidence.map((gap) => (
                                  <li key={gap}>{gap}</li>
                                ))}
                              </ul>
                            ) : cand.coverage < 1 ? (
                              <p className="text-[12.5px] text-[#92400E]">
                                Partial telemetry coverage ({Math.round(cand.coverage * 100)}%); inspect Evidence sources for unavailable signals.
                              </p>
                            ) : (
                              <p className="text-[12.5px] text-[#64748B]">No missing evidence recorded for this hypothesis.</p>
                            )}
                          </div>
                          {cand.contradicting_evidence_ids.length > 0 && <p className="font-semibold">{cand.contradicting_evidence_ids.length} conflicting references</p>}
                        </div>
                        <TechnicalDetails>
                          <p>{analysis.ranker_backend || analysis.model_version_id} · {cand.mechanism_id} · Ranking score {cand.ranking_score} · {cand.score_semantics}</p>
                          <span>Rule score: {cand.rule_score !== null && cand.rule_score !== undefined ? cand.rule_score.toFixed(4) : '—'}</span>
                          <span>Modalities: {cand.corroborating_modalities}</span>
                          <span>Coverage: {Math.round(cand.coverage * 100)}%</span>
                          <span>Contradiction: {cand.contradiction_score.toFixed(2)}</span>
                          <p>Supporting references {cand.supporting_evidence_ids.join(', ') || 'None recorded'}</p>
                          <p>Conflicting references {cand.contradicting_evidence_ids.join(', ') || 'None recorded'}</p>
                        </TechnicalDetails>
                      </div>
                    ))}
                    <p className="border-t border-[#F1F5F9] pt-3 text-[12px] font-medium text-[#64748B]">
                      The ranker uses the score to order possible causes. Ranking scores are not calibrated probabilities.
                    </p>
                    <details>
                      <summary className="cursor-pointer text-sm font-medium text-blue-800">Compare ranking models</summary>
                    {analysis.shadow_candidates?.hist_gradient_boosting ? (
                      <div className="rounded-[8px] border border-[#E2E8F0] bg-[#F8FAFC] p-3.5 text-[12.5px]">
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <span className="font-semibold text-[#0F172A]">
                            {copy.shadowModel} · HistGradientBoosting
                          </span>
                          <StatusPill
                            label={String(analysis.shadow_candidates.hist_gradient_boosting.status ?? 'UNKNOWN')}
                            tone={
                              analysis.shadow_candidates.hist_gradient_boosting.status === 'AVAILABLE'
                                ? 'info'
                                : 'neutral'
                            }
                          />
                        </div>
                        <p className="mt-1 text-[#475569]">
                          Shadow-only telemetry (primary L2LogisticRegression &amp; decisions unchanged) ·{' '}
                          <span className="font-mono">
                            Components scored {String(analysis.shadow_candidates.hist_gradient_boosting.entities_scored ?? 'Unavailable')},
                            agreements {String(analysis.shadow_candidates.hist_gradient_boosting.agrees_with_primary_ml_count ?? 'Unavailable')},
                            longest scoring time {String(analysis.shadow_candidates.hist_gradient_boosting.max_latency_ms ?? 'Unavailable')} ms
                          </span>
                        </p>
                      </div>
                    ) : <p>No comparison recorded.</p>}
                    </details>
                  </div>
                </Card>

                <Card className="xl:col-span-5">
                  <CardHeader title="Evidence sources" />
                  <div className="px-5 pb-2 text-sm text-slate-600">
                    {typeof windowStart === 'string' && typeof windowEnd === 'string'
                      ? `${formatIstTime(windowStart)} to ${formatIstTime(windowEnd)}`
                      : 'Analysis window unavailable.'}
                  </div>
                  <div className="space-y-4 p-5">
                    {!Object.values(analysis.coverage_summary ?? {}).some((value) => typeof value === 'string') ? <p className="text-[13px] text-[#475569]">Source coverage unavailable.</p> : null}
                    <div className="grid grid-cols-2 gap-2.5">
                      {Object.entries(analysis.coverage_summary || {})
                        .filter(([, v]) => typeof v === 'string')
                        .map(([mod, status]) => (
                          <div
                            key={mod}
                            className="flex items-center justify-between rounded-[8px] border border-[#E2E8F0] px-3 py-2"
                          >
                            <span className="text-[12.5px] font-medium capitalize text-[#334155]">{mod}</span>
                            <StatusPill label={String(status)} tone={toneForStatus(String(status))} />
                          </div>
                        ))}
                    </div>

                    {analysis.representative_trace ? (
                      <div className="border-t border-[#F1F5F9] pt-3">
                        <TraceWaterfall
                          traceId={analysis.representative_trace.trace_id}
                          totalDurationMs={analysis.representative_trace.total_duration_ms}
                          spans={analysis.representative_trace.spans}
                          compact
                        />
                      </div>
                    ) : null}
                  </div>
                </Card>

                <details className="rounded-xl border bg-white p-4 xl:col-span-12">
                  <summary className="cursor-pointer font-semibold">Dated observations ({analysis.evidence_items?.length ?? 0})</summary>
                <Card className="xl:col-span-12">
                  <CardHeader
                    title="Correlated evidence"
                    subtitle={`Saved through ${formatIstTime(analysis.analysis_cutoff_utc)}`}
                  />
                  {!analysis.evidence_items || analysis.evidence_items.length === 0 ? (
                    <EmptyState
                      title="No granular evidence rows attached"
                      description="Inspect Saved Incident Evidence for the frozen snapshot payload."
                    />
                  ) : (
                    <div className="overflow-x-auto">
                      <table className="w-full text-left text-[13.5px]">
                        <thead>
                          <tr className="border-b border-[#E2E8F0] text-[12px] font-medium text-[#64748B]">
                            <th className="px-5 py-2.5">Modality</th>
                            <th className="px-4 py-2.5">Component</th>
                            <th className="px-4 py-2.5">Observation</th>
                            <th className="px-4 py-2.5">Observed</th>
                            <th className="px-5 py-2.5 text-right">Reference</th>
                          </tr>
                        </thead>
                        <tbody className="divide-y divide-[#F1F5F9]">
                          {analysis.evidence_items.map((ev) => {
                            const link = observationLink(ev);
                            return (
                            <tr key={ev.evidence_id} id={`evidence-${encodeURIComponent(ev.evidence_id)}`} tabIndex={-1} className="scroll-mt-5 hover:bg-[#F8FAFC]">
                              <td className="px-5 py-3">
                                <StatusPill label={ev.modality} tone="neutral" />
                              </td>
                              <td className="px-4 py-3 font-mono text-[12.5px] text-[#334155]">{ev.component_uid}</td>
                              <td className="px-4 py-3 text-[#0F172A]">
                                {readableIdentifier(ev.measure)} <span className="font-mono">{ev.value_text ?? 'Value unavailable'}</span>{' '}
                                <span className="text-[#64748B]">{ev.unit}</span>
                              </td>
                              <td className="whitespace-nowrap px-4 py-3"><time dateTime={ev.event_utc}>{formatIstTime(ev.event_utc)}</time></td>
                              <td className="px-5 py-3 text-right font-mono text-[12.5px] text-[#1D4ED8]">
                                {link ? <Link to={link.path} className="font-semibold underline">{link.label}</Link> : <span className="text-slate-500">Source view unavailable</span>}
                                <span className="block break-all text-slate-500">{ev.evidence_id}</span>
                              </td>
                            </tr>
                            );
                          })}
                        </tbody>
                      </table>
                    </div>
                  )}
                </Card>
                </details>
              </div>
            )}

            <section id="confirmation-check" tabIndex={-1} aria-labelledby="confirmation-title" className="scroll-mt-5 rounded-[10px] border border-[#E2E8F0] bg-white p-5 text-[14px] text-[#334155] border-blue-200 bg-blue-50">
              <h2 id="confirmation-title" className="mb-2 font-semibold text-[#0F172A]">How to confirm the leading cause</h2>
              <p>{troubleshooting?.checkFirst[0] ?? 'Gather fresh telemetry for the affected service.'}</p>
              {/dns/i.test(mechanismLabel(incident.failure_mechanism)) &&
                <p className="mt-1">If the same dependency responds by IP but fails by name, DNS is the likely cause. Check again with current traffic.</p>}
              <p className="mt-2 text-slate-600">If current signals disagree or are unavailable, keep the cause unconfirmed and continue with the read-only checks.</p>
            </section>
          </section>

            <section id="ai-investigation" aria-label="AI investigation" tabIndex={-1} className="scroll-mt-5 space-y-4"><Card>
              <CardHeader
                title="AI investigation · Ollama"
                subtitle={analysis?.agent_investigation?.model_name ? `Model: ${analysis.agent_investigation.model_name}` : undefined}
                right={<div className="flex flex-wrap items-center gap-2">
                  {canOperate && !isResolved ? <button type="button" disabled={busyAction !== null || investigationPending}
                    onClick={() => void handleReanalyze()}
                    className="inline-flex items-center gap-2 rounded-lg bg-[#1E3A5F] px-3 py-2 text-[13px] font-semibold text-white disabled:opacity-50">
                    <RotateCw className={`h-4 w-4 ${busyAction === 'reanalyze' || investigationPending ? 'animate-spin' : ''}`} aria-hidden="true" />
                    Run AI investigation
                  </button> : null}
                  {assistantState(analysis?.agent_investigation) === 'Model ran' ? (
                    <StatusPill
                      label="Model ran"
                      tone="info"
                    />
                  ) : null}
                </div>}
              />
              <div className="space-y-4 px-5 pb-5 text-[13px]">
                <p className="text-slate-600">Requests a fresh diagnosis. The optional local model can add an explanation when available.</p>
                {investigationError ? <p role="alert" className="text-red-800">{investigationError}</p> : null}
                {investigationJob?.incident_id === incidentId && investigationJob ? (
                  <div className="flex flex-wrap items-center gap-2" role="status">
                    <StatusPill label={humanizeStatus(investigationJob.state)} tone={toneForStatus(investigationJob.state)} />
                    <span>{investigationPending ? 'Checking worker status automatically.'
                      : investigationJob.state === 'SUCCEEDED' ? (investigationJob.analysis_id && investigationJob.analysis_id !== analysis?.analysis_id ? 'Diagnosis job complete. The new analysis is not visible yet.' : 'Diagnosis job complete. Review the recorded assistant result below.')
                      : investigationJob.error_code ? readableIdentifier(investigationJob.error_code) : 'The diagnosis job did not complete.'}</span>
                    <button type="button" disabled={refreshing} onClick={() => void loadWorkspace(undefined, true)}
                      className="font-semibold text-blue-800 underline disabled:opacity-50">Reload results</button>
                  </div>
                ) : null}
                {!analysis?.agent_investigation || assistantState(analysis.agent_investigation) !== 'Model ran' ? (
                  <div className="flex items-start gap-2.5 rounded-[8px] border border-[#BFDBFE] bg-[#EFF6FF] p-4 text-[#1E40AF]">
                    <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" aria-hidden="true" />
                    <div className="text-[13px]">
                      <p className="font-semibold">{assistantState(analysis?.agent_investigation)}</p>
                      <p className="mt-0.5 text-[#1E3A8A]">
                        Continue with the manual checks below. The ranked causes come from the recorded analysis.
                      </p>
                    </div>
                  </div>
                ) : (
                  <>
                    {analysis.agent_investigation.operator_summary ? (
                      <div className="rounded-[8px] border border-[#E2E8F0] bg-[#F8FAFC] p-4">
                        <p className="text-[12px] font-semibold uppercase tracking-wide text-[#64748B]">
                          Assistant findings
                        </p>
                        <p className="mt-1.5 text-[13.5px] text-[#0F172A]">
                          {analysis.agent_investigation.operator_summary}
                        </p>
                      </div>
                    ) : null}

                    {hypotheses.length > 0 ? (
                      <div className="space-y-2">
                        <h3 className="text-[13.5px] font-semibold text-[#0F172A]">Grounded hypotheses</h3>
                        {hypotheses.map((h, i) => {
                          const references = [...new Set([...(h.evidence_ids ?? []), ...(h.supporting_evidence_ids ?? []), ...(h.contradicting_evidence_ids ?? [])])];
                          const claimCitations = (h.cited_chunk_ids ?? []).filter((id) => validatedCitations.includes(id));
                          const verdict = h.status || h.verdict || 'Unknown';
                          return (
                          <div
                            key={`${h.hypothesis}-${i}`}
                            className="flex flex-wrap items-start justify-between gap-2 rounded-[8px] border border-[#E2E8F0] p-3.5"
                          >
                            <div>
                              <p className="text-[13.5px] font-medium text-[#0F172A]">{h.hypothesis || mechanismLabel(h.mechanism_id)}</p>
                              <p className="mt-0.5 text-[12.5px] text-[#475569]">{h.rationale}</p>
                              {references.length ? <div className="mt-1 flex flex-wrap gap-2">
                                {references.map((id) => analysis.evidence_items?.some((item) => item.evidence_id === id)
                                  ? <Link key={id} to={`#evidence-${encodeURIComponent(id)}`} className="text-blue-800 underline">{id}</Link>
                                  : <span key={id}>{id}</span>)}
                              </div> : null}
                              {claimCitations.length ? <p className="mt-1">Runbook excerpts {claimCitations.map((id) => {
                                const path = knowledgeCitationPath(id);
                                return path ? <Link key={id} to={path} className="ml-2 text-blue-800 underline">{id}</Link> : <span key={id}>{id}</span>;
                              })}</p> : null}
                            </div>
                            <StatusPill label={statusLabel(verdict)} tone={toneForStatus(verdict)} />
                          </div>
                          );
                        })}
                      </div>
                    ) : null}
                  </>
                )}

                {analysis?.agent_investigation?.steps?.length ? (
                  <div>
                    <h3 className="font-semibold text-[#0F172A]">Assistant activity</h3>
                    <ol className="list-decimal space-y-2 pl-5 text-[13px] text-[#475569]">
                      {analysis.agent_investigation.steps.map((step) => (
                        <li key={step.step} value={step.step}>
                          <strong>{readableIdentifier(step.tool_name)}</strong> · {statusLabel(step.status)}
                          {step.summary ? <p>{step.summary}</p> : null}
                        </li>
                      ))}
                    </ol>
                  </div>
                ) : null}
                {analysis?.agent_investigation?.cited_chunk_ids &&
                analysis.agent_investigation.cited_chunk_ids.length > 0 ? (
                  <div>
                    <h3 className="text-[13.5px] font-semibold text-[#0F172A]">{analysis.agent_investigation.agent_status === 'COMPLETED' && analysis.agent_investigation.citations_valid
                      ? 'Cited knowledge and runbooks' : 'Retrieved knowledge references'}</h3>
                    <div className="mt-2 flex flex-wrap gap-2">
                      {analysis.agent_investigation.cited_chunk_ids.map((cid) => {
                        const path = knowledgeCitationPath(cid);
                        const match = /^(.+):v([^:]+):c(\d+)$/.exec(cid);
                        const document = match ? knowledgeDocs.find((doc) => doc.doc_id === match[1] && doc.version === match[2] && doc.is_active && doc.status === 'approved') : undefined;
                        const label = document ? `${document.title} · excerpt ${Number(match?.[3]) + 1}` : cid;
                        return <span key={cid} className="rounded-lg border border-slate-200 bg-slate-50 px-2.5 py-1 text-blue-900">
                          {path ? <Link className="underline" to={path}>{label}</Link> : label}
                        </span>;
                      })}
                    </div>
                  </div>
                ) : null}
              </div>
            </Card>

            <div id="ask-ai" tabIndex={-1} className="scroll-mt-24" />
            <Card>
              <CardHeader
                title="Ask AI"
                subtitle="Read-only assistant grounded in incident evidence and approved runbooks"
                right={
                  askResponse ? (
                    <div className="flex flex-wrap items-center gap-2">
                      <StatusPill
                        label={askResponse.repairability_status}
                        tone={repairabilityTone(askResponse.repairability_status)}
                      />
                      <StatusPill
                        label={`${askResponse.runtime_state}${askResponse.model_name ? ` · ${askResponse.model_name}` : ''} · ${formatMs(askResponse.latency_ms)}`}
                        tone={runtimeStateTone(askResponse.runtime_state)}
                      />
                    </div>
                  ) : null
                }
              />
              <div className="space-y-4 px-5 pb-5 text-[13px]">
                                <p className="mb-3 text-sm text-slate-700"><strong>{incident?.affected_service || incident?.app_id}</strong> · Treat the diagnosis as suspected until confirmed by independent checks. Each question uses this incident’s evidence and conversation history (read-only: Ask AI can never approve or execute changes).</p>
                {historyAI.map((turn, i) => (
                  <details key={i} className="mb-2 rounded-lg border bg-slate-50 p-3 text-sm">
                    <summary className="cursor-pointer font-semibold">{turn.question} · {turn.runtime_state}</summary>
                    <div className="mt-2">
                      <SafeMarkdown content={turn.answer} />
                    </div>
                    <div className="mt-2 space-y-1">
                      {turn.citations.map((c) => (
                        <Link key={c.chunk_id} className="block text-blue-800 underline" to={knowledgeCitationPath(c.chunk_id) || `/knowledge?doc=${encodeURIComponent(c.doc_id)}`}>
                          {c.doc_id} · {c.section}
                        </Link>
                      ))}
                    </div>
                  </details>
                ))}
<div className="flex flex-wrap gap-2" role="group" aria-label="Quick incident questions">
                  {ASK_QUICK_BUTTONS.map((btn) => (
                    <button
                      key={btn.action}
                      type="button"
                      disabled={askLoading}
                      onClick={() => void handleAskAi({ quickAction: btn.action, question: btn.label })}
                      className="inline-flex items-center gap-1.5 rounded-[8px] border border-[#CBD5E1] bg-[#F8FAFC] px-3 py-1.5 text-[12.5px] font-medium text-[#0F172A] hover:bg-[#EFF6FF] hover:border-[#93C5FD] disabled:opacity-50"
                    >
                      <MessageSquare className="h-3.5 w-3.5 text-[#1E3A5F]" aria-hidden="true" />
                      {btn.label}
                    </button>
                  ))}
                </div>

                <form
                  onSubmit={(e) => {
                    e.preventDefault();
                    void handleAskAi({ question: askQuestion });
                  }}
                  className="flex flex-col gap-2 sm:flex-row"
                >
                  <input
                    id="ask-ai-input"
                    type="text"
                    aria-label="Ask AI a question about this incident"
                    maxLength={500}
                    value={askQuestion}
                    onChange={(e) => setAskQuestion(e.target.value)}
                    placeholder="Ask a follow-up or read-only question about symptoms, evidence, or next safe checks..."
                    className="flex-1 rounded-[8px] border border-[#CBD5E1] bg-white px-3 py-2 text-[13px] text-[#0F172A] focus:border-[#1D4ED8] focus:outline-none"
                  />
                  <button
                    type="submit"
                    disabled={askLoading || askQuestion.trim().length === 0}
                    className="inline-flex items-center justify-center gap-1.5 rounded-[8px] bg-[#1E3A5F] px-4 py-2 text-[13px] font-semibold text-white hover:bg-[#162C49] disabled:opacity-50"
                  >
                    <Send className="h-3.5 w-3.5" aria-hidden="true" />
                    {askLoading ? 'Asking…' : 'Ask'}
                  </button>
                </form>

                {askError ? (
                  <ErrorBanner
                    error={askError}
                    onRetry={() => void handleAskAi(lastAskRequest ?? { question: askQuestion || 'What failed?', quickAction: askQuestion.trim() ? undefined : 'what_failed' })}
                  />
                ) : null}

                {(askError || (askResponse && askResponse.runtime_state !== 'COMPLETED')) ? (
                  <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-amber-200 bg-amber-50 p-3 text-sm text-amber-900">
                    <div>
                      {askResponse?.runtime_state === 'NO_MATCHING_RUNBOOK'
                        ? 'Uncertain — no matching approved runbook was found for this evidence. '
                        : 'Assistant fallback active — model unavailable or timed out. '}
                      <Link className="font-semibold underline" to="#troubleshooting">Continue with manual troubleshooting</Link>.
                    </div>
                    {askResponse && (askResponse.runtime_state === 'TIMEOUT_FALLBACK' || askResponse.runtime_state === 'UNAVAILABLE_FALLBACK') ? (
                      <button
                        type="button"
                        disabled={askLoading}
                        onClick={() => void handleAskAi(lastAskRequest ?? { question: askResponse.question })}
                        className="inline-flex items-center gap-1.5 rounded-[8px] border border-amber-400 bg-white px-3 py-1 text-[12.5px] font-semibold text-amber-950 hover:bg-amber-100 disabled:opacity-50"
                      >
                        <RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />
                        Retry
                      </button>
                    ) : null}
                  </div>
                ) : null}
                {askLoading && !askResponse ? <LoadingSkeleton rows={2} /> : null}

                {askResponse ? (
                  <div className="space-y-3 rounded-[10px] border border-[#E2E8F0] bg-[#F8FAFC] p-4">
                    <div className="flex flex-wrap items-center justify-between gap-2 text-[12px] text-[#475569]">
                      <span className="font-semibold text-[#0F172A]">Question: {askResponse.question}</span>
                      <span className="font-mono tabular-nums">
                        {askResponse.service_name} · {askResponse.runtime_state}
                      </span>
                    </div>

                    <p className="text-sm font-semibold text-blue-900">
                      {askResponse.runtime_state === 'COMPLETED'
                        ? 'Model assessment · Not independent confirmation'
                        : 'Manual guidance · Uncertainty disclosed'}
                    </p>
                    {askResponse.repairability_status === 'Insufficient evidence' || analysis?.decision === 'INSUFFICIENT_EVIDENCE' ? (
                      <p className="rounded-md border border-[#FDE68A] bg-[#FFFBEB] px-3 py-2 text-[12.5px] text-[#92400E]">
                        Uncertain diagnosis: supporting telemetry is incomplete or missing. Verify signals manually before acting.
                      </p>
                    ) : null}
                    <SafeMarkdown content={askResponse.answer} />

                    {askResponse.evidence_refs.length > 0 ? (
                      <div className="space-y-1.5">
                        <p className="text-[11.5px] font-semibold uppercase tracking-wide text-[#64748B]">
                          Clickable evidence references
                        </p>
                        <div className="flex flex-wrap gap-2">
                          {askResponse.evidence_refs.map((ev) => (
                            <button
                              key={ev.evidence_id}
                              type="button"
                              onClick={() => scrollToEvidenceAnchor(ev.target_anchor)}
                              className="inline-flex items-center gap-1.5 rounded-[8px] border border-[#CBD5E1] bg-white px-2.5 py-1 text-left text-[12px] text-[#1D4ED8] hover:bg-[#EFF6FF]"
                              title={`Jump to ${ev.evidence_id} (${formatIstTime(ev.timestamp_utc)})`}
                            >
                              <span className="rounded bg-[#F1F5F9] px-1.5 py-0.5 font-mono text-[10.5px] text-[#475569]">
                                {ev.modality}
                              </span>
                              <span className="underline">{ev.label}</span>
                            </button>
                          ))}
                        </div>
                      </div>
                    ) : null}

                    {askResponse.citations.length > 0 ? (
                      <div className="space-y-1.5">
                        <p className="text-[11.5px] font-semibold uppercase tracking-wide text-[#64748B]">
                          Approved runbook citations
                        </p>
                        <div className="grid grid-cols-1 gap-2 md:grid-cols-2">
                          {askResponse.citations.map((cit) => (
                            <div
                              key={cit.chunk_id}
                              className="rounded-[8px] border border-[#E2E8F0] bg-white p-2.5 text-[12px]"
                            >
                              <div className="flex flex-wrap items-center justify-between gap-1">
                                <Link
                                  to={`/knowledge?doc=${encodeURIComponent(cit.doc_id)}&chunk=${encodeURIComponent(cit.chunk_id)}`}
                                  className="font-semibold text-[#1D4ED8] underline"
                                >
                                  {cit.doc_id} · {cit.section}
                                </Link>
                                <span className="font-mono text-[10.5px] text-[#64748B]">{cit.chunk_id}</span>
                              </div>
                              <p className="mt-1 line-clamp-2 text-[#475569]">{cit.snippet}</p>
                            </div>
                          ))}
                        </div>
                      </div>
                    ) : null}

                    {askResponse.manual_handoff.required ? (
                      <div className="space-y-2.5 rounded-[8px] border border-[#FDE68A] bg-[#FFFBEB] p-3.5 text-[#78350F]">
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <div className="flex items-center gap-1.5 font-semibold text-[#92400E]">
                            <Wrench className="h-4 w-4 shrink-0" aria-hidden="true" />
                            <span>Manual handoff · Target: {askResponse.manual_handoff.target}</span>
                          </div>
                          <StatusPill label={askResponse.repairability_status} tone="warning" />
                        </div>
                        <p className="text-[12.5px]">{askResponse.manual_handoff.reason}</p>
                        {askResponse.manual_handoff.safe_steps.length > 0 ? (
                          <div>
                            <p className="text-[11px] font-semibold uppercase tracking-wide text-[#92400E]">
                              Safe manual steps
                            </p>
                            <ol className="mt-1 list-decimal space-y-0.5 pl-4 text-[12.5px]">
                              {askResponse.manual_handoff.safe_steps.map((step) => (
                                <li key={step}>{step}</li>
                              ))}
                            </ol>
                          </div>
                        ) : null}
                        {askResponse.manual_handoff.verification_steps.length > 0 ? (
                          <div>
                            <p className="text-[11px] font-semibold uppercase tracking-wide text-[#92400E]">
                              Verification steps
                            </p>
                            <ol className="mt-1 list-decimal space-y-0.5 pl-4 text-[12.5px]">
                              {askResponse.manual_handoff.verification_steps.map((step) => (
                                <li key={step}>{step}</li>
                              ))}
                            </ol>
                          </div>
                        ) : null}
                        {!isResolved ? (
                          <div className="pt-1">
                            {canOperate ? (
                              <button
                                type="button"
                                disabled={busyAction !== null || verificationRunning || queuedLocally}
                                onClick={() => void handleRecordManualRestoreAndVerify()}
                                className="inline-flex items-center gap-1.5 rounded-[8px] bg-[#1E3A5F] px-3.5 py-2 text-[12.5px] font-semibold text-white hover:bg-[#162C49] disabled:opacity-50"
                              >
                                <ShieldCheck className="h-3.5 w-3.5" aria-hidden="true" />
                                {busyAction === 'intervention' ? 'Recording…' : 'Record manual fix & verify'}
                              </button>
                            ) : (
                              <ReadOnlyNotice requiredRole="OPERATOR" />
                            )}
                          </div>
                        ) : null}
                      </div>
                    ) : null}
                  </div>
                ) : null}
              </div>
            </Card></section>

          {/* Auto-loaded Troubleshooting & Runbook Guidance (Visible immediately at open) */}
          {troubleshooting ? (
            <section id="troubleshooting" tabIndex={-1} aria-label="Troubleshooting" className="scroll-mt-5">
              <Card>
                <CardHeader
                  title="Troubleshoot this incident"
                />
                <div className="grid grid-cols-1 gap-3.5 p-5 md:grid-cols-2 text-[13px] text-[#334155]">
                  <div className="space-y-1.5 rounded-[8px] border border-[#E2E8F0] p-3.5">
                    <p className="text-[11.5px] font-semibold uppercase tracking-wide text-[#64748B]">1. Check current signals</p>
                    <ol className="list-decimal space-y-1 pl-4 text-[#0F172A]">
                      {troubleshooting.checkFirst.map((step) => <li key={step}>{step}</li>)}
                      <li>If a check fails or evidence is missing, capture the failed observation and escalate before changing the workload.</li>
                    </ol>
                    {incident.app_id === 'order-processor' ? (
                      <details className="mt-2 rounded-[8px] border border-[#E2E8F0] p-2.5">
                        <summary className="cursor-pointer font-medium">Read Order Processor status in PowerShell</summary>
                        <p className="mt-2">For the local course cluster. Ask an authorized cluster operator with Docker and pod exec access to run this read-only status request.</p>
                        <p className="mt-1">The JSON response shows the current queue depth and test flags. During a confirmed DNS trial, look for <code>dns_fault: true</code>. After manual restoration, expect <code>dns_fault: false</code>. Use independent verification for recovery.</p>
                        <code className="my-2 block break-all">{ORDER_PROCESSOR_STATUS}</code>
                        <button type="button" className="rounded-[8px] border border-[#CBD5E1] px-2.5 py-1.5 font-medium text-[#1D4ED8]"
                          onClick={async () => {
                            try {
                              await navigator.clipboard.writeText(ORDER_PROCESSOR_STATUS);
                              setCopyStatus('Command copied.');
                            } catch {
                              setCopyStatus('Select the command text to copy it manually.');
                            }
                          }}>
                          Copy PowerShell Command
                        </button>
                        <span role="status" className="ml-2 text-[12px]">{copyStatus}</span>
                      </details>
                    ) : null}
                  </div>
                  <div className="space-y-1.5 rounded-[8px] border border-[#E2E8F0] p-3.5">
                    <p className="text-[11.5px] font-semibold uppercase tracking-wide text-[#64748B]">2. Review the recommended response</p>
                    <p>{troubleshooting.recommendation}</p>
                    {activeRec ? <Link className="font-medium text-[#1D4ED8] hover:underline" to="#recommended-fixes">Review recommendation and policy</Link> : null}
                    <p className="pt-2 text-[11.5px] font-semibold uppercase tracking-wide text-[#64748B]">Manual fix</p>
                    <p>Only an authorized operator should apply the approved change. {copy.dispatchDisabled}</p>
                    <ol className="list-decimal space-y-1 pl-4 text-[#0F172A]">
                      {troubleshooting.safeFixSteps.map((step) => <li key={step}>{step}</li>)}
                    </ol>
                  </div>
                  <div className="space-y-1.5 rounded-[8px] border border-[#E2E8F0] p-3.5">
                    <p className="text-[11.5px] font-semibold uppercase tracking-wide text-[#64748B]">3. Verify recovery</p>
                    <ol className="list-decimal space-y-1 pl-4 text-[#0F172A]">
                      {troubleshooting.verifyRecoverySteps.map((step) => <li key={step}>{step}</li>)}
                      <li>If verification fails or remains inconclusive, keep the incident open and return to the confirmation check.</li>
                    </ol>
                  </div>
                  <div className="space-y-1.5 rounded-[8px] border border-[#FECACA] bg-[#FEF2F2]/60 p-3.5">
                    <p className="text-[11.5px] font-semibold uppercase tracking-wide text-[#991B1B]">Safety and authorization</p>
                    <ul className="list-disc space-y-1 pl-4 text-[#7F1D1D]">
                      {troubleshooting.avoidUnsafeActions.map((step) => <li key={step}>{step}</li>)}
                    </ul>
                  </div>
                  <div className="space-y-2 rounded-[8px] border border-[#BFDBFE] bg-[#EFF6FF]/60 p-3.5 md:col-span-2">
                    <p className="text-[11.5px] font-semibold uppercase tracking-wide text-[#1E40AF]">Approved runbooks</p>
                    {troubleshooting.runbooks.length === 0 ? <p>No matching approved document is available. Follow the checks above.</p> : null}
                    <div className="flex flex-wrap gap-2">
                      {troubleshooting.runbooks.map((rb) => (
                        <Link
                          key={rb.docId}
                          to={`/knowledge?doc=${encodeURIComponent(rb.docId)}`}
                          className="inline-flex items-center gap-1.5 rounded-[8px] border border-[#93C5FD] bg-white px-3 py-1.5 text-[12.5px] font-medium text-[#1E3A5F] hover:bg-[#DBEAFE]"
                          title={rb.summary}
                        >
                          <BookOpen className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                          <span>{rb.title}</span>
                        </Link>
                      ))}
                    </div>
                  </div>
                </div>
              </Card>
            </section>
          ) : null}

          {/* Truthful 6-Stage Lifecycle Bar */}
          <details className="rounded-[10px] border border-[#E2E8F0] bg-white p-4">
            <summary className="mb-2.5 cursor-pointer text-[13.5px] font-semibold text-[#0F172A]">Incident lifecycle</summary>
            <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2 lg:grid-cols-6">
              {lifecycleStages.map((st, idx) => (
                <div key={st.key} className="rounded-[8px] border border-[#E2E8F0] bg-[#F8FAFC] p-3">
                  <div className="flex items-center justify-between gap-1.5">
                    <span className="text-[11.5px] font-semibold text-[#334155]">
                      {idx + 1}. {st.label}
                    </span>
                    <StatusPill
                      label={st.state === 'done' ? 'Done' : st.state === 'active' ? 'Active' : st.state === 'abstained' ? 'Abstained' : st.state === 'failed' ? 'Failed' : 'Pending'}
                      tone={stageBadgeTone(st.state)}
                    />
                  </div>
                  <p className="mt-1.5 text-[12px] text-[#0F172A]">{st.summary}</p>
                  {st.timestampUtc ? (
                    <p className="mt-1 font-mono text-[10.5px] text-[#64748B] tabular-nums">{formatUtcTime(st.timestampUtc)}</p>
                  ) : null}
                </div>
              ))}
            </div>
          </details>

          <section id="recommended-fixes" tabIndex={-1} aria-label="Proposed action review" className="scroll-mt-5 space-y-4">
            {incident.status === 'ESCALATED' ? <NoteBanner label="Escalated">
              {analysis?.decision === 'INSUFFICIENT_EVIDENCE' ? 'The available evidence did not support a diagnosis. ' : 'Review the recorded incident and policy decision. '}
              Route the incident to the application owner for manual review. An assigned owner is unavailable in this record.
            </NoteBanner> : null}
            <ActionLifecyclePillars approval={approvalPillar} execution={executionPillar} verification={verificationPillar} notification={notificationPillar} />
            <IncidentApprovalReview key={incident.incident_id} incidentId={incident.incident_id} analysisId={analysis?.analysis_id} />
          </section>

          {/* Independent Recovery Verification & Authorized Operator Workflows */}
          <section id="recovery" tabIndex={-1} aria-label="Recovery" className="scroll-mt-5">
          <Card>
            <CardHeader
              title="Recovery and independent checks"
              subtitle="Track independent health checks and review the result before closing the incident."
              right={<StatusPill label={recoveryStatus} tone={latestSafeToClose ? 'healthy' : verificationRunning ? 'info' : 'neutral'} />}
            />
            <div className="space-y-4 p-5 text-[13px]">
              <Link to={`/history/${incident.incident_id}`} className="font-medium text-[#1D4ED8] hover:underline">Review recorded recovery history</Link>
              {latestReceipt && !latestAttribution ? (
                <p className="rounded-[8px] bg-[#FFFBEB] p-3 text-[#92400E]">The previous recovery result predates the latest detection or restoration. Fresh verification is required.</p>
              ) : null}
              <p className="text-[#334155]">Record the restoration after the manual fix. Wait for the independent check to pass before closing.</p>
              <ol className="grid gap-2 sm:grid-cols-2 xl:grid-cols-5" aria-label="Recovery progress">
                {recoverySteps.map((step, index) => (
                  <li key={step.label} aria-current={index === recoveryStep ? 'step' : undefined}
                    className={`rounded-[8px] border p-3 ${index === recoveryStep ? 'border-[#93C5FD] bg-[#EFF6FF]' : 'border-[#E2E8F0]'}`}>
                    <p className="font-semibold text-[#0F172A]">{index + 1}. {step.label}</p>
                    <p className="mt-1 text-[12px] text-[#475569]">{step.detail}</p>
                  </li>
                ))}
              </ol>
              <div className="grid grid-cols-1 gap-3 md:grid-cols-3">
                <div className="rounded-[8px] border border-[#E2E8F0] bg-[#F8FAFC] p-3">
                  <p className="text-[11px] font-semibold uppercase tracking-wide text-[#64748B]">Latest verdict</p>
                  <p className="mt-1 font-semibold text-[#0F172A]">
                    {latestVerdict ? statusLabel(latestVerdict) : 'Pending verification'}
                  </p>
                  <p className="text-[11.5px] text-[#64748B]">
                    {latestAttribution ? `Attribution: ${statusLabel(latestAttribution.attribution_class)}` : 'No attribution recorded yet'}
                  </p>
                </div>
                <div className="rounded-[8px] border border-[#E2E8F0] bg-[#F8FAFC] p-3">
                  <p className="text-[11px] font-semibold uppercase tracking-wide text-[#64748B]">Safe to close</p>
                  <p className={`mt-1 font-semibold ${latestSafeToClose ? 'text-[#166534]' : 'text-[#92400E]'}`}>
                    {latestSafeToClose ? 'Yes' : 'No'}
                  </p>
                  <p className="text-[11.5px] text-[#64748B]">
                    {latestAttribution ? `Checked ${formatIstTime(latestAttribution.created_at_utc)}` : 'Auto-close disabled'}
                  </p>
                </div>
                <div className="rounded-[8px] border border-[#E2E8F0] bg-[#F8FAFC] p-3">
                  <p className="text-[11px] font-semibold uppercase tracking-wide text-[#64748B]">Recorded windows</p>
                  <p className="mt-1 font-mono font-semibold text-[#0F172A] tabular-nums">
                    {latestAttribution ? `${probeWindows.length}/3 HTTP · ${promWindows.length}/3 metrics` : 'Awaiting receipt'}
                  </p>
                  <p className="text-[11.5px] text-[#64748B]">
                    {latestAttribution?.supporting_records_json?.reasons?.map(readableIdentifier).join(', ') || 'Missing or completed checks appear here.'}
                  </p>
                </div>
              </div>

              {latestAttribution ? <TechnicalDetails label="Independent verification receipt">
                <p>Recorded {formatIstTime(latestAttribution.created_at_utc)} · {statusLabel(latestVerdict)}</p>
                <p>Receipt {latestAttribution.verification_id ?? latestAttribution.attribution_id}</p>
                {latestAttribution.supporting_records_json?.verified_by ? <p>Verifier {latestAttribution.supporting_records_json.verified_by}</p> : null}
              </TechnicalDetails> : null}
              {latestReceipt && !latestAttribution ? <TechnicalDetails label="Earlier verification receipt">
                <p>Recorded {formatIstTime(latestReceipt.created_at_utc)} · {statusLabel(latestReceipt.supporting_records_json?.verdict)}</p>
                <p>Receipt {latestReceipt.verification_id ?? latestReceipt.attribution_id}</p>
              </TechnicalDetails> : null}
              {primaryAction?.verification || primaryAction?.verifications?.length ? <TechnicalDetails label="Action verification receipts">
                {(primaryAction.verifications?.length ? primaryAction.verifications : primaryAction.verification ? [primaryAction.verification] : []).map((receipt) =>
                  <p key={receipt.receipt_id ?? receipt.verification_id}>{formatIstTime(receipt.verified_at_utc)} · {statusLabel(receipt.verdict)} · {receipt.receipt_id ?? receipt.verification_id}</p>
                )}
              </TechnicalDetails> : null}

              {checkEntries.length || probeWindows.length ? <TechnicalDetails label="Recorded verification checks and windows">
              {checkEntries.length > 0 ? (
                <div className="flex flex-wrap gap-2">
                  {checkEntries.map(([name, passed]) => (
                    <StatusPill
                      key={name}
                      label={`${readableIdentifier(name)}: ${passed ? 'PASS' : 'FAIL'}`}
                      tone={passed ? 'healthy' : 'danger'}
                    />
                  ))}
                </div>
              ) : null}

              {probeWindows.length > 0 ? (
                <div className="overflow-x-auto rounded-[8px] border border-[#E2E8F0]">
                  <table className="w-full text-left text-[12px]">
                    <thead className="bg-[#F8FAFC] text-[#64748B]">
                      <tr>
                        <th className="px-3 py-2">Probe window</th>
                        <th className="px-3 py-2">Successes / attempts</th>
                        <th className="px-3 py-2">Probe p95</th>
                        <th className="px-3 py-2">Prometheus 60s window</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-[#F1F5F9]">
                      {probeWindows.map((pw, i) => {
                        const pm = promWindows[i];
                        return (
                          <tr key={pw.window}>
                            <td className="px-3 py-2 font-mono">Window {pw.window}</td>
                            <td className="px-3 py-2 font-mono tabular-nums">{pw.successes} / {pw.attempts}</td>
                            <td className="px-3 py-2 font-mono tabular-nums">{formatMs(pw.p95_ms)}</td>
                            <td className="px-3 py-2 font-mono text-[#475569] tabular-nums">
                              {pm
                                ? `${pm.success ?? 'Unavailable'} successes / ${pm.attempts ?? 'unavailable'} attempts · p95 ${formatMs(pm.p95)}`
                                : 'Metrics unavailable for this window'}
                            </td>
                          </tr>
                        );
                      })}
                    </tbody>
                  </table>
                </div>
              ) : null}
              </TechnicalDetails> : null}

              {canOperate && !isResolved ? (
                <div className="grid grid-cols-1 gap-4 border-t border-[#E2E8F0] pt-4 lg:grid-cols-2">
                  <div className="space-y-2.5 rounded-[8px] border border-[#E2E8F0] p-3.5">
                    <div className="flex items-center gap-1.5 font-semibold text-[#0F172A]">
                      <Clock className="h-4 w-4 text-[#1E3A5F]" aria-hidden="true" />
                      <span>Record the manual fix</span>
                    </div>
                    <input
                      type="text"
                      aria-label="Manual restoration summary"
                      placeholder="Optional note about what you restored"
                      value={interventionSummary}
                      onChange={(e) => setInterventionSummary(e.target.value)}
                      className="w-full rounded-[8px] border border-[#CBD5E1] px-3 py-1.5 text-[12.5px]"
                    />
                    <div className="flex flex-wrap gap-2">
                      <button
                        type="button"
                        disabled={busyAction !== null || verificationRunning || queuedLocally}
                        onClick={() => void handleRecordManualRestoreAndVerify()}
                        className="inline-flex items-center gap-1.5 rounded-[8px] bg-[#1E3A5F] px-3.5 py-2 text-[12.5px] font-semibold text-white hover:bg-[#162C49] disabled:opacity-50"
                      >
                        <ShieldCheck className="h-3.5 w-3.5" aria-hidden="true" />
                        {busyAction === 'intervention' ? 'Recording…' : 'Record Manual Restore & Verify'}
                      </button>
                      <button
                        type="button"
                        disabled={busyAction !== null || verificationRunning || queuedLocally}
                        onClick={() => void handleRequestRecoveryCheck()}
                        className="inline-flex items-center gap-1.5 rounded-[8px] border border-[#CBD5E1] bg-white px-3.5 py-2 text-[12.5px] font-medium text-[#0F172A] hover:bg-[#F8FAFC] disabled:opacity-50"
                      >
                        {busyAction === 'verify' ? 'Checking…' : 'Request Recovery Check'}
                      </button>
                    </div>
                  </div>

                  <div className="space-y-2.5 rounded-[8px] border border-[#E2E8F0] p-3.5">
                    <div className="flex items-center gap-1.5 font-semibold text-[#0F172A]">
                      <CheckCircle2 className="h-4 w-4 text-[#166534]" aria-hidden="true" />
                      <span>Close this incident</span>
                    </div>
                    <input
                      type="text"
                      aria-label="Operator resolution notes"
                      placeholder="Required operator review notes (min 3 chars)"
                      value={closureNotes}
                      onChange={(e) => setClosureNotes(e.target.value)}
                      className="w-full rounded-[8px] border border-[#CBD5E1] px-3 py-1.5 text-[12.5px]"
                    />
                    <div className="flex flex-wrap items-center gap-2">
                      <button
                        type="button"
                        disabled={busyAction !== null || !latestSafeToClose || closureNotes.trim().length < 3}
                        title={
                          latestSafeToClose
                            ? 'Close incident after independent VERIFIED_RECOVERY'
                            : 'Closure gated until independent verifier records VERIFIED_RECOVERY with safe_to_close=true'
                        }
                        onClick={() => void handleAuthorizedResolution('CLOSED')}
                        className="rounded-[8px] bg-[#166534] px-3 py-1.5 text-[12.5px] font-semibold text-white hover:bg-[#14532D] disabled:opacity-45"
                      >
                        Close after verified recovery
                      </button>
                    </div>
                    <TechnicalDetails label="Other resolution options">
                      <button type="button" disabled={busyAction !== null}
                        onClick={() => void handleAuthorizedResolution('RESOLVED_MANUAL')}
                        className="rounded-[8px] border border-[#CBD5E1] bg-white px-3 py-1.5 text-[12.5px] font-medium text-[#0F172A] hover:bg-[#F8FAFC] disabled:opacity-50">
                        Record unverified manual resolution
                      </button>
                    </TechnicalDetails>
                    {!latestSafeToClose ? (
                      <p className="text-[11.5px] text-[#92400E]">
                        Verified closure requires an independent passing result and operator notes.
                      </p>
                    ) : null}
                  </div>
                </div>
              ) : null}
            </div>
          </Card>
          </section>

          {/* Causal Chain Strip (§8.4) */}
          {analysis?.causal_chain ? (
            <details className="rounded-[10px] border border-[#E2E8F0] bg-white p-5">
              <summary className="cursor-pointer text-[14px] font-semibold text-[#0F172A]">Causal chain details</summary>
              <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
                <h2 className="text-[14.5px] font-semibold text-[#0F172A]">How the problem developed</h2>
                <TechnicalDetails label="Model and evidence identifiers">
                  model: {analysis.model_version_id}
                  {analysis.if_backend ? ` · IF: ${analysis.if_backend}` : ''}
                  {analysis.ranker_backend ? ` · ranker: ${analysis.ranker_backend}` : ''}
                  {` · digest: ${shortDigest(analysis.context_digest, 20)}`}
                </TechnicalDetails>
              </div>
              <div className="grid grid-cols-1 gap-3 md:grid-cols-5">
                {[
                  { label: 'Observed symptom', value: observedSymptomLabel(incident) },
                  { label: 'Affected service', value: analysis.causal_chain.affected_component },
                  { label: 'Suspected origin', value: analysis.causal_chain.originating_component || 'Unresolved' },
                  { label: 'Suspected mechanism', value: mechanismLabel(analysis.causal_chain.failure_mechanism) },
                  { label: 'Analysis explanation', value: analysis.causal_chain.probable_underlying_cause },
                ].map((node) => (
                  <div key={node.label} className="rounded-[8px] border border-[#E2E8F0] bg-[#F8FAFC] p-3">
                    <p className="text-[11px] font-semibold uppercase tracking-wide text-[#64748B]">{node.label}</p>
                    <p className="mt-1 text-[13px] font-medium text-[#0F172A]">{node.value}</p>
                  </div>
                ))}
              </div>
            </details>
          ) : null}

          <section id="saved-evidence" tabIndex={-1} aria-label="Saved incident evidence" className="scroll-mt-5">
            <details className="rounded-[10px] border border-[#E2E8F0] bg-white p-4" onToggle={(event) => {
              if (event.currentTarget.open && analysis && !bundle && !loadingBundle && !bundleError) void loadBundle();
            }}>
              <summary className="cursor-pointer font-semibold text-[#0F172A]">Saved incident evidence</summary>
            <Card>
              <CardHeader
                title="Frozen evidence snapshot"
                subtitle="Evidence captured when the diagnosis ran."
                right={
                  analysis ? (
                    <button
                      type="button"
                      onClick={() => void loadBundle()}
                      disabled={loadingBundle}
                      className="inline-flex items-center gap-1.5 rounded-[8px] border border-[#CBD5E1] bg-white px-3 py-1.5 text-[12.5px] font-medium text-[#334155] hover:bg-[#F8FAFC]"
                    >
                      <Download className="h-3.5 w-3.5" aria-hidden="true" />
                      Load saved evidence
                    </button>
                  ) : null
                }
              />
              {loadingBundle && !bundle ? (
                <LoadingSkeleton rows={3} />
              ) : bundleError ? (
                <EmptyState title="Saved evidence unavailable" description={bundleError} />
              ) : !bundle ? (
                <EmptyState
                  title={analysis ? 'Saved evidence is loading or unavailable' : 'No analysis evidence available yet'}
                  description={analysis ? 'Select Load saved evidence if needed.' : 'A completed analysis is required before its evidence can be retrieved.'}
                />
              ) : (
                analysis ? <SavedIncidentEvidence bundle={bundle} analysis={analysis} incident={incident} /> : null
              )}
            </Card>
            </details>
          </section>
        </>
      )}
    </div>
  );
};
