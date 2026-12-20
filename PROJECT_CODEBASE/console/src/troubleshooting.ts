import {
  actionLabel,
  applicationLabel,
  mechanismLabel,
  observedSymptomLabel,
  readableIdentifier,
  statusLabel,
} from './presentation';
import { formatIstTime } from './components/ui';
import { currentRecommendation, recommendationDiff } from './incidentHelpers';
import type {
  AnalysisDetail,
  ContextBundleSnapshot,
  EvidenceSnapshotSummary,
  IncidentRecord,
  IncidentTimelineEvent,
  KnowledgeDocumentRecord,
  MonitoredAppRecord,
  RecoveryAttributionRecord,
  RemediationActionRecord,
  StateTransitionRecord,
} from './types/api';

export interface RunbookReference {
  docId: string;
  title: string;
  summary: string;
  matchedFromKb?: boolean;
}

export interface LifecycleStageView {
  key: 'detected' | 'investigating' | 'awaiting_approval' | 'applying_fix' | 'verifying' | 'recovered';
  label: string;
  state: 'done' | 'active' | 'abstained' | 'failed' | 'pending';
  summary: string;
  timestampUtc?: string | null;
}

export interface TroubleshootingGuide {
  whatHappened: string;
  whyItHappened: string;
  affectedComponents: string;
  confirmingEvidence: string;
  observations: string[];
  recommendation: string;
  telemetryGaps: string;
  impactIfUnaddressed: string;
  checkFirst: string[];
  safeFixSteps: string[];
  verifyRecoverySteps: string[];
  avoidUnsafeActions: string[];
  runbooks: RunbookReference[];
}

interface MechanismPlaybook {
  impact: string;
  checkFirst: string[];
  safeFixSteps: string[];
  verifyRecoverySteps: string[];
  avoidUnsafeActions: string[];
  runbooks: RunbookReference[];
}

const GUARDRAIL_DOC: RunbookReference = {
  docId: 'policy-infra-guardrails',
  title: 'Infrastructure Guardrails & Remediation Safety Policy',
  summary: 'Approval boundaries, Postgres connection-pool budgets, and read-only limits.',
};

const KB_PLAYBOOKS: Record<string, MechanismPlaybook> = {
  'TRF-03': {
    impact:
      'Queue backlog will keep growing, blocking order/job completion, increasing worker latency, and dropping or timing out downstream requests.',
    checkFirst: [
      'Check queue consumer status (`consumer_paused`) and active worker concurrency on the affected service.',
      'Compare incoming enqueue rate against dequeue/completion rate and inspect Prometheus queue depth metrics.',
      'Confirm backing pods are Ready and not throttled by CPU limits or failing readiness probes.',
    ],
    safeFixSteps: [
      'Resume paused queue consumers or restore approved worker concurrency using the workload owner procedure.',
      'If load exceeds single-consumer capacity, verify HPA/replica headroom and Postgres connection-pool budget before scaling workers.',
      'Record the completed restoration in this incident’s recovery section so verification can check that the queue drains.',
    ],
    verifyRecoverySteps: [
      'Confirm queue depth trends steadily back toward zero across 3 consecutive observation windows.',
      'Verify request error rate and consumer processing latency return within normal bounds without relapse.',
    ],
    avoidUnsafeActions: [
      'Do not purge or drop queued messages without explicit application-owner approval (risk of permanent data loss).',
      'Do not scale worker replicas above PostgreSQL connection-pool headroom.',
    ],
    runbooks: [
      {
        docId: 'rb-trf-queue-consumer',
        title: 'Runbook: Queue Consumer Saturation & Lag Mitigation (TRF-03)',
        summary: 'Diagnose paused or saturated queue workers and drain lag safely.',
      },
      GUARDRAIL_DOC,
    ],
  },
  'NET-03': {
    impact:
      'Service-to-service lookups fail with NXDOMAIN/resolution errors, triggering request failures, retry storms, and cascading timeouts.',
    checkFirst: [
      'Look for name lookup failures in the affected service logs or traces around the detection time.',
      'Check whether the failure is limited to one dependency or also appears in other workloads.',
      'If multiple workloads are affected, ask the cluster owner to check the Kubernetes DNS service and recent network policy changes.',
    ],
    safeFixSteps: [
      'Ask the workload owner to restore the last approved dependency name or DNS setting if the checks confirm it changed.',
      'For a confirmed supervised test fault, follow the approved restoration procedure for that workload. Ask the cluster owner to review any confirmed network policy issue.',
    ],
    verifyRecoverySteps: [
      'Confirm DNS resolution error logs drop to zero and synthetic service requests succeed across 3 fresh windows.',
      'Verify upstream services report normal latency without elevated 5xx error rates.',
    ],
    avoidUnsafeActions: [
      'Do not delete CoreDNS pods blindly or weaken namespace isolation outside approved NetworkPolicy definitions.',
      'Do not overwrite `/etc/hosts` or mutate cluster DNS globals inside live pods.',
    ],
    runbooks: [
      {
        docId: 'rb-net-dns-and-policy',
        title: 'Network Delay, Calico Policy Denial & DNS Failure Runbook',
        summary: 'Separate DNS failures from Calico policy blocks and latency spikes.',
      },
      GUARDRAIL_DOC,
    ],
  },
  'NET-01': {
    impact: 'Elevated network latency or packet loss degrades end-to-end p95/p99 latency and causes upstream request timeouts.',
    checkFirst: [
      'Compare client-side span duration vs server-side span duration in Traces to isolate transport delay.',
      'Check Calico policy logs and node network health metrics.',
    ],
    safeFixSteps: [
      'Verify network policies and clear any bounded traffic-shaping or fault injection settings.',
      'Coordinate with cluster infrastructure owners before altering routing or failover targets.',
    ],
    verifyRecoverySteps: [
      'Confirm p95 request latency and downstream span durations return to baseline over 3 windows.',
    ],
    avoidUnsafeActions: ['Do not disable Calico NetworkPolicies globally or redirect traffic without verifying target capacity.'],
    runbooks: [
      {
        docId: 'rb-net-dns-and-policy',
        title: 'Network Delay, Calico Policy Denial & DNS Failure Runbook',
        summary: 'Isolate transport delay, packet loss, and Calico policy denials.',
      },
      GUARDRAIL_DOC,
    ],
  },
  'NET-02': {
    impact: 'Services cannot reach required endpoints or backing databases, causing immediate 5xx errors and failed operations.',
    checkFirst: [
      'Verify Kubernetes Service endpoints exist and target pods are Ready.',
      'Check NetworkPolicy ingress/egress rules and recent service selector changes.',
    ],
    safeFixSteps: [
      'Restore broken Service selectors or approved NetworkPolicy rules via operator-reviewed change control.',
    ],
    verifyRecoverySteps: [
      'Verify healthy endpoint count matches desired pods and synthetic probes pass without connection refused/reset errors.',
    ],
    avoidUnsafeActions: ['Do not delete Kubernetes Services or strip RBAC/network isolation rules.'],
    runbooks: [
      {
        docId: 'rb-net-dns-and-policy',
        title: 'Network Delay, Calico Policy Denial & DNS Failure Runbook',
        summary: 'Recover service connectivity and verify NetworkPolicy rules.',
      },
      GUARDRAIL_DOC,
    ],
  },
  'DB-01': {
    impact:
      'Exhausted connection pools queue incoming queries until requests fail with pool timeout errors, stalling the application.',
    checkFirst: [
      'Check `db_conn_headroom_ratio` and active vs idle connections in PostgreSQL wait stats.',
      'Verify total configured pool capacity across all replicas stays strictly below Postgres `max_connections` headroom.',
    ],
    safeFixSteps: [
      'Restore the approved database connection-pool profile (`pool_max`) or reduce stalled connection leaks.',
      'Clear any active pool exhaustion fault flag and confirm connection acquisition latency drops.',
    ],
    verifyRecoverySteps: [
      'Verify `db_conn_headroom_ratio` recovers above safe headroom and HTTP 5xx / timeout errors clear across 3 windows.',
    ],
    avoidUnsafeActions: [
      'Do not increase pool size or scale replicas if doing so exceeds PostgreSQL `max_connections` safety budget.',
      'Do not run mutating queries against `app_db`.',
    ],
    runbooks: [
      {
        docId: 'rb-m1-pool-restore',
        title: 'Runbook: Restore Approved Database Connection Pool Profile (M1)',
        summary: 'Safely restore pool limits while respecting PostgreSQL connection budgets.',
      },
      {
        docId: 'mech-m1-client-pool-exhaustion',
        title: 'M1: Client Database Connection Pool Exhaustion',
        summary: 'Failure signature and distinction from database row-lock contention.',
      },
      GUARDRAIL_DOC,
    ],
  },
  'DB-02': {
    impact:
      'Database row-lock contention stalls concurrent writes and triggers cascading request timeouts; blind pod restarts will not release external DB transactions or may worsen lock queues.',
    checkFirst: [
      'Check PostgreSQL `pg_stat_activity` blocked/lock-waiting session counts (`db_lock_waiters`) and lock duration.',
      'Identify the blocking query or long-running transaction holding the lock.',
    ],
    safeFixSteps: [
      'Escalate the blocking transaction / SQL lock chain to the database or workload owner (zero automatic DB writes are allowed).',
      'Wait for the blocking transaction or lock-contention test window to clear cleanly, then verify waiters drop to zero.',
    ],
    verifyRecoverySteps: [
      'Confirm `db_lock_waiters` returns to 0 and dependent write transactions resume completing normally.',
    ],
    avoidUnsafeActions: [
      'Do NOT restart application pods blindly (M4 rule: restarting clients does not solve DB lock contention and risks retry storms).',
      'Do NOT execute arbitrary `DELETE`/`UPDATE` or `pg_terminate_backend` from AIOps automation.',
    ],
    runbooks: [
      {
        docId: 'rb-m4-db-escalate',
        title: 'Runbook: Escalate Database Lock Contention with Zero Writes (M4)',
        summary: 'Escalation-first workflow protecting database integrity during lock contention.',
      },
      {
        docId: 'mech-m4-db-lock-contention',
        title: 'M4: Database Row-Lock Contention',
        summary: 'Explain lock waiters vs pool exhaustion and why restarts are blocked.',
      },
      GUARDRAIL_DOC,
    ],
  },
  'RES-01': {
    impact: 'CPU saturation starves event loops and worker threads, inflating tail latency across all requests on the pod.',
    checkFirst: [
      'Inspect container CPU utilization vs requested/limit cores and check for CPU burn loops.',
      'Check whether offered traffic spiked proportionally (compare against `TRF-01` healthy high load).',
    ],
    safeFixSteps: [
      'Clear any synthetic CPU burn/regression workload or roll back a CPU-heavy regression.',
      'Allow Kubernetes HPA to scale replicas if headroom and DB connection budget permit.',
    ],
    verifyRecoverySteps: [
      'Confirm CPU utilization drops below saturation threshold and request p95 latency stabilizes across 3 windows.',
    ],
    avoidUnsafeActions: ['Do not disable resource limits or scale pods past PostgreSQL connection capacity.'],
    runbooks: [
      {
        docId: 'rb-res-cpu-throttle-vs-saturation',
        title: 'CPU Saturation vs CFS Throttling Triage & Remediation',
        summary: 'Separate genuine CPU saturation from CFS quota throttling.',
      },
      GUARDRAIL_DOC,
    ],
  },
  'RES-02': {
    impact: 'CFS CPU quota throttling pauses runnable threads every quota period, causing erratic latency spikes.',
    checkFirst: ['Check `cfs_throttled_periods` vs `cpu_util` and container CPU limit configuration.'],
    safeFixSteps: ['Restore approved CPU limits or reduce burst concurrency with operator review.'],
    verifyRecoverySteps: ['Verify throttled period ratio drops to baseline and tail latency recovers.'],
    avoidUnsafeActions: ['Do not remove cluster ResourceQuotas or deploy unbounded Guaranteed/BestEffort overrides.'],
    runbooks: [
      {
        docId: 'rb-res-cpu-throttle-vs-saturation',
        title: 'CPU Saturation vs CFS Throttling Triage & Remediation',
        summary: 'Distinguish CFS throttling from core saturation.',
      },
      GUARDRAIL_DOC,
    ],
  },
};

// Map legacy M1..M5 and fallback mechanism groups onto the same playbooks cleanly.
KB_PLAYBOOKS.M1_CLIENT_POOL_EXHAUSTION = KB_PLAYBOOKS['DB-01'];
KB_PLAYBOOKS.M4_DB_LOCK_CONTENTION = KB_PLAYBOOKS['DB-02'];
KB_PLAYBOOKS.M2_RELEASE_REGRESSION = {
  impact: 'A broken container revision keeps failing requests or crashes under load until rolled back.',
  checkFirst: ['Verify the current image digest and compare error rate changes since the last rollout.'],
  safeFixSteps: ['Roll back the affected deployment to the verified known-good revision after human approval.'],
  verifyRecoverySteps: ['Confirm new pods pass readiness probes and error rates return to pre-release baseline.'],
  avoidUnsafeActions: ['Do not roll forward with untested images or bypass admission image-digest checks.'],
  runbooks: [
    {
      docId: 'rb-m2-image-rollback',
      title: 'Runbook: Rollback Container Image Digest to Known-Good Revision (M2)',
      summary: 'Verified rollback steps for deployment regressions.',
    },
    {
      docId: 'mech-m2-release-regression',
      title: 'M2: Application Release Regression',
      summary: 'Release regression indicators and rollout verification.',
    },
    GUARDRAIL_DOC,
  ],
};
KB_PLAYBOOKS.M3_TRANSIENT_RESOURCE_STALL = {
  impact: 'Stalled worker threads leave requests hanging even when upstream dependencies remain healthy.',
  checkFirst: ['Check pod readiness, liveness probe failures, and thread/event-loop stall metrics.'],
  safeFixSteps: ['Perform a controlled rolling restart only if pod replicas and PDB budgets are healthy.'],
  verifyRecoverySteps: ['Confirm replacement pods stay Ready and request latency returns to baseline across 3 windows.'],
  avoidUnsafeActions: ['Do not delete all replicas simultaneously without maintaining minimum available pods.'],
  runbooks: [
    {
      docId: 'rb-m3-rolling-restart',
      title: 'Runbook: Controlled Rolling Restart for Transient Stall (M3)',
      summary: 'Safe rolling restart procedure after ruling out DB locks and regressions.',
    },
    {
      docId: 'mech-m3-transient-resource-stall',
      title: 'M3: Transient Process or Resource Stall',
      summary: 'Distinguish transient hangs from DB contention or regressions.',
    },
    GUARDRAIL_DOC,
  ],
};
KB_PLAYBOOKS.K8S_PROBE = {
  impact: 'Failing readiness/liveness probes remove pods from Service endpoints or trigger CrashLoopBackOff.',
  checkFirst: ['Inspect Kubernetes pod conditions, exit codes, and `/healthz` or `/ready` handler latency.'],
  safeFixSteps: ['Restore the approved probe path/timeout or resolve the startup dependency block.'],
  verifyRecoverySteps: ['Confirm Ready replica count stabilizes at desired count with zero new restarts.'],
  avoidUnsafeActions: ['Do not remove health probes altogether; restore known-good thresholds.'],
  runbooks: [
    {
      docId: 'rb-k8s-probe-and-rollout',
      title: 'Probe Misconfiguration vs Deadlock & Bad Rollout Recovery',
      summary: 'Separate probe misconfigurations from real application deadlocks.',
    },
    GUARDRAIL_DOC,
  ],
};
KB_PLAYBOOKS.FALLBACK_UNKNOWN = {
  impact:
    'The root cause could not be proven with sufficient, consistent telemetry; automated remediation is safely blocked so no wrong action is taken.',
  checkFirst: [
    'Verify all telemetry sources (Prometheus metrics, Loki logs, Tempo traces, Kubernetes events, and AppDB wait stats) are reporting fresh data.',
    'Check the Evidence & Saved Incident Evidence tabs for conflicting metrics or missing modalities.',
    'Inspect affected pod status, recent events, and application health endpoints directly.',
  ],
  safeFixSteps: [
    'Keep automated repairs disabled and collect missing telemetry before choosing any intervention.',
    'Once fresh evidence confirms a specific mechanism, click Re-analyze to update the diagnosis.',
    'Escalate to the service owner if customer impact continues while telemetry remains incomplete.',
  ],
  verifyRecoverySteps: [
    'Verify missing telemetry sources return to AVAILABLE and error/latency SLIs remain healthy over 3 fresh windows.',
  ],
  avoidUnsafeActions: [
    'Do NOT restart pods, scale deployments, or modify database configuration blindly when cause is `UNK-01` / inconclusive.',
    'Do NOT mark an incident verified recovered without fresh, non-stale SLI confirmation.',
  ],
  runbooks: [
    {
      docId: 'mech-m5-ambiguous-dependency-path',
      title: 'M5: Ambiguous Dependency Path or Insufficient Evidence',
      summary: 'Safe read-only triage when evidence is incomplete or ambiguous.',
    },
    GUARDRAIL_DOC,
  ],
};

function selectPlaybook(mechanism?: string | null, abstained?: boolean): MechanismPlaybook {
  if (abstained || !mechanism || mechanism === 'UNK-01' || mechanism === 'M5_AMBIGUOUS_DEPENDENCY_PATH') {
    return KB_PLAYBOOKS.FALLBACK_UNKNOWN;
  }
  if (KB_PLAYBOOKS[mechanism]) return KB_PLAYBOOKS[mechanism];
  if (mechanism.startsWith('K8S-')) return KB_PLAYBOOKS.K8S_PROBE;
  return KB_PLAYBOOKS.FALLBACK_UNKNOWN;
}

function parseJsonObj(raw: unknown): Record<string, string> {
  if (!raw) return {};
  if (typeof raw === 'string') {
    try {
      const parsed = JSON.parse(raw);
      return parsed && typeof parsed === 'object' && !Array.isArray(parsed)
        ? (parsed as Record<string, string>)
        : {};
    } catch {
      return {};
    }
  }
  return typeof raw === 'object' && !Array.isArray(raw) ? (raw as Record<string, string>) : {};
}

export function buildLifecycleStages(args: {
  incident: IncidentRecord;
  analysis: AnalysisDetail | null;
  recommendations?: Array<Record<string, unknown>>;
  actions?: RemediationActionRecord[];
  attributions?: RecoveryAttributionRecord[];
  timeline?: IncidentTimelineEvent[];
  stateTransitions?: StateTransitionRecord[];
}): LifecycleStageView[] {
  const {
    incident,
    analysis,
    recommendations = [],
    actions = [],
    attributions = [],
    timeline = [],
  } = args;

  const isResolved = ['RESOLVED_VERIFIED', 'RESOLVED_MANUAL', 'CLOSED'].includes(incident.status);
  const firstDetected = incident.first_impact_utc || incident.created_at_utc;
  const lastDetected = incident.last_impact_utc || firstDetected;
  const latestAttr = attributions[0] ?? null;
  const latestVerdict = latestAttr?.supporting_records_json?.verdict ?? null;
  const safeToClose = latestAttr?.supporting_records_json?.safe_to_close === true;
  const manualEvt = timeline.find((t) =>
    ['MANUAL_INTERVENTION', 'OPERATOR_RESTORE', 'RESOLVED_MANUAL'].includes(t.event_type),
  );
  const invEvt = timeline.find((t) =>
    ['OBSERVER_INCIDENT_DETECTED', 'OBSERVER_EVIDENCE_SHIFT_REANALYSIS', 'WORKER_DIAGNOSED_V2'].includes(t.event_type),
  );

  const detectedStage: LifecycleStageView = {
    key: 'detected',
    label: 'Detected',
    state: 'done',
    summary: `${incident.breach_count} breach(es); latest ${formatIstTime(lastDetected)}`,
    timestampUtc: firstDetected,
  };

  const abstained = analysis?.decision === 'INSUFFICIENT_EVIDENCE' || analysis?.causal_chain?.failure_mechanism === 'UNK-01';
  const primaryRec = recommendations.find((r) => !['SUPERSEDED', 'EXPIRED'].includes(String(r.status ?? ''))) ?? recommendations[0];
  const primaryAct = actions[0];

  const investigatingStage: LifecycleStageView = {
    key: 'investigating',
    label: 'Investigating',
    state:
      incident.status === 'INVESTIGATING'
        ? 'active'
        : abstained
          ? 'abstained'
          : analysis || invEvt || isResolved
            ? 'done'
            : 'pending',
    summary: !analysis
      ? incident.status === 'INVESTIGATING'
        ? 'Active evidence collection / diagnosis'
        : 'Awaiting worker analysis'
      : abstained
        ? 'Abstained (insufficient evidence)'
        : `Suspected ${mechanismLabel(analysis.causal_chain.failure_mechanism)} (${analysis.causal_chain.failure_mechanism})`,
    timestampUtc: analysis?.analysis_cutoff_utc ?? invEvt?.occurred_at_utc ?? incident.created_at_utc,
  };

  const awaitingStage: LifecycleStageView = {
    key: 'awaiting_approval',
    label: 'Awaiting approval',
    state: isResolved || manualEvt || latestVerdict === 'VERIFIED_RECOVERY' || (primaryAct && ['AUTHORIZED', 'CLAIMED', 'SUBMITTED', 'OBSERVED', 'VERIFIED_RECOVERY'].includes(primaryAct.state))
      ? 'done'
      : primaryAct?.state === 'REJECTED_BY_POLICY' || incident.status === 'ESCALATED'
        ? 'abstained'
        : incident.status === 'ACTION_PENDING' || primaryAct?.state === 'PROPOSED_AWAITING_APPROVAL' || Boolean(primaryRec)
          ? 'active'
          : 'pending',
    summary: primaryAct
      ? `${actionLabel(primaryAct.action_type)} (${statusLabel(primaryAct.state)})`
      : primaryRec
        ? `${actionLabel(String(primaryRec.action_id ?? ''))} (${statusLabel(String(primaryRec.status ?? ''))})`
        : manualEvt
          ? `Manual restoration recorded (${formatIstTime(manualEvt.occurred_at_utc)})`
          : 'Pending diagnosis / proposal',
    timestampUtc: primaryAct?.created_at_utc ?? (typeof primaryRec?.created_at_utc === 'string' ? primaryRec.created_at_utc : null),
  };

  const applyingStage: LifecycleStageView = {
    key: 'applying_fix',
    label: 'Applying fix',
    state:
      isResolved || manualEvt || latestVerdict === 'VERIFIED_RECOVERY' || (primaryAct && ['OBSERVED', 'VERIFIED_RECOVERY', 'MITIGATED_TRANSIENT'].includes(primaryAct.state))
        ? 'done'
        : primaryAct?.state === 'FAILED'
          ? 'failed'
          : primaryAct && ['AUTHORIZED', 'CLAIMED', 'SUBMITTED'].includes(primaryAct.state)
            ? 'active'
            : 'pending',
    summary: primaryAct && ['OBSERVED', 'VERIFIED_RECOVERY', 'MITIGATED_TRANSIENT'].includes(primaryAct.state)
      ? `Observed rollout on ${primaryAct.target_workload}`
      : primaryAct && ['AUTHORIZED', 'CLAIMED', 'SUBMITTED'].includes(primaryAct.state)
        ? `Applying on ${primaryAct.target_workload} (${statusLabel(primaryAct.state)})`
        : manualEvt
          ? `Manual restoration at ${formatIstTime(manualEvt.occurred_at_utc)}`
          : 'Awaiting authorized execution',
    timestampUtc: primaryAct?.updated_at_utc ?? primaryAct?.approved_at_utc ?? manualEvt?.occurred_at_utc ?? null,
  };

  const verifyingStage: LifecycleStageView = {
    key: 'verifying',
    label: 'Verifying',
    state:
      latestVerdict === 'VERIFIED_RECOVERY' && safeToClose
        ? 'done'
        : latestVerdict === 'FAILED'
          ? 'failed'
          : latestVerdict === 'INCONCLUSIVE'
            ? 'abstained'
            : incident.status === 'VERIFYING' || latestAttr || manualEvt
              ? 'active'
              : 'pending',
    summary: latestAttr
      ? `${statusLabel(latestVerdict ?? latestAttr.attribution_class)} (${latestAttr.supporting_records_json?.evidence?.observed_windows?.length ?? 0}/3 probe windows)`
      : incident.status === 'VERIFYING'
        ? 'Independent probes running'
        : 'Awaiting restore & 3-window check',
    timestampUtc: latestAttr?.created_at_utc ?? null,
  };

  const recoveredStage: LifecycleStageView = {
    key: 'recovered',
    label: 'Recovered',
    state: isResolved
      ? 'done'
      : incident.status === 'ESCALATED'
        ? 'abstained'
        : latestVerdict === 'FAILED'
          ? 'failed'
          : 'pending',
    summary: isResolved
      ? `${statusLabel(incident.status)}${latestAttr ? ` · ${statusLabel(latestAttr.attribution_class)}` : ''}`
      : incident.status === 'ESCALATED'
        ? 'Needs manual action'
        : latestVerdict === 'FAILED'
          ? 'Failed verification'
          : latestVerdict === 'INCONCLUSIVE'
            ? 'Inconclusive verification'
            : 'Open — never auto-closed without qualification',
    timestampUtc: incident.resolved_at_utc ?? null,
  };

  return [detectedStage, investigatingStage, awaitingStage, applyingStage, verifyingStage, recoveredStage];
}

export function buildTroubleshootingGuide(args: {
  incident: IncidentRecord;
  analysis: AnalysisDetail | null;
  apps: readonly Pick<MonitoredAppRecord, 'app_id' | 'display_name'>[];
  recommendations?: Array<Record<string, unknown>>;
  actions?: RemediationActionRecord[];
  bundle?: ContextBundleSnapshot | null;
  snapshots?: EvidenceSnapshotSummary[];
  attributions?: RecoveryAttributionRecord[];
  knowledgeDocs?: KnowledgeDocumentRecord[];
}): TroubleshootingGuide {
  const {
    incident,
    analysis,
    apps,
    recommendations = [],
    actions = [],
    bundle = null,
    snapshots = [],
    attributions = [],
    knowledgeDocs = [],
  } = args;
  const appName = applicationLabel(incident.app_id, apps);
  const mechCode = analysis?.causal_chain?.failure_mechanism;
  const abstained = analysis?.decision === 'INSUFFICIENT_EVIDENCE' || mechCode === 'UNK-01' || mechCode === 'M5_AMBIGUOUS_DEPENDENCY_PATH';
  const playbook = selectPlaybook(mechCode, abstained);
  const enrichedIncident: IncidentRecord = {
    ...incident,
    failure_mechanism: incident.failure_mechanism ?? mechCode ?? null,
    latest_decision: incident.latest_decision ?? analysis?.decision ?? null,
  };

  const affectedService =
    analysis?.causal_chain?.affected_component || incident.affected_service || 'Unconfirmed';
  const originService = analysis?.causal_chain?.originating_component || incident.originating_component || 'Unconfirmed';

  const evItems = analysis?.evidence_items ?? [];
  const numeric = (value: string | null | undefined) => value?.trim() && Number.isFinite(Number(value)) ? Number(value) : null;
  const measurements = evItems.flatMap((ev) => {
    const value = numeric(ev.value_text);
    const number = (n: number) => n.toLocaleString('en', { maximumFractionDigits: 2 });
    const labels = value == null ? {} : {
      p95_ms: `95th-percentile response time was ${number(value)} ms`,
      sli_error_rate: `${number(value * 100)}% of requests returned server errors`,
      rps: `${number(value)} requests per second`,
      queue_depth: `${number(value)} queued items`,
      dns_errors: `Estimated ${number(value)} DNS lookup errors in one minute`,
      dns_lookup_error: value > 0 ? 'A service name lookup failed' : undefined,
      dns_direct_ip_ok: value > 0 ? 'A direct connection worked using the IP address' : undefined,
      cpu_throttled_ratio: `CPU was throttled in ${number(value * 100)}% of measured periods`,
      observed_trace_count: `${number(value)} traces recorded`,
    };
    const label = labels[ev.measure as keyof typeof labels];
    return label ? [{ measure: ev.measure, value, label, event: ev.event_utc }] : [];
  });
  const symptoms = measurements.filter(({ measure, value }) => value != null && (
    (measure === 'p95_ms' && value >= 500) ||
    (measure === 'sli_error_rate' && value >= 0.05) ||
    (measure === 'dns_errors' && value >= 1) ||
    (measure === 'queue_depth' && value >= 5)
  ));
  const symptom = observedSymptomLabel(enrichedIncident);
  const whatHappened = symptoms.length && /threshold|SLI breach/i.test(symptom)
    ? symptoms.slice(0, 2).map((item) => item.label).join(' · ')
    : symptom;

  const whyItHappened = !analysis
    ? 'Diagnosis is pending.'
    : abstained
      ? 'Diagnosis is inconclusive. Gather the missing evidence and compare it with the observed symptom.'
      : mechCode === 'NET-03'
        ? `The likely cause is a failed DNS lookup. DNS finds the network address for a service name. ${appName} may have been unable to find a dependency it needed to reach.`
        : `Suspected ${mechanismLabel(mechCode)}. ${analysis.causal_chain.probable_underlying_cause ?? ''}`;

  const affectedComponents = `${appName} · Affected service: ${affectedService} · Suspected origin: ${originService}`;

  const observations = [...new Set([...symptoms, ...measurements]
    .map((item) => `${item.label} · ${formatIstTime(item.event || analysis?.analysis_cutoff_utc)}`))].slice(0, 5);
  let confirmingEvidence = 'No granular evidence rows are attached to this analysis yet.';
  if (evItems.length > 0) {
    const byModality = new Map<string, string[]>();
    for (const ev of evItems) {
      const list = byModality.get(ev.modality) ?? [];
      if (list.length < 3) {
        const val = ev.value_text != null ? `${ev.value_text}${ev.unit && ev.unit !== 'ratio' ? ` ${ev.unit}` : ''}` : 'value unavailable';
        list.push(`${readableIdentifier(ev.measure)} (${val}) on ${ev.component_uid}`);
        byModality.set(ev.modality, list);
      }
    }
    const parts = Array.from(byModality.entries()).map(
      ([mod, items]) => `${readableIdentifier(mod)}: ${items.join('; ')}`,
    );
    confirmingEvidence = `${evItems.length} frozen observations at ${formatIstTime(analysis?.analysis_cutoff_utc)} — ${parts.join(' | ')}.`;
  }

  // Telemetry coverage & explicit gaps (no silent zeros)
  const latestSnapHealth = snapshots[0] ? parseJsonObj(snapshots[0].source_health_json) : {};
  const coverageEntries = Object.entries(analysis?.coverage_summary ?? latestSnapHealth).filter(
    ([, v]) => typeof v === 'string',
  ) as Array<[string, string]>;
  const availableMods = coverageEntries.filter(([, st]) => st === 'AVAILABLE').map(([m]) => m);
  const gapMods = coverageEntries.filter(([, st]) => st !== 'AVAILABLE').map(([m, st]) => `${m}=${st}`);
  const bundleConflicts = Array.isArray(bundle?.evidence_conflicts) ? bundle.evidence_conflicts.length : 0;
  const conflictsCount = (analysis?.contradictions?.length ?? 0) + bundleConflicts;
  const gapNotes: string[] = [];
  if (coverageEntries.length === 0) {
    gapNotes.push('No modality health summary recorded yet.');
  } else {
    gapNotes.push(`Available: ${availableMods.length > 0 ? availableMods.join(', ') : 'none'}.`);
    if (gapMods.length > 0) {
      gapNotes.push(`Telemetry gaps: ${gapMods.join(', ')}.`);
    } else {
      gapNotes.push('No missing/stale modalities in snapshot coverage.');
    }
  }
  if (!analysis?.representative_trace) {
    gapNotes.push('No representative trace span waterfall attached to this analysis.');
  }
  if (conflictsCount > 0) {
    gapNotes.push(`${conflictsCount} evidence conflict(s) flagged.`);
  }
  const telemetryGaps = gapNotes.join(' ');

  const safeFixSteps = [...playbook.safeFixSteps];
  const activeRec = currentRecommendation(recommendations);
  const primaryAction = actions[0];
  let recommendation = 'No current recommendation is available. Use the checks above to gather evidence before choosing a fix.';
  if (analysis && !abstained && activeRec && typeof activeRec.action_id === 'string') {
    const diff = recommendationDiff(activeRec);
    const target = typeof diff?.target_entity === 'string' ? diff.target_entity : originService;
    const status = statusLabel(String(activeRec.status ?? ''));
    const why = mechCode === 'NET-03'
      ? 'Use the name lookup checks to confirm which setting needs restoration.'
      : `Review whether the proposed change addresses the suspected ${mechanismLabel(mechCode).toLowerCase()}.`;
    const policy = diff?.action_disposition === 'RECOMMEND_ESCALATE_ONLY'
      ? ' The policy allows human escalation only.'
      : activeRec.status === 'BLOCKED' ? ' Policy blocked this recommendation from running.' : '';
    recommendation = `${actionLabel(activeRec.action_id)} for ${target} · ${status}.${policy} ${why}`;
  } else if (analysis && !abstained && primaryAction) {
    recommendation = `Tracked action: ${actionLabel(primaryAction.action_type)} on ${primaryAction.target_workload} (${statusLabel(primaryAction.state)}).`;
  }

  const verifyRecoverySteps = [...playbook.verifyRecoverySteps];
  const latestAttr = attributions[0];
  if (latestAttr) {
    const v = latestAttr.supporting_records_json?.verdict ?? latestAttr.attribution_class;
    verifyRecoverySteps.unshift(
      `Latest check at ${formatIstTime(latestAttr.created_at_utc)} · ${statusLabel(v)}.`,
    );
  }

  // Deterministically match approved Knowledge Base documents without guessing unrelated mechanisms
  const approvedDocs = knowledgeDocs.filter((d) => d.status === 'approved' && d.is_active !== false);
  const mappedRunbooks: RunbookReference[] = approvedDocs.flatMap((doc) => {
    const listed = playbook.runbooks.find((book) => book.docId === doc.doc_id);
    const applicable = !abstained && mechCode && doc.applicable_mechanisms?.includes(mechCode);
    if (!listed && !applicable) return [];
    return [{
      docId: doc.doc_id,
      title: doc.title,
      summary: doc.summary ?? listed?.summary ?? '',
      matchedFromKb: true,
    }];
  });

  return {
    whatHappened,
    whyItHappened,
    affectedComponents,
    confirmingEvidence,
    observations,
    recommendation,
    telemetryGaps,
    impactIfUnaddressed: playbook.impact,
    checkFirst: playbook.checkFirst,
    safeFixSteps,
    verifyRecoverySteps,
    avoidUnsafeActions: playbook.avoidUnsafeActions,
    runbooks: mappedRunbooks,
  };
}
