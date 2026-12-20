import React, { useCallback, useEffect, useState } from 'react';
import { RefreshCw } from 'lucide-react';
import {
  Card,
  CardHeader,
  ErrorBanner,
  KpiCard,
  LoadingSkeleton,
  NoteBanner,
  PageHeader,
  SectionSubNav,
  StatusPill,
  TechnicalDetails,
  formatIstTime,
  formatUtcTime,
  shortDigest,
} from '../components/ui';
import { SETTINGS_SUBNAV } from '../components/ObservabilityFilterBar';
import { useVisibilityPolling } from '../incidentHelpers';
import { copy } from '../presentation';
import { api } from '../services/api';
import type { AiHostTelemetryResponse, ModelRegistryResponse, ModelVersionRecord } from '../types/api';

const ALGORITHM_CATALOGUE: Array<{
  name: string;
  layer: string;
  responsibility: string;
  statusKey: 'ACTIVE' | 'SHADOW' | 'EXPERIMENTAL' | 'OPTIONAL' | 'UNAVAILABLE';
}> = [
  {
    name: 'Workload-Conditioned Robust MAD',
    layer: 'Layer 1 · Anomaly Detection',
    responsibility: 'Detects sustained SLI latency and error deviations relative to current request load.',
    statusKey: 'ACTIVE',
  },
  {
    name: 'Healthy-Only Isolation Forest',
    layer: 'Layer 1 · Anomaly Detection',
    responsibility: 'Flags multi-metric deviations from healthy behavior without training on fault labels.',
    statusKey: 'ACTIVE',
  },
  {
    name: 'NetworkX Child-Wait Dampening',
    layer: 'Layer 2–4 · Context & Graph',
    responsibility: 'Dampens downstream wait propagation across service call edges so callers are not blamed for downstream stalls.',
    statusKey: 'ACTIVE',
  },
  {
    name: 'Deterministic Expert Rules (v1)',
    layer: 'Layer 5 · Baseline Ranker',
    responsibility: 'Transparent rule-based root cause baseline and fallback when trained artifacts are absent.',
    statusKey: 'ACTIVE',
  },
  {
    name: 'L2-Regularized Logistic Regression',
    layer: 'Layer 5 · Primary ML Ranker',
    responsibility: 'Scores candidate (component, mechanism) pairs using 97 leak-free generalized_v2 features.',
    statusKey: 'ACTIVE',
  },
  {
    name: 'HistGradientBoosting',
    layer: 'Layer 5 · ' + copy.shadowModel,
    responsibility: 'Runs side-by-side for benchmark comparison only; never overrides the primary ranker silently.',
    statusKey: 'SHADOW',
  },
  {
    name: 'TemporalCNN1D (PyTorch)',
    layer: 'Offline Research Challenger',
    responsibility: 'Evaluated in offline W7 experiments only; omitted from runtime containers to save ~467 MB RAM.',
    statusKey: 'EXPERIMENTAL',
  },
  {
    name: 'PostgreSQL Hybrid RAG (FTS + pgvector)',
    layer: 'Layer 7 · Knowledge Retrieval',
    responsibility: 'Fuses full-text search and dense embeddings via Reciprocal Rank Fusion over curated runbooks.',
    statusKey: 'ACTIVE',
  },
  {
    name: 'Ollama qwen2.5:3b-instruct',
    layer: 'Layer 6 · Local Assistant',
    responsibility: 'Optional bounded 4-step read-only hypothesis verifier; degrades safely to UNAVAILABLE_FALLBACK when offline.',
    statusKey: 'OPTIONAL',
  },
];

function stateBadge(state: string): { label: string; tone: 'healthy' | 'info' | 'warning' | 'danger' | 'neutral' } {
  switch (state) {
    case 'DESIGN':
      return { label: 'Pipeline component', tone: 'neutral' };
    case 'NOT_LISTED':
      return { label: 'Not in registry', tone: 'neutral' };
    case 'ACTIVE':
      return { label: 'Active', tone: 'healthy' };
    case 'SHADOW':
      return { label: copy.shadowModel, tone: 'info' };
    case 'EXPERIMENTAL':
      return { label: 'Offline / Experimental', tone: 'neutral' };
    case 'OPTIONAL':
      return { label: 'Optional (Fallback Safe)', tone: 'info' };
    case 'UNAVAILABLE':
      return { label: 'Unavailable', tone: 'danger' };
    default:
      return { label: 'Registered', tone: 'neutral' };
  }
}

export const AiIntelligencePage: React.FC = () => {
  const [models, setModels] = useState<ModelVersionRecord[]>([]);
  const [registryMeta, setRegistryMeta] = useState<Omit<ModelRegistryResponse, 'items'> | null>(null);
  const [capabilities, setCapabilities] = useState<Record<string, unknown> | null>(null);
  const [aiHost, setAiHost] = useState<AiHostTelemetryResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<unknown>(null);

  const pollAiHost = useCallback(async (signal?: AbortSignal) => {
    try {
      const res = await api.getTelemetryAiHost(signal);
      if (!signal?.aborted) setAiHost(res);
    } catch {
      if (!signal?.aborted) setAiHost({ available: false, status: 'UNAVAILABLE' });
    }
  }, []);

  const loadModels = useCallback(async (signal?: AbortSignal) => {
    setLoading(true);
    setError(null);
    try {
      const [reg, caps, host] = await Promise.all([
        api.getModelRegistry(signal),
        api.getCapabilitiesAndBenchmarks(signal).catch(() => null),
        api.getTelemetryAiHost(signal).catch(() => ({ available: false, status: 'UNAVAILABLE' } as AiHostTelemetryResponse)),
      ]);
      setModels(reg.items ?? []);
      setCapabilities(caps);
      setAiHost(host);
      setRegistryMeta({
        active_ranker_id: reg.active_ranker_id,
        active_ranker_backend: reg.active_ranker_backend,
        if_backend: reg.if_backend,
        embedding_backend: reg.embedding_backend,
      });
    } catch (err) {
      if (!(err instanceof DOMException && err.name === 'AbortError')) {
        setError(err);
        setRegistryMeta(null);
      }
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    const controller = new AbortController();
    void loadModels(controller.signal);
    return () => controller.abort();
  }, [loadModels]);

  useVisibilityPolling(pollAiHost, 15_000, !loading);

  const activeModel = models.find((m) => m.is_active && m.model_version_id === registryMeta?.active_ranker_id) ?? null;
  const hgbShadow = (capabilities?.shadow_candidates as Record<string, Record<string, unknown>> | undefined)
    ?.hist_gradient_boosting;
  const hgbEnabled = hgbShadow?.enabled === true;
  const ifFitted = registryMeta?.if_backend === 'fitted_isolation_forest';
  const trainedRankerActive =
    Boolean(activeModel?.is_trained_artifact) || registryMeta?.active_ranker_backend === 'trained_artifact';

  return (
    <div className="space-y-5">
      <SectionSubNav items={SETTINGS_SUBNAV} label="Settings section navigation" />
      <PageHeader
        title="Models & assistants"
        subtitle="Know which detection, ranking, retrieval, and explanation components are actually active."
        actions={
          <button
            type="button"
            onClick={() => void loadModels()}
            className="inline-flex items-center gap-1.5 rounded-[8px] border border-[#CBD5E1] bg-white px-3 py-2 text-[13px] font-medium text-[#334155] hover:bg-[#F8FAFC]"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`} aria-hidden="true" />
            Refresh
          </button>
        }
      />

      <NoteBanner>
        Separate detection, ranking, retrieval, and explanation. Rules-based diagnosis stays active if Ollama is unavailable, and models never have direct cluster write power.
      </NoteBanner>

      {error ? <ErrorBanner error={error} onRetry={() => void loadModels()} /> : null}

      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-4">
        <KpiCard
          label="Anomaly detection"
          value={
            error
              ? 'Unknown'
              : loading
                ? '—'
                : ifFitted
                  ? 'MAD + Isolation Forest'
                  : 'MAD + Heuristic Proxy'
          }
          detail={
            error
              ? 'Model registry unavailable'
              : ifFitted
                ? 'Active fitted CPU Isolation Forest + MAD'
                : 'No active fitted Isolation Forest artifact; heuristic proxy active'
          }
          detailTone={error ? 'warning' : ifFitted ? 'healthy' : 'muted'}
        />
        <KpiCard
          label="Primary root-cause ranker"
          value={
            error
              ? 'Unknown'
              : loading
                ? '—'
                : trainedRankerActive
                  ? activeModel?.algorithm ?? 'Trained ML'
                  : activeModel
                    ? 'Expert Rules (v1)'
                    : 'Not registered'
          }
          detail={
            error
              ? 'Model registry unavailable'
              : trainedRankerActive
                ? `Active trained artifact: ${activeModel?.model_version_id ?? registryMeta?.active_ranker_id}`
                : activeModel ? 'Rule-based ranking selected' : 'No active ranker identified by the registry'
          }
          detailTone={error ? 'warning' : trainedRankerActive ? 'healthy' : 'muted'}
        />
        <KpiCard
          label="Knowledge retrieval (RAG)"
          value={error ? 'Unknown' : loading ? '—' : 'Keyword + vector search'}
          detail={
            error
              ? 'Model registry unavailable'
              : `Configured method. Embeddings: ${registryMeta?.embedding_backend ?? 'unverified embedding backend'}`
          }
          detailTone={error ? 'warning' : 'muted'}
        />
        <KpiCard
          label="Model comparison"
          value={error || loading || typeof hgbShadow?.enabled !== 'boolean' ? 'Status unavailable' : hgbEnabled ? 'Comparison enabled' : 'Comparison disabled'}
          detail="Histogram gradient boosting. See AI Investigation for assistant results."
          detailTone={error ? 'warning' : 'muted'}
        />
      </div>

      {/* Local Ollama / AI Host GPU & VRAM Status (Calico-compliant worker proxy) */}
      <Card>
        <CardHeader
          title="AI host &amp; local Ollama runtime"
          subtitle="Live GPU and VRAM readings via intelligence-worker loopback proxy (never fabricated)"
          right={
            <StatusPill
              label={aiHost?.status === 'AVAILABLE' ? 'AVAILABLE' : 'UNAVAILABLE'}
              tone={aiHost?.status === 'AVAILABLE' ? 'healthy' : 'warning'}
            />
          }
        />
        {aiHost?.status === 'AVAILABLE' ? (
          <div className="grid grid-cols-1 gap-4 p-5 sm:grid-cols-2 xl:grid-cols-4 text-[13px]">
            <div className="rounded-[8px] border border-[#E2E8F0] bg-[#F8FAFC] p-3.5">
              <p className="text-[11.5px] font-semibold uppercase tracking-wide text-[#64748B]">GPU device</p>
              <p className="mt-1 font-semibold text-[#0F172A]">{aiHost.gpu_name || 'Reported GPU'}</p>
            </div>
            <div className="rounded-[8px] border border-[#E2E8F0] bg-[#F8FAFC] p-3.5">
              <p className="text-[11.5px] font-semibold uppercase tracking-wide text-[#64748B]">VRAM usage</p>
              <p className="mt-1 font-mono font-semibold text-[#0F172A] tabular-nums">
                {aiHost.vram_used_mb != null && aiHost.vram_total_mb != null
                  ? `${Math.round(aiHost.vram_used_mb)} / ${Math.round(aiHost.vram_total_mb)} MiB`
                  : '—'}
              </p>
            </div>
            <div className="rounded-[8px] border border-[#E2E8F0] bg-[#F8FAFC] p-3.5">
              <p className="text-[11.5px] font-semibold uppercase tracking-wide text-[#64748B]">GPU utilization</p>
              <p className="mt-1 font-mono font-semibold text-[#0F172A] tabular-nums">
                {aiHost.gpu_util_pct != null ? `${Math.round(aiHost.gpu_util_pct)}%` : '—'}
              </p>
            </div>
            <div className="rounded-[8px] border border-[#E2E8F0] bg-[#F8FAFC] p-3.5">
              <p className="text-[11.5px] font-semibold uppercase tracking-wide text-[#64748B]">Loaded Ollama model</p>
              <p className="mt-1 font-mono font-semibold text-[#0F172A]">
                {aiHost.loaded_model || aiHost.model_name || 'None loaded'}
              </p>
              {aiHost.observed_at_utc ? (
                <p className="mt-0.5 text-[11px] text-[#64748B]">Observed {formatIstTime(aiHost.observed_at_utc)}</p>
              ) : null}
            </div>
          </div>
        ) : (
          <div className="px-5 py-4 text-[13px] text-[#475569]">
            <p className="font-semibold text-[#92400E]">GPU telemetry unavailable</p>
            <p className="mt-0.5">
              The local Ollama GPU host proxy is unreachable or no NVIDIA GPU telemetry is reported. Core ML diagnosis and rule-based remediation remain active.
            </p>
          </div>
        )}
      </Card>

      {/* Algorithm Responsibility Matrix */}
      <Card>
        <CardHeader
          title="Algorithms & actual responsibilities"
          subtitle="Clear separation of active production models, shadow comparison models, and offline research challengers"
        />
        <div className="overflow-x-auto">
          <table className="w-full text-left text-[13px]">
            <thead>
              <tr className="border-b border-[#E2E8F0] bg-[#F8FAFC] text-[11.5px] font-semibold uppercase tracking-[0.04em] text-[#64748B]">
                <th className="px-5 py-2.5">Algorithm</th>
                <th className="px-4 py-2.5">Pipeline Role</th>
                <th className="px-4 py-2.5">What It Actually Does</th>
                <th className="px-5 py-2.5 text-right">Status</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#F1F5F9]">
              {ALGORITHM_CATALOGUE.map((alg) => {
                let effectiveState: string = alg.statusKey === 'ACTIVE' ? 'DESIGN' : alg.statusKey;
                if (alg.name.includes('Isolation Forest')) {
                  effectiveState = error || loading ? 'UNAVAILABLE' : ifFitted ? 'ACTIVE' : 'EXPERIMENTAL';
                } else if (alg.name.includes('L2-Regularized')) {
                  const logistic = models.filter((model) => /logistic/i.test(model.algorithm));
                  effectiveState = error || loading ? 'UNAVAILABLE'
                    : logistic.some((model) => model.model_version_id === activeModel?.model_version_id) ? 'ACTIVE'
                    : logistic.length ? 'REGISTERED' : 'NOT_LISTED';
                } else if (alg.name.includes('Expert Rules')) {
                  effectiveState = error || loading ? 'UNAVAILABLE'
                    : activeModel?.model_version_id === 'expert_rules_v1' ? 'ACTIVE'
                    : models.some((model) => model.model_version_id === 'expert_rules_v1') ? 'REGISTERED' : 'NOT_LISTED';
                } else if (alg.name.includes('HistGradientBoosting')) {
                  effectiveState = error || loading || typeof hgbShadow?.enabled !== 'boolean' ? 'UNAVAILABLE' : hgbEnabled ? 'SHADOW' : 'EXPERIMENTAL';
                }
                const badge = stateBadge(effectiveState);
                return (
                  <tr key={alg.name} className="hover:bg-[#F8FAFC]">
                    <td className="px-5 py-3 font-semibold text-[#0F172A]">{alg.name}</td>
                    <td className="px-4 py-3 text-[#475569]">{alg.layer}</td>
                    <td className="px-4 py-3 text-[#334155]">{alg.responsibility}</td>
                    <td className="px-5 py-3 text-right">
                      <StatusPill label={badge.label} tone={badge.tone} />
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </Card>

      <div className="grid grid-cols-1 gap-4 xl:grid-cols-12">
        <Card className="xl:col-span-7">
          <CardHeader
            title="Registered model versions (ops_db.model_versions)"
            subtitle="Recorded artifacts and rule baselines. A stored digest identifies an artifact and does not prove current execution."
            right={
              <span className="text-[12px] text-[#64748B]">
                {error ? 'Registry unavailable' : `${models.length} registered version(s)`}
              </span>
            }
          />
          {loading ? (
            <LoadingSkeleton rows={4} />
          ) : error ? (
            <div className="p-5 text-[13px] text-[#64748B]">
              Operations API is unreachable; registered model artifacts and provenance are currently unknown.
            </div>
          ) : models.length === 0 ? (
            <div className="p-5 text-[13px] text-[#64748B]">
              No model versions are currently registered in ops_db.model_versions. Deterministic expert rules serve as the
              baseline until artifacts are registered.
            </div>
          ) : (
            <div className="divide-y divide-[#F1F5F9]">
              {models.map((m) => (
                <div key={m.model_version_id} className="space-y-2 px-5 py-3.5 hover:bg-[#F8FAFC]">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div>
                      <p className="font-mono text-[13px] font-semibold text-[#0F172A]">{m.model_version_id}</p>
                      <p className="text-[12.5px] text-[#475569]">
                        Algorithm: <strong>{m.algorithm}</strong> · Feature schema:{' '}
                        <span className="font-mono">{m.feature_schema}</span>
                      </p>
                    </div>
                    <div className="flex items-center gap-2">
                      <StatusPill
                        label={m.is_trained_artifact ? 'Trained Artifact' : 'Rule Baseline'}
                        tone={m.is_trained_artifact ? 'info' : 'neutral'}
                      />
                      <StatusPill
                        label={m.is_active ? 'Active' : 'Registered (inactive)'}
                        tone={m.is_active ? 'healthy' : 'neutral'}
                      />
                    </div>
                  </div>
                  <TechnicalDetails label="Technical Details (artifact provenance & validation metrics)">
                    <div className="space-y-1 font-mono text-[11.5px]">
                      <div>artifact_uri: {m.artifact_uri || '—'}</div>
                      <div>artifact_sha256: {m.artifact_sha256 || '—'}</div>
                      <div>created_at_utc: {formatUtcTime(m.created_at_utc)}</div>
                      {m.val_metrics_json && Object.keys(m.val_metrics_json).length > 0 ? (
                        <pre className="mt-1 overflow-x-auto rounded bg-white p-2 text-[#334155]">
                          {JSON.stringify(m.val_metrics_json, null, 2)}
                        </pre>
                      ) : (
                        <div>val_metrics_json: Not measured</div>
                      )}
                    </div>
                  </TechnicalDetails>
                </div>
              ))}
            </div>
          )}
        </Card>

        <Card className="xl:col-span-5">
          <CardHeader
            title="AI assistant tool boundaries"
            subtitle="Hard security isolation: the LLM can read evidence but can never modify Kubernetes or databases"
          />
          <div className="divide-y divide-[#F1F5F9] px-5 py-2 text-[13px]">
            <div className="flex items-start justify-between gap-2 py-3">
              <div>
                <p className="font-semibold text-[#0F172A]">Bounded read-only loop (max 4 steps / 6 tools / 25s)</p>
                <p className="text-[12px] text-[#64748B]">
                  Core ML diagnosis and remediation proposals remain 100% functional if Ollama is offline.
                </p>
              </div>
              <StatusPill label="Optional" tone="info" />
            </div>
            <div className="flex items-center justify-between py-3">
              <span className="text-[#334155]">Metrics, logs, and distributed traces</span>
              <StatusPill label="Read only" tone="neutral" />
            </div>
            <div className="flex items-center justify-between py-3">
              <span className="text-[#334155]">
                Dependencies &amp; DB waits (<code className="font-mono text-[12px]">vw_db_waits</code>)
              </span>
              <StatusPill label="Read only" tone="neutral" />
            </div>
            <div className="flex items-center justify-between py-3">
              <span className="text-[#334155]">
                Curated runbook retrieval (<code className="font-mono text-[12px]">knowledge_chunks</code>)
              </span>
              <StatusPill label="Read only" tone="neutral" />
            </div>
            <div className="flex items-center justify-between py-3">
              <span className="font-medium text-[#0F172A]">Kubernetes writes, DB writes, or shell access</span>
              <StatusPill label="Denied" tone="danger" />
            </div>
          </div>
        </Card>
      </div>

      <div className="grid grid-cols-1 gap-4 xl:grid-cols-2">
        <Card>
          <CardHeader title="Anti-leakage & feature pipeline" />
          <dl className="divide-y divide-[#F1F5F9] px-5 py-2 text-[13px]">
            <div className="flex justify-between gap-2 py-3">
              <dt className="text-[#64748B]">Generalized feature vector</dt>
              <dd className="text-right font-semibold text-[#0F172A]">
                97 leak-free generalized_v2 features (legacy v1: 18)
              </dd>
            </div>
            <div className="flex justify-between gap-2 py-3">
              <dt className="text-[#64748B]">Leakage exclusion</dt>
              <dd className="text-right font-semibold text-[#0F172A]">
                Zero service names, fault labels, or future timestamps
              </dd>
            </div>
            <div className="flex justify-between gap-2 py-3">
              <dt className="text-[#64748B]">Training &amp; calibration split</dt>
              <dd className="text-right font-semibold text-[#0F172A]">
                Grouped by whole incident episode (disjoint splits)
              </dd>
            </div>
            <div className="flex justify-between gap-2 py-3">
              <dt className="text-[#64748B]">Missing signals</dt>
              <dd className="text-right font-semibold text-[#0F172A]">
                Explicit evidence coverage check + abstention gate
              </dd>
            </div>
          </dl>
        </Card>

        <Card>
          <CardHeader title="Active model summary" />
          <dl className="divide-y divide-[#F1F5F9] px-5 py-2 text-[13px]">
            <div className="flex justify-between gap-2 py-3">
              <dt className="text-[#64748B]">Active artifact / baseline</dt>
              <dd className="font-mono font-semibold text-[#0F172A]">
                {error ? 'Unknown' : activeModel ? activeModel.model_version_id : 'Pending registration'}
              </dd>
            </div>
            <div className="flex justify-between gap-2 py-3">
              <dt className="text-[#64748B]">Artifact SHA-256</dt>
              <dd className="font-mono text-[12.5px] text-[#334155]">
                {error ? 'Unknown' : activeModel?.artifact_sha256 ? shortDigest(activeModel.artifact_sha256, 22) : 'Not applicable / unavailable'}
              </dd>
            </div>
            <div className="flex justify-between gap-2 py-3">
              <dt className="text-[#64748B]">Score semantics</dt>
              <dd className="text-[#0F172A]">
                Uncalibrated <span className="font-mono">ranking_score</span> (never % probability)
              </dd>
            </div>
            <div className="flex justify-between gap-2 py-3">
              <dt className="text-[#64748B]">Deterministic fallback</dt>
              <dd className="font-semibold text-[#0F172A]">Expert rules baseline</dd>
            </div>
          </dl>
        </Card>
      </div>
    </div>
  );
};
