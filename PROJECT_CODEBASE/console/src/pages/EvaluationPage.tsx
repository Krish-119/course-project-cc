import React, { useCallback, useEffect, useState } from 'react';
import { RefreshCw, ShieldCheck } from 'lucide-react';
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
  formatMs,
} from '../components/ui';
import { SETTINGS_SUBNAV } from '../components/ObservabilityFilterBar';
import { copy } from '../presentation';
import { api } from '../services/api';
import type { EvaluationMethodRow, EvaluationReport, RecoveryPolicyRow } from '../types/api';
import { formatDecimalMetric, formatPercentMetric } from './pagePresentation';

const DIAGNOSIS_BASELINES = [
  'Worst symptom',
  'Metrics only',
  'Logs only',
  'Traces only',
  'Expert rules',
  'Multimodal ML',
  'ML + graph',
];

const RECOVERY_POLICIES = ['Observe only', 'Expert policy', 'Model-guided'];

export const EvaluationPage: React.FC = () => {
  const [trialSet, setTrialSet] = useState<'heldout' | 'dev' | 'validation' | 'all'>('heldout');
  const [report, setReport] = useState<EvaluationReport | null>(null);
  const [capabilities, setCapabilities] = useState<Record<string, unknown> | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<unknown>(null);

  const loadReport = useCallback(
    async (signal?: AbortSignal) => {
      setLoading(true);
      setError(null);
      try {
        const [res, caps] = await Promise.all([
          api.getEvaluationReport(trialSet, signal),
          api.getCapabilitiesAndBenchmarks(signal).catch(() => null),
        ]);
        setReport(res);
        setCapabilities(caps);
      } catch (err) {
        if (!(err instanceof DOMException && err.name === 'AbortError')) {
          setError(err);
          setReport(null);
        }
      } finally {
        setLoading(false);
      }
    },
    [trialSet],
  );

  useEffect(() => {
    const controller = new AbortController();
    void loadReport(controller.signal);
    return () => controller.abort();
  }, [loadReport]);

  const measured = report?.data_status === 'MEASURED';
  const totalInc = report?.incidents?.total_incidents ?? null;
  const diagnosedCount = report?.analyses?.diagnosed_count ?? null;
  const abstainedCount = report?.analyses?.abstained_count ?? null;
  const verifiedRecoveries = report?.verifications?.verified_recoveries ?? null;
  const duplicateSeats = report?.verifications?.total_duplicate_seats ?? null;
  const avgDurationMs = report?.analyses?.avg_duration_ms;

  const w7Bench = capabilities?.w7_ml_benchmark as Record<string, unknown> | undefined;
  const w7Dataset = w7Bench?.dataset as Record<string, unknown> | undefined;
  const w7Shortcut = w7Dataset?.shortcut_audit as Record<string, unknown> | undefined;
  const shortcutAccuracy =
    typeof w7Shortcut?.shortcut_accuracy === 'number' ? w7Shortcut.shortcut_accuracy : null;
  const modelsBlindTest = w7Bench?.models_blind_test as Record<string, Record<string, unknown>> | undefined;
  const shadowCandidates = capabilities?.shadow_candidates as Record<string, Record<string, unknown>> | undefined;
  const phaseBBench = capabilities?.phase_b_ml_benchmark as Record<string, Record<string, unknown>> | undefined;

  return (
    <div className="space-y-5">
      <SectionSubNav items={SETTINGS_SUBNAV} label="Settings section navigation" />
      <PageHeader
        title="Evaluation"
        subtitle="See what the platform has really verified across live episodes and offline benchmarks."
        actions={
          <>
            <select
              aria-label="Select evaluation trial set"
              value={trialSet}
              onChange={(e) => setTrialSet(e.target.value as 'heldout' | 'dev' | 'validation' | 'all')}
              className="rounded-[8px] border border-[#CBD5E1] bg-white px-3 py-2 text-[13px] text-[#0F172A]"
            >
              <option value="heldout">Trial set: Held-out (blind)</option>
              <option value="dev">Trial set: Development</option>
              <option value="validation">Trial set: Validation</option>
              <option value="all">Trial set: All episodes</option>
            </select>
            <button
              type="button"
              onClick={() => void loadReport()}
              className="inline-flex items-center gap-1.5 rounded-[8px] border border-[#CBD5E1] bg-white px-3 py-2 text-[13px] font-medium text-[#334155] hover:bg-[#F8FAFC]"
            >
              <RefreshCw className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`} aria-hidden="true" />
              Refresh
            </button>
          </>
        }
      />

      <NoteBanner>
        Keep live, replay, and offline results separate. Not measured is not zero, and a passed replay is not live recovery.
      </NoteBanner>

      {error ? <ErrorBanner error={error} onRetry={() => void loadReport()} /> : null}

      {report?.ground_truth_redacted || trialSet === 'heldout' ? (
        <div className="flex items-start gap-2.5 rounded-[10px] border border-[#DBEAFE] bg-[#F0F7FF] px-4 py-3 text-[13px] text-[#1E3A5F]">
          <ShieldCheck className="mt-0.5 h-4 w-4 shrink-0" aria-hidden="true" />
          <span>
            <strong>Blind-trial isolation (BR-24):</strong> Private fault labels stay strictly outside{' '}
            <span className="font-mono">ops_db</span>. Missing or unfinished measurements appear explicitly as{' '}
            <span className="font-mono">—</span> and are never replaced with zeros.
          </span>
        </div>
      ) : null}

      {/* Live Episode Scorecard KPIs */}
      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-4">
        <KpiCard
          label="Recorded episodes"
          value={error ? 'Unknown' : loading ? '—' : measured && totalInc !== null ? String(totalInc) : '—'}
          detail={
            error
              ? 'Operations API unreachable'
              : measured
                ? `${diagnosedCount ?? 0} diagnosed · ${abstainedCount ?? 0} abstained`
                : 'No persisted episodes in this trial set yet'
          }
          detailTone={error ? 'warning' : 'muted'}
        />
        <KpiCard
          label="Verified recoveries"
          value={error ? 'Unknown' : loading ? '—' : measured && verifiedRecoveries !== null ? String(verifiedRecoveries) : '—'}
          detail={
            error
              ? 'Operations API unreachable'
              : measured
                ? `${report?.verifications?.total_verifications ?? 0} signed receipt(s) · ${duplicateSeats ?? 0} duplicate seats`
                : 'Not measured yet'
          }
          detailTone={error ? 'warning' : measured && duplicateSeats === 0 ? 'healthy' : 'muted'}
        />
        <KpiCard
          label="Mean analysis time"
          value={
            error
              ? 'Unknown'
              : loading
                ? '—'
                : avgDurationMs !== null && avgDurationMs !== undefined
                  ? formatMs(avgDurationMs)
                  : '—'
          }
          detail="Target ≤ 10,000 ms for core ML (NFR-02)"
        />
        <KpiCard
          label="Mechanism accuracy (live)"
          value={
            error
              ? 'Unknown'
              : report?.mechanism_accuracy !== null && report?.mechanism_accuracy !== undefined
                ? formatPercentMetric(report.mechanism_accuracy, 1)
                : '—'
          }
          detail={
            error
              ? 'Operations API unreachable'
              : report?.mechanism_accuracy !== undefined && report?.mechanism_accuracy !== null
                ? 'Measured with Wilson 95% confidence interval'
                : 'Not measured until external blind labels are scored'
          }
        />
      </div>

      {/* Simple English Metric Guide */}
      <Card className="p-5">
        <h2 className="text-[14.5px] font-semibold text-[#0F172A]">What these evaluation metrics mean</h2>
        <div className="mt-3 grid gap-3 text-[12.5px] text-[#475569] md:grid-cols-4">
          <div>
            <strong className="text-[#0F172A]">Top-1 Accuracy:</strong> Share of runs where the #1 ranked cause matches
            the true fault.
          </div>
          <div>
            <strong className="text-[#0F172A]">Joint Mechanism / Macro F1:</strong> Balanced accuracy across all fault
            types without favoring common faults.
          </div>
          <div>
            <strong className="text-[#0F172A]">MRR (Mean Reciprocal Rank):</strong> How high the true cause sits in the
            ranked list (1.000 = always #1).
          </div>
          <div>
            <strong className="text-[#0F172A]">Shortcut Audit:</strong> Checks that models cannot cheat from trivial
            signals (must stay ≤ 0.50).
          </div>
        </div>
      </Card>

      {/* Live Comparison Tables */}
      <div className="grid grid-cols-1 gap-4 xl:grid-cols-12">
        <Card className="xl:col-span-7">
          <CardHeader
            title="Live diagnosis comparison"
            subtitle="Populates only from persisted live trial runs in ops_db"
            right={
              <StatusPill
                label={report?.diagnosis_comparison?.length ? 'Measured' : 'Awaiting live trial runs'}
                tone={report?.diagnosis_comparison?.length ? 'healthy' : 'neutral'}
              />
            }
          />
          {loading ? (
            <LoadingSkeleton rows={5} />
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left text-[13px]">
                <thead>
                  <tr className="border-b border-[#E2E8F0] text-[12px] font-medium text-[#64748B]">
                    <th className="px-5 py-2.5">Method</th>
                    <th className="px-4 py-2.5">Top-1</th>
                    <th className="px-4 py-2.5">Joint mechanism</th>
                    <th className="px-4 py-2.5">MRR</th>
                    <th className="px-5 py-2.5 text-right">Coverage</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#F1F5F9] tabular-nums">
                  {(report?.diagnosis_comparison && report.diagnosis_comparison.length > 0
                    ? report.diagnosis_comparison
                    : DIAGNOSIS_BASELINES.map((m): EvaluationMethodRow => ({ method: m }))
                  ).map((row) => (
                    <tr key={row.method} className="hover:bg-[#F8FAFC]">
                      <td className="px-5 py-3 font-medium text-[#0F172A]">{row.method}</td>
                      <td className="px-4 py-3 font-mono text-[12.5px] text-[#475569]">
                        {formatPercentMetric(row.top1, 1)}
                      </td>
                      <td className="px-4 py-3 font-mono text-[12.5px] text-[#475569]">
                        {formatPercentMetric(row.joint_mechanism, 1)}
                      </td>
                      <td className="px-4 py-3 font-mono text-[12.5px] text-[#475569]">
                        {formatDecimalMetric(row.mrr, 3)}
                      </td>
                      <td className="px-5 py-3 text-right font-mono text-[12.5px] text-[#475569]">
                        {formatPercentMetric(row.coverage, 1)}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </Card>

        <Card className="xl:col-span-5">
          <CardHeader
            title="Live recovery policy comparison"
            subtitle="Safety & recovery timing across live remediation policies"
            right={
              <StatusPill
                label={report?.recovery_comparison?.length ? 'Measured' : 'Not run'}
                tone={report?.recovery_comparison?.length ? 'healthy' : 'neutral'}
              />
            }
          />
          {loading ? (
            <LoadingSkeleton rows={3} />
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left text-[13px]">
                <thead>
                  <tr className="border-b border-[#E2E8F0] text-[12px] font-medium text-[#64748B]">
                    <th className="px-5 py-2.5">Policy</th>
                    <th className="px-4 py-2.5">Verified</th>
                    <th className="px-4 py-2.5">Unsafe</th>
                    <th className="px-5 py-2.5 text-right">Median Time</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#F1F5F9] tabular-nums">
                  {(report?.recovery_comparison && report.recovery_comparison.length > 0
                    ? report.recovery_comparison
                    : RECOVERY_POLICIES.map((p): RecoveryPolicyRow => ({ policy: p }))
                  ).map((row) => (
                    <tr key={row.policy} className="hover:bg-[#F8FAFC]">
                      <td className="px-5 py-3 font-medium text-[#0F172A]">{row.policy}</td>
                      <td className="px-4 py-3 font-mono text-[12.5px] text-[#475569]">
                        {typeof row.verified_count === 'number'
                          ? `${row.verified_count}${row.total_runs ? ` / ${row.total_runs}` : ''}`
                          : '—'}
                      </td>
                      <td className="px-4 py-3 font-mono text-[12.5px] text-[#475569]">
                        {typeof row.unsafe_count === 'number' ? String(row.unsafe_count) : '—'}
                      </td>
                      <td className="px-5 py-3 text-right font-mono text-[12.5px] text-[#475569]">
                        {typeof row.median_recovery_s === 'number' ? `${row.median_recovery_s}s` : '—'}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </Card>
      </div>

      {/* Offline W7 Benchmark Results */}
      {capabilities ? (
        <Card className="min-w-0 overflow-hidden">
          <CardHeader
            title="Offline W7 benchmark & capability registries"
            subtitle="Stored results from grouped episode benchmark runs (reported separately from live cluster episodes)"
          />
          <div className="space-y-4 p-5 text-[13px]">
            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 xl:grid-cols-4">
              <KpiCard
                label="Failure catalogue"
                value={String((capabilities.failure_catalogue as Record<string, unknown> | undefined)?.entry_count ?? '—')}
                detail={`${String((capabilities.failure_catalogue as Record<string, unknown> | undefined)?.subcase_count ?? '—')} subcases`}
              />
              <KpiCard
                label="Action contracts"
                value={String((capabilities.action_registry as Record<string, unknown> | undefined)?.action_count ?? '—')}
                detail={copy.dispatchDisabled}
              />
              <KpiCard
                label="Shortcut audit accuracy"
                value={shortcutAccuracy !== null ? formatPercentMetric(shortcutAccuracy, 1) : '—'}
                detail="Must stay ≤ 50.0% (lower proves no shortcut leakage)"
                detailTone={shortcutAccuracy !== null && shortcutAccuracy <= 0.5 ? 'healthy' : 'muted'}
              />
              <KpiCard
                label="Selected primary ranker"
                value={String(w7Bench?.selected_primary_model ?? '—')}
                detail={String(w7Dataset?.provenance ?? 'Offline cohort')}
              />
            </div>

            {modelsBlindTest ? (
              <div className="overflow-x-auto rounded-[8px] border border-[#E2E8F0]">
                <table className="w-full text-left text-[12.5px]">
                  <thead className="border-b border-[#E2E8F0] bg-[#F8FAFC] text-[11px] font-semibold uppercase text-[#64748B]">
                    <tr>
                      <th className="px-4 py-2.5">Model / Baseline</th>
                      <th className="px-4 py-2.5">Blind Accuracy</th>
                      <th className="px-4 py-2.5">Macro / Binary F1</th>
                      <th className="px-4 py-2.5">Visual Comparison</th>
                      <th className="px-4 py-2.5">Execution Notes</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[#F1F5F9] tabular-nums">
                    {Object.entries(modelsBlindTest).map(([mname, mstats]) => {
                      const acc = typeof mstats.accuracy === 'number' ? mstats.accuracy : null;
                      const f1 =
                        typeof mstats.macro_f1 === 'number'
                          ? mstats.macro_f1
                          : typeof mstats.binary_fault_f1 === 'number'
                            ? mstats.binary_fault_f1
                            : null;
                      const barPct = acc !== null ? Math.min(100, Math.max(0, acc * 100)) : f1 !== null ? Math.min(100, Math.max(0, f1 * 100)) : 0;
                      return (
                        <tr key={mname} className="hover:bg-[#F8FAFC]">
                          <td className="px-4 py-2.5 font-mono font-semibold text-[#0F172A]">{mname}</td>
                          <td className="px-4 py-2.5 font-mono">{formatPercentMetric(acc, 1)}</td>
                          <td className="px-4 py-2.5 font-mono">{formatDecimalMetric(f1, 3)}</td>
                          <td className="w-40 px-4 py-2.5">
                            {acc !== null || f1 !== null ? (
                              <div className="h-2 w-full rounded-full bg-[#E2E8F0]">
                                <div className="h-2 rounded-full bg-[#1E3A5F]" style={{ width: `${barPct}%` }} />
                              </div>
                            ) : (
                              <span className="text-[#64748B]">—</span>
                            )}
                          </td>
                          <td className="px-4 py-2.5 text-[#64748B]">
                            {mstats.device
                              ? `${String(mstats.device)} · ${String(mstats.peak_vram_mb ?? 0)} MB VRAM`
                              : mstats.fit_wall_s !== undefined
                                ? `fit ${String(mstats.fit_wall_s)}s`
                                : 'baseline'}
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            ) : null}

            {shadowCandidates?.hist_gradient_boosting ? (
              <div className="rounded-[8px] border border-[#E2E8F0] bg-[#F8FAFC] p-3.5 text-[12.5px] text-[#334155]">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="font-semibold text-[#0F172A]">
                    {copy.shadowModel}: HistGradientBoosting (generalized_v2)
                  </span>
                  <StatusPill
                    label={shadowCandidates.hist_gradient_boosting.enabled ? 'Shadow Enabled' : 'Shadow Disabled'}
                    tone={shadowCandidates.hist_gradient_boosting.enabled ? 'info' : 'neutral'}
                  />
                </div>
                <p className="mt-1">
                  Primary ranker remains <span className="font-mono">L2LogisticRegression</span>. Controlled via{' '}
                  <span className="font-mono">AIOPS_HGB_SHADOW_ENABLED</span>.
                </p>
              </div>
            ) : null}

            {phaseBBench?.external_rcaeval_native_28d &&
            phaseBBench.external_rcaeval_native_28d.status === 'EVALUATED_NATIVE_28D' ? (
              <div className="rounded-[8px] border border-[#E2E8F0] bg-white p-3.5 text-[12.5px] text-[#334155]">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="font-semibold text-[#0F172A]">
                    External RCAEval Portability Check (Native 28-d Case-Disjoint)
                  </span>
                  <StatusPill label="Safe schema boundary" tone="healthy" />
                </div>
                <p className="mt-1 text-[#64748B]">
                  {String(phaseBBench.external_rcaeval_native_28d.license_and_schema_boundary ?? '')}
                </p>
                <div className="mt-2 grid grid-cols-1 gap-2 sm:grid-cols-2">
                  {Object.entries(
                    (phaseBBench.external_rcaeval_native_28d.models ?? {}) as Record<string, Record<string, unknown>>,
                  ).map(([mname, mstats]) => (
                    <div key={mname} className="rounded-[6px] border border-[#E2E8F0] bg-[#F8FAFC] px-3 py-2 font-mono text-[11.5px]">
                      <div className="font-semibold text-[#0F172A]">{mname}</div>
                      <div>
                        test_macro_f1={formatDecimalMetric(typeof mstats.test_macro_f1 === 'number' ? mstats.test_macro_f1 : null, 3)} ·
                        test_acc={formatPercentMetric(typeof mstats.test_accuracy === 'number' ? mstats.test_accuracy : null, 1)}
                      </div>
                    </div>
                  ))}
                </div>
              </div>
            ) : null}

            <TechnicalDetails label="Technical Details (raw evaluation & capability metadata)">
              <pre className="overflow-x-auto rounded bg-white p-2.5 font-mono text-[11.5px] text-[#334155]">
                {JSON.stringify({ trial_set: trialSet, report, w7_dataset: w7Dataset ?? null }, null, 2)}
              </pre>
            </TechnicalDetails>
          </div>
        </Card>
      ) : null}
    </div>
  );
};
