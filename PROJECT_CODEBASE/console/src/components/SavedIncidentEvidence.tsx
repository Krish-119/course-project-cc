import { useState } from 'react';
import { formatIstTime, StatusPill, toneForStatus } from './ui';
import { readableIdentifier, statusLabel } from '../presentation';
import type { AnalysisDetail, ContextBundleSnapshot, IncidentRecord } from '../types/api';

interface SnapshotItem {
  evidence_id: string;
  signal_type?: string;
  modality?: string;
  entity_uid?: string;
  component_uid?: string;
  measure: string;
  value?: string | number | boolean | null;
  unit?: string;
  availability?: string;
  event_time_utc?: string;
  event_utc?: string;
}

export function SavedIncidentEvidence({ bundle, analysis, incident }: {
  bundle: ContextBundleSnapshot;
  analysis: AnalysisDetail;
  incident: IncidentRecord;
}) {
  const [showOriginal, setShowOriginal] = useState(false);
  const start = typeof bundle.window_start_utc === 'string' ? bundle.window_start_utc : undefined;
  const end = typeof bundle.window_end_utc === 'string' ? bundle.window_end_utc : undefined;
  const materialization = typeof bundle.materialization_status === 'string' ? bundle.materialization_status : undefined;
  const itemRecords = bundle.evidence_items ?? bundle.evidence;
  const observations: SnapshotItem[] = Array.isArray(itemRecords) ? itemRecords : [];
  const sourceHealth = bundle.source_health && typeof bundle.source_health === 'object' ? Object.entries(bundle.source_health) : [];
  const conflicts = bundle.evidence_conflicts ?? bundle.contradictions ?? analysis.contradictions;
  const conflictRows: Array<{ description?: string; explanation?: string }> = Array.isArray(conflicts) ? conflicts : [];
  const candidate = analysis.ranked_candidates[0];
  const support = new Set(candidate?.supporting_evidence_ids);
  const contradict = new Set(candidate?.contradicting_evidence_ids);

  return (
    <div className="space-y-4 p-5 text-[13px]">
      <dl className="grid gap-3 sm:grid-cols-2">
        <div><dt className="font-semibold">Incident first observed</dt><dd>{formatIstTime(incident.first_impact_utc)}</dd></div>
        <div><dt className="font-semibold">Analysis cutoff</dt><dd>{formatIstTime(bundle.analysis_cutoff_utc ?? analysis.analysis_cutoff_utc)}</dd></div>
        <div><dt className="font-semibold">Evidence collection window</dt><dd>{start && end ? `${formatIstTime(start)} to ${formatIstTime(end)}` : 'Window unavailable'}</dd></div>
        <div><dt className="font-semibold">Snapshot integrity and storage</dt><dd>{bundle.schema_version === 'evidence_snapshot_v2' ? 'Digest checked by the server' : 'Saved evidence retrieved'}{materialization ? ` · ${statusLabel(materialization)}` : ''}</dd></div>
      </dl>
      <section>
        <h3 className="mb-2 font-semibold">Available Evidence Sources</h3>
        {sourceHealth.length > 0 ? (
          <div className="flex flex-wrap gap-2">{sourceHealth.map(([source, state]) => (
            <StatusPill key={source} label={`${readableIdentifier(source)} · ${statusLabel(String(state))}`} tone={toneForStatus(String(state))} />
          ))}</div>
        ) : Array.isArray(bundle.coverage) && bundle.coverage.length > 0 ? (
          <ul className="grid gap-1 sm:grid-cols-2">{bundle.coverage.map((item, i) => (
            <li key={i}>{item.component_uid} · {readableIdentifier(item.modality)} · {statusLabel(item.status)}</li>
          ))}</ul>
        ) : <p className="text-[#64748B]">Source availability was unavailable in this snapshot.</p>}
      </section>
      <section>
        <h3 className="mb-2 font-semibold">Saved Observations</h3>
        {observations.length === 0 ? <p className="text-[#64748B]">This snapshot contains no individual evidence observations.</p> : (
          <div className="max-h-[28rem] overflow-auto rounded-[8px] border border-[#E2E8F0]" tabIndex={0} aria-label="Saved evidence observations">
            <table className="w-full text-left">
              <thead className="sticky top-0 bg-[#F8FAFC]"><tr><th scope="col" className="p-2">Source and time</th><th scope="col" className="p-2">Observation</th><th scope="col" className="p-2">Relation to leading cause</th></tr></thead>
              <tbody className="divide-y divide-[#F1F5F9]">{observations.map((item) => (
                <tr key={item.evidence_id}>
                  <td className="p-2">{readableIdentifier(item.signal_type ?? item.modality ?? 'Unknown')} <span className="block text-[#64748B]">{formatIstTime(item.event_time_utc ?? item.event_utc)}</span></td>
                  <td className="p-2"><span className="font-medium">{readableIdentifier(item.measure)}</span> <span>{item.value == null ? 'Value unavailable' : `${item.value}${item.unit ? ` ${item.unit}` : ''}`}</span><span className="block text-[#64748B]">{item.entity_uid ?? item.component_uid}{item.availability ? ` · ${statusLabel(item.availability)}` : ''}</span></td>
                  <td className="p-2">{[support.has(item.evidence_id) && 'Supports', contradict.has(item.evidence_id) && 'Contradicts'].filter(Boolean).join(' · ') || 'No link recorded'}</td>
                </tr>
              ))}</tbody>
            </table>
          </div>
        )}
      </section>
      <section>
        <h3 className="mb-2 font-semibold">Conflicting Evidence</h3>
        {conflictRows.length > 0 ? <ul className="list-disc space-y-1 pl-5">{conflictRows.map((item, i) => <li key={i}>{item.explanation ?? item.description ?? 'A conflict was recorded. See Technical Details.'}</li>)}</ul> : <p className="text-[#64748B]">No conflicts were recorded in the available evidence.</p>}
      </section>
      <details onToggle={(event) => setShowOriginal(event.currentTarget.open)} className="min-w-0 rounded-[8px] border border-[#E2E8F0] bg-[#F8FAFC] p-3 text-[12px] text-[#475569]">
        <summary className="cursor-pointer font-semibold text-[#334155]">Technical Details</summary>
        {showOriginal ? <div className="mt-2 min-w-0 break-words">
          <p>Incident ID {incident.incident_id}</p>
          <p>Analysis ID {analysis.analysis_id}</p>
          <p>SHA-256 {bundle.context_digest ?? analysis.context_digest}</p>
          <pre className="mt-2 max-h-[460px] overflow-auto text-[12px]">{JSON.stringify(bundle, null, 2)}</pre>
        </div> : null}
      </details>
    </div>
  );
}
