import React, { useCallback, useEffect, useMemo, useState } from 'react';
import { Link, useSearchParams } from 'react-router-dom';
import { Info, Plus, RefreshCw, X } from 'lucide-react';
import {
  Card,
  CardHeader,
  EmptyState,
  ErrorBanner,
  KpiCard,
  LoadingSkeleton,
  NoteBanner,
  PageHeader,
  ReadOnlyNotice,
  SafeMarkdown,
  SectionSubNav,
  StatusPill,
  TechnicalDetails,
  formatUtcTime,
  humanizeStatus,
  shortDigest,
  toneForStatus,
} from '../components/ui';
import { SETTINGS_SUBNAV } from '../components/ObservabilityFilterBar';
import { useAuth } from '../context/AuthContext';
import { mechanismLabel } from '../presentation';
import { api, ApiError } from '../services/api';
import type { KnowledgeDocumentRecord } from '../types/api';

function docPurposeText(docType: KnowledgeDocumentRecord['doc_type']): string {
  switch (docType) {
    case 'APPROVED_RUNBOOK':
      return 'Approved step-by-step diagnostic and recovery guide for operators.';
    case 'MECHANISM_CATALOGUE':
      return 'Reference guide describing failure signatures, causes, and lookalikes.';
    case 'INFRA_POLICY_DOC':
      return 'Infrastructure safety guardrail and Kubernetes boundary specification.';
    case 'VERIFIED_INCIDENT_SUMMARY':
      return 'Post-incident operational memory from a previously verified recovery (excluded during blind trials).';
    default:
      return 'Indexed operational reference document.';
  }
}

export const KnowledgeBasePage: React.FC = () => {
  const { canAdmin } = useAuth();
  const [searchParams, setSearchParams] = useSearchParams();
  const requestedDoc = searchParams.get('doc');
  const requestedChunk = searchParams.get('chunk');
  const [docs, setDocs] = useState<KnowledgeDocumentRecord[]>([]);
  const [selectedDocId, setSelectedDocId] = useState<string | null>(requestedDoc);
  const [docDetail, setDocDetail] = useState<KnowledgeDocumentRecord | null>(null);
  const [loadingDetail, setLoadingDetail] = useState(false);
  const [detailError, setDetailError] = useState<string | null>(null);
  const [typeFilter, setTypeFilter] = useState('ALL');
  const [statusFilter, setStatusFilter] = useState('ALL');
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<unknown>(null);

  // Admin ingest modal state
  const [modalOpen, setModalOpen] = useState(false);
  const [docId, setDocId] = useState('');
  const [docType, setDocType] = useState<KnowledgeDocumentRecord['doc_type']>('APPROVED_RUNBOOK');
  const [title, setTitle] = useState('');
  const [version, setVersion] = useState('1.0.0');
  const [mechanisms, setMechanisms] = useState('M1_CLIENT_POOL_EXHAUSTION');
  const [components, setComponents] = useState('reservation-service');
  const [markdown, setMarkdown] = useState('');
  const [submitting, setSubmitting] = useState(false);
  const [submitError, setSubmitError] = useState<string | null>(null);

  const loadDocs = useCallback(async (signal?: AbortSignal) => {
    setLoading(true);
    setError(null);
    try {
      const list = await api.getKnowledgeDocuments(signal);
      setDocs(list);
      setSelectedDocId((prev) => {
        if (requestedDoc && list.some((d) => d.doc_id === requestedDoc)) return requestedDoc;
        if (prev && list.some((d) => d.doc_id === prev)) return prev;
        return list[0]?.doc_id ?? null;
      });
    } catch (err) {
      if (!(err instanceof DOMException && err.name === 'AbortError')) {
        setError(err);
      }
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    if (requestedDoc && docs.some((d) => d.doc_id === requestedDoc)) {
      setTypeFilter('ALL');
      setStatusFilter('ALL');
      setSelectedDocId(requestedDoc);
    }
  }, [requestedDoc, docs]);

  useEffect(() => {
    const controller = new AbortController();
    void loadDocs(controller.signal);
    return () => controller.abort();
  }, [loadDocs]);

  const filtered = useMemo(() => {
    return docs.filter((d) => {
      if (typeFilter !== 'ALL' && d.doc_type !== typeFilter) return false;
      if (statusFilter !== 'ALL' && d.status !== statusFilter) return false;
      return true;
    });
  }, [docs, typeFilter, statusFilter]);

  const selected = useMemo(
    () => filtered.find((d) => d.doc_id === selectedDocId) ?? filtered[0] ?? null,
    [filtered, selectedDocId],
  );

  useEffect(() => {
    const targetDocId = selected?.doc_id ?? requestedDoc;
    if (!targetDocId) {
      setDocDetail(null);
      setDetailError(null);
      return;
    }
    const ctrl = new AbortController();
    setLoadingDetail(true);
    setDetailError(null);
    void api
      .getKnowledgeDocument(targetDocId, ctrl.signal)
      .then((detail) => {
        if (!ctrl.signal.aborted) {
          setDocDetail(detail);
        }
      })
      .catch((err) => {
        if (!ctrl.signal.aborted && !(err instanceof DOMException && err.name === 'AbortError')) {
          setDocDetail(null);
          setDetailError(err instanceof ApiError ? `${err.code}: ${err.message}` : 'Full runbook content unavailable.');
        }
      })
      .finally(() => {
        if (!ctrl.signal.aborted) setLoadingDetail(false);
      });
    return () => ctrl.abort();
  }, [requestedDoc, selected?.doc_id]);

  const activeDoc = docDetail && docDetail.doc_id === (selected?.doc_id ?? requestedDoc) ? docDetail : selected;
  const activeChunks = useMemo(() => {
    const raw = activeDoc?.knowledge_chunks ?? activeDoc?.chunks ?? [];
    return [...raw].sort((a, b) => a.chunk_index - b.chunk_index);
  }, [activeDoc]);

  useEffect(() => {
    if (!requestedChunk || activeChunks.length === 0) return;
    const el = document.getElementById(`chunk-${requestedChunk}`);
    el?.scrollIntoView({ behavior: 'smooth', block: 'center' });
  }, [activeChunks, requestedChunk]);

  const approvedRunbooks = docs.filter((d) => d.doc_type === 'APPROVED_RUNBOOK' && d.status === 'approved').length;
  const mechanismGuides = docs.filter((d) => d.doc_type === 'MECHANISM_CATALOGUE').length;
  const verifiedIncidents = docs.filter((d) => d.doc_type === 'VERIFIED_INCIDENT_SUMMARY').length;

  async function handleIngest(e: React.FormEvent) {
    e.preventDefault();
    setSubmitting(true);
    setSubmitError(null);
    try {
      await api.ingestKnowledgeDocument({
        doc_id: docId.trim(),
        doc_type: docType,
        title: title.trim(),
        version: version.trim() || '1.0.0',
        status: 'approved',
        trust_level: docType === 'VERIFIED_INCIDENT_SUMMARY' ? 'operational_memory' : 'authoritative',
        applicable_mechanisms: mechanisms
          .split(',')
          .map((s) => s.trim())
          .filter(Boolean),
        applicable_components: components
          .split(',')
          .map((s) => s.trim())
          .filter(Boolean),
        content_markdown: markdown,
      });
      setModalOpen(false);
      setDocId('');
      setTitle('');
      setMarkdown('');
      await loadDocs();
    } catch (err) {
      setSubmitError(err instanceof ApiError ? `${err.code}: ${err.message}` : 'Document ingestion failed.');
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <div className="space-y-5">
      <SectionSubNav items={SETTINGS_SUBNAV} label="Settings section navigation" />
      <PageHeader
        title="Runbook library"
        subtitle="Find approved troubleshooting guides, mechanism references, and policy documents."
        actions={
          <>
            <button
              type="button"
              onClick={() => void loadDocs()}
              className="inline-flex items-center gap-1.5 rounded-[8px] border border-[#CBD5E1] bg-white px-3 py-2 text-[13px] font-medium text-[#334155] hover:bg-[#F8FAFC]"
            >
              <RefreshCw className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`} aria-hidden="true" />
              Refresh
            </button>
            {canAdmin ? (
              <button
                type="button"
                onClick={() => setModalOpen(true)}
                className="inline-flex items-center gap-1.5 rounded-[8px] bg-[#1E3A5F] px-3.5 py-2 text-[13px] font-semibold text-white hover:bg-[#162C49]"
              >
                <Plus className="h-4 w-4" aria-hidden="true" />
                Ingest document
              </button>
            ) : (
              <ReadOnlyNotice requiredRole="ADMIN" />
            )}
          </>
        }
      />

      {error ? <ErrorBanner error={error} onRetry={() => void loadDocs()} /> : null}

      <NoteBanner>
        Show version, publication status, and applicability. Stored documents are distinct from runbooks cited on a specific incident.
      </NoteBanner>

      <div className="flex flex-wrap items-start justify-between gap-3 rounded-[10px] border border-[#DBEAFE] bg-[#F0F7FF] px-4 py-3 text-[13px] text-[#1E3A5F]">
        <div className="flex items-start gap-2.5">
          <Info className="mt-0.5 h-4 w-4 shrink-0" aria-hidden="true" />
          <div>
            <strong>Stored library vs. incident retrieval:</strong> This page lists all curated documents stored in{' '}
            <span className="font-mono">ops_db.knowledge_documents</span>. Which specific chunks were actually retrieved
            and cited during an investigation is shown per incident on the AI Investigation page.
          </div>
        </div>
        <Link to="/investigation" className="shrink-0 font-semibold text-[#1D4ED8] hover:underline">
          View retrieved incident citations →
        </Link>
      </div>

      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-4">
        <KpiCard
          label="Approved runbooks"
          value={error ? 'Unknown' : loading ? '—' : String(approvedRunbooks)}
          detail={error ? 'Operations API unreachable' : 'Authoritative recovery guides'}
          detailTone={error ? 'warning' : 'muted'}
        />
        <KpiCard
          label="Mechanism guides"
          value={error ? 'Unknown' : loading ? '—' : String(mechanismGuides)}
          detail={error ? 'Operations API unreachable' : 'Failure signature references'}
          detailTone={error ? 'warning' : 'muted'}
        />
        <KpiCard
          label="Verified incident summaries"
          value={error ? 'Unknown' : loading ? '—' : String(verifiedIncidents)}
          detail={error ? 'Operations API unreachable' : 'Excluded during blind trials (BR-23)'}
          detailTone={error ? 'warning' : 'muted'}
        />
        <KpiCard
          label="Stored library status"
          value={error ? 'Unknown' : loading ? '—' : docs.length > 0 ? 'Indexed' : 'Empty'}
          detail={error ? 'Operations API unreachable' : 'PostgreSQL FTS + pgvector HNSW'}
          detailTone={error ? 'warning' : 'muted'}
        />
      </div>

      <div className="flex flex-wrap items-center gap-2.5">
        <select
          aria-label="Filter by document type"
          value={typeFilter}
          onChange={(e) => setTypeFilter(e.target.value)}
          className="rounded-[8px] border border-[#CBD5E1] bg-white px-3 py-1.5 text-[13px] text-[#334155]"
        >
          <option value="ALL">Type: All</option>
          <option value="APPROVED_RUNBOOK">Approved runbook</option>
          <option value="MECHANISM_CATALOGUE">Mechanism guide</option>
          <option value="INFRA_POLICY_DOC">Infrastructure policy</option>
          <option value="VERIFIED_INCIDENT_SUMMARY">Verified incident summary</option>
        </select>

        <select
          aria-label="Filter by document status"
          value={statusFilter}
          onChange={(e) => setStatusFilter(e.target.value)}
          className="rounded-[8px] border border-[#CBD5E1] bg-white px-3 py-1.5 text-[13px] text-[#334155]"
        >
          <option value="ALL">Status: All</option>
          <option value="approved">Approved</option>
          <option value="draft">Draft</option>
          <option value="deprecated">Deprecated</option>
        </select>
      </div>

      <div className="grid grid-cols-1 gap-4 xl:grid-cols-12">
        <Card className="xl:col-span-8">
          <CardHeader
            title="Stored knowledge documents"
            subtitle="Select any document to read its purpose, covered failure mechanisms, and integrity details"
            right={
              <span className="text-[12px] text-[#64748B] tabular-nums">
                {error ? 'Unknown' : `${filtered.length} document(s)`}
              </span>
            }
          />
          {loading ? (
            <LoadingSkeleton rows={4} />
          ) : error ? (
            <EmptyState
              title="Knowledge registry unavailable"
              description="Operations API is unreachable; indexed documents cannot be inspected."
            />
          ) : filtered.length === 0 ? (
            <EmptyState
              title="No knowledge documents match this filter"
              description="Clear filters or ingest curated Markdown runbooks and mechanism guides (Admin role, FR-08)."
            />
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left text-[13px]">
                <thead>
                  <tr className="border-b border-[#E2E8F0] text-[12px] font-medium text-[#64748B]">
                    <th className="px-5 py-2.5">Title &amp; Purpose</th>
                    <th className="px-4 py-2.5">Category</th>
                    <th className="px-4 py-2.5">Version</th>
                    <th className="px-5 py-2.5 text-right">Status</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#F1F5F9]">
                  {filtered.map((d) => {
                    const isSelected = selected?.doc_id === d.doc_id;
                    return (
                      <tr
                        key={d.doc_id}
                        tabIndex={0}
                        aria-selected={isSelected}
                        onClick={() => {
                          setSelectedDocId(d.doc_id);
                          const next = new URLSearchParams(searchParams);
                          next.set('doc', d.doc_id);
                          next.delete('chunk');
                          setSearchParams(next, { replace: true });
                        }}
                        onKeyDown={(e) => {
                          if (e.key === 'Enter' || e.key === ' ') {
                            e.preventDefault();
                            setSelectedDocId(d.doc_id);
                            const next = new URLSearchParams(searchParams);
                            next.set('doc', d.doc_id);
                            next.delete('chunk');
                            setSearchParams(next, { replace: true });
                          }
                        }}
                        className={`cursor-pointer focus:outline-none focus:ring-2 focus:ring-inset focus:ring-[#1D4ED8] ${
                          isSelected ? 'bg-[#EFF6FF]/70' : 'hover:bg-[#F8FAFC]'
                        }`}
                      >
                        <td className="px-5 py-3">
                          <div className="font-semibold text-[#0F172A]">{d.title}</div>
                          <div className="mt-0.5 text-[12px] text-[#64748B]">
                            {d.summary || docPurposeText(d.doc_type)}
                          </div>
                        </td>
                        <td className="px-4 py-3 text-[12.5px] text-[#475569]">{humanizeStatus(d.doc_type)}</td>
                        <td className="px-4 py-3 font-mono text-[12.5px] text-[#334155]">v{d.version}</td>
                        <td className="px-5 py-3 text-right">
                          <StatusPill label={humanizeStatus(d.status)} tone={toneForStatus(d.status)} />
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
          <CardHeader title={activeDoc ? activeDoc.title : 'Document details'} subtitle="Full runbook sections & metadata" />
          {!activeDoc ? (
            <EmptyState title="No document selected" description="Select a document from the table to inspect it." />
          ) : (
            <div className="space-y-4 p-5">
              <div className="flex flex-wrap items-center gap-2">
                <StatusPill label={humanizeStatus(activeDoc.status)} tone={toneForStatus(activeDoc.status)} />
                <StatusPill
                  label={
                    activeDoc.trust_level === 'authoritative'
                      ? 'Authoritative reference'
                      : 'Verified operational memory'
                  }
                  tone={activeDoc.trust_level === 'authoritative' ? 'info' : 'neutral'}
                />
              </div>

              <p className="text-[13px] text-[#475569]">{activeDoc.summary || docPurposeText(activeDoc.doc_type)}</p>

              <dl className="divide-y divide-[#F1F5F9] text-[13px]">
                <div className="py-2.5">
                  <dt className="text-[12px] text-[#64748B]">Covered failure mechanisms</dt>
                  <dd className="mt-1.5 flex flex-wrap gap-1.5">
                    {activeDoc.applicable_mechanisms.length > 0 ? (
                      activeDoc.applicable_mechanisms.map((m) => (
                        <StatusPill key={m} label={`${mechanismLabel(m)} (${m})`} tone="info" />
                      ))
                    ) : (
                      <span className="text-[#64748B]">General / cross-mechanism</span>
                    )}
                  </dd>
                </div>
                <div className="py-2.5">
                  <dt className="text-[12px] text-[#64748B]">Applicable components</dt>
                  <dd className="mt-1 font-mono text-[12px] text-[#0F172A]">
                    {activeDoc.applicable_components.join(', ') || 'All registered services'}
                  </dd>
                </div>
                <div className="flex justify-between py-2.5">
                  <dt className="text-[#64748B]">Effective since</dt>
                  <dd className="font-mono text-[11.5px] text-[#475569]">{formatUtcTime(activeDoc.effective_utc)}</dd>
                </div>
              </dl>

              <section aria-label="Runbook sections" className="space-y-2.5">
                <div className="flex items-center justify-between">
                  <h3 className="text-[13px] font-semibold text-[#0F172A]">
                    Runbook content ({activeChunks.length} section{activeChunks.length === 1 ? '' : 's'})
                  </h3>
                  {requestedChunk ? (
                    <span className="font-mono text-[11px] text-[#1D4ED8]">Cited: {requestedChunk}</span>
                  ) : null}
                </div>
                {loadingDetail ? (
                  <LoadingSkeleton rows={3} />
                ) : activeChunks.length > 0 ? (
                  <div className="max-h-[460px] space-y-2.5 overflow-y-auto pr-1">
                    {activeChunks.map((chunk) => {
                      const isHighlighted = requestedChunk === chunk.chunk_id;
                      return (
                        <div
                          key={chunk.chunk_id}
                          id={`chunk-${chunk.chunk_id}`}
                          className={`rounded-[8px] border p-3.5 ${
                            isHighlighted
                              ? 'border-[#1D4ED8] bg-[#EFF6FF] ring-2 ring-[#93C5FD]'
                              : 'border-[#E2E8F0] bg-[#F8FAFC]'
                          }`}
                        >
                          <div className="flex flex-wrap items-center justify-between gap-1.5">
                            <p className="text-[13px] font-semibold text-[#0F172A]">{chunk.heading}</p>
                            <span className="font-mono text-[10.5px] text-[#64748B]">{chunk.chunk_id}</span>
                          </div>
                          <div className="mt-2">
                            <SafeMarkdown content={chunk.content} />
                          </div>
                        </div>
                      );
                    })}
                  </div>
                ) : activeDoc.content ? (
                  <div className="rounded-[8px] border border-[#E2E8F0] bg-[#F8FAFC] p-3.5">
                    <SafeMarkdown content={activeDoc.content} />
                  </div>
                ) : (
                  <p className="text-[12.5px] text-[#64748B]">
                    {detailError || 'No indexed sections returned for this document.'}
                  </p>
                )}
              </section>

              <div className="rounded-[8px] border border-[#DBEAFE] bg-[#F0F7FF] px-3.5 py-2.5 text-[12px] text-[#1E3A5F]">
                Retrieved documents explain causes and guardrails; they never directly authorize Kubernetes changes.
              </div>

              <TechnicalDetails label="Technical Details (document ID & SHA-256)">
                <div className="space-y-1 font-mono text-[11.5px]">
                  <div>doc_id: {activeDoc.doc_id}</div>
                  <div>version: {activeDoc.version}</div>
                  <div>content_sha256: {shortDigest(activeDoc.content_sha256, 32)}</div>
                </div>
              </TechnicalDetails>
            </div>
          )}
        </Card>
      </div>

      {/* Admin Document Ingest Modal */}
      {modalOpen ? (
        <div
          className="fixed inset-0 z-50 flex items-center justify-center bg-[#0F172A]/40 px-4"
          role="dialog"
          aria-modal="true"
          aria-label="Ingest knowledge document"
          onClick={() => setModalOpen(false)}
        >
          <div
            className="w-full max-w-lg rounded-[12px] border border-[#E2E8F0] bg-white p-6 shadow-xl"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="flex items-center justify-between">
              <h2 className="text-[16px] font-semibold text-[#0F172A]">Ingest curated knowledge document</h2>
              <button
                type="button"
                aria-label="Close modal"
                onClick={() => setModalOpen(false)}
                className="rounded p-1 text-[#64748B] hover:bg-[#F1F5F9]"
              >
                <X className="h-4 w-4" />
              </button>
            </div>
            <form onSubmit={(e) => void handleIngest(e)} className="mt-4 space-y-3">
              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label className="block text-[12.5px] font-medium text-[#334155]">Document ID</label>
                  <input
                    required
                    value={docId}
                    onChange={(e) => setDocId(e.target.value)}
                    placeholder="rb-m1-pool-restore"
                    className="mt-1 w-full rounded-[8px] border border-[#CBD5E1] px-3 py-2 font-mono text-[13px]"
                  />
                </div>
                <div>
                  <label className="block text-[12.5px] font-medium text-[#334155]">Type</label>
                  <select
                    value={docType}
                    onChange={(e) => setDocType(e.target.value as KnowledgeDocumentRecord['doc_type'])}
                    className="mt-1 w-full rounded-[8px] border border-[#CBD5E1] bg-white px-3 py-2 text-[13px]"
                  >
                    <option value="APPROVED_RUNBOOK">APPROVED_RUNBOOK</option>
                    <option value="MECHANISM_CATALOGUE">MECHANISM_CATALOGUE</option>
                    <option value="INFRA_POLICY_DOC">INFRA_POLICY_DOC</option>
                  </select>
                </div>
              </div>
              <div className="grid grid-cols-3 gap-3">
                <div className="col-span-2">
                  <label className="block text-[12.5px] font-medium text-[#334155]">Title</label>
                  <input
                    required
                    value={title}
                    onChange={(e) => setTitle(e.target.value)}
                    placeholder="Pool profile restoration"
                    className="mt-1 w-full rounded-[8px] border border-[#CBD5E1] px-3 py-2 text-[13px]"
                  />
                </div>
                <div>
                  <label className="block text-[12.5px] font-medium text-[#334155]">Version</label>
                  <input
                    required
                    value={version}
                    onChange={(e) => setVersion(e.target.value)}
                    className="mt-1 w-full rounded-[8px] border border-[#CBD5E1] px-3 py-2 font-mono text-[13px]"
                  />
                </div>
              </div>
              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label className="block text-[12.5px] font-medium text-[#334155]">Mechanisms (comma-separated)</label>
                  <input
                    value={mechanisms}
                    onChange={(e) => setMechanisms(e.target.value)}
                    className="mt-1 w-full rounded-[8px] border border-[#CBD5E1] px-3 py-2 font-mono text-[12.5px]"
                  />
                </div>
                <div>
                  <label className="block text-[12.5px] font-medium text-[#334155]">Components (comma-separated)</label>
                  <input
                    value={components}
                    onChange={(e) => setComponents(e.target.value)}
                    className="mt-1 w-full rounded-[8px] border border-[#CBD5E1] px-3 py-2 font-mono text-[12.5px]"
                  />
                </div>
              </div>
              <div>
                <label className="block text-[12.5px] font-medium text-[#334155]">Markdown content</label>
                <textarea
                  required
                  rows={5}
                  value={markdown}
                  onChange={(e) => setMarkdown(e.target.value)}
                  placeholder="# Guardrails&#10;Verify DB headroom and 0 blocked sessions before restoring pool profile."
                  className="mt-1 w-full rounded-[8px] border border-[#CBD5E1] px-3 py-2 font-mono text-[12.5px]"
                />
              </div>
              {submitError ? (
                <p role="alert" className="rounded-[8px] bg-[#FEF2F2] px-3 py-2 text-[12.5px] text-[#991B1B]">
                  {submitError}
                </p>
              ) : null}
              <div className="flex justify-end gap-2 pt-2">
                <button
                  type="button"
                  onClick={() => setModalOpen(false)}
                  className="rounded-[8px] border border-[#CBD5E1] px-3.5 py-2 text-[13px] font-medium text-[#334155]"
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  disabled={submitting}
                  className="rounded-[8px] bg-[#1E3A5F] px-3.5 py-2 text-[13px] font-semibold text-white hover:bg-[#162C49] disabled:opacity-50"
                >
                  {submitting ? 'Indexing…' : 'Ingest & embed'}
                </button>
              </div>
            </form>
          </div>
        </div>
      ) : null}
    </div>
  );
};
