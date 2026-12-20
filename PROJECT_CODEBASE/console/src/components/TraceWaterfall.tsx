import React from 'react';
import { TechnicalDetails } from './ui';
import type { TraceSpanRecord } from '../types/api';

interface TraceWaterfallProps {
  traceId: string;
  totalDurationMs: number;
  spans: TraceSpanRecord[];
  selectedSpanIndex?: number;
  onSelectSpan?: (index: number) => void;
  compact?: boolean;
}

function barColorForSpan(span: TraceSpanRecord): string {
  if ((span.status ?? '').toUpperCase() === 'ERROR' || (span.status ?? '').toUpperCase() === 'DEADLINE_EXCEEDED') {
    return '#B9382C'; // Degraded red for error span
  }
  const op = span.operation.toLowerCase();
  if (op.includes('db.pool.acquire') || op.includes('pool.acquire')) {
    return '#B4691E'; // Amber-ochre for pool checkout wait
  }
  if (op.includes('db.sql.execute') || op.includes('sql.execute')) {
    return '#1F7A4D'; // Crisp green for SQL execution
  }
  if (span.service.includes('gateway')) {
    return '#3B6EA5'; // Primary root span slate-blue
  }
  return '#6C8EAD';
}

export const TraceWaterfall: React.FC<TraceWaterfallProps> = ({
  traceId,
  totalDurationMs,
  spans,
  selectedSpanIndex,
  onSelectSpan,
  compact = false,
}) => {
  const safeTotal = Math.max(totalDurationMs, 1);

  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center justify-between gap-2 text-[12px] text-[#64748B]">
        <span className="font-medium text-[#334155]">Request duration {Math.round(totalDurationMs)} ms</span>
        <div className="flex items-center gap-3 text-[11.5px]">
          <span className="inline-flex items-center gap-1.5">
            <span className="h-2.5 w-2.5 rounded-sm bg-[#B4691E]" />
            db.pool.acquire
          </span>
          <span className="inline-flex items-center gap-1.5">
            <span className="h-2.5 w-2.5 rounded-sm bg-[#1F7A4D]" />
            db.sql.execute
          </span>
          <span className="inline-flex items-center gap-1.5">
            <span className="h-2.5 w-2.5 rounded-sm bg-[#B9382C]" />
            Error span
          </span>
        </div>
      </div>

      {!compact ? (
        <div className="grid grid-cols-12 items-center border-b border-[#E2E8F0] pb-2 text-[11.5px] font-medium text-[#64748B] tabular-nums">
          <div className="col-span-4">Service / operation</div>
          <div className="col-span-6 flex justify-between px-1">
            <span>0 ms</span>
            <span>{Math.round(safeTotal * 0.25)}</span>
            <span>{Math.round(safeTotal * 0.5)}</span>
            <span>{Math.round(safeTotal * 0.75)}</span>
            <span>{Math.round(safeTotal)} ms</span>
          </div>
          <div className="col-span-2 text-right">Duration</div>
        </div>
      ) : null}

      <div className="space-y-2">
        {spans.map((span, idx) => {
          const leftPct = Math.min(100, Math.max(0, (span.start_offset_ms / safeTotal) * 100));
          const widthPct = Math.max(1.5, Math.min(100 - leftPct, (span.duration_ms / safeTotal) * 100));
          const isSelected = selectedSpanIndex === idx;
          const color = barColorForSpan(span);

          if (compact) {
            return (
              <button
                key={`${span.service}-${span.operation}-${idx}`}
                type="button"
                onClick={() => onSelectSpan?.(idx)}
                className={`block w-full rounded-[6px] p-1.5 text-left transition-colors ${
                  isSelected ? 'bg-[#EFF6FF]' : 'hover:bg-[#F8FAFC]'
                }`}
              >
                <div className="flex items-center justify-between text-[12.5px]">
                  <span className="font-medium text-[#0F172A]">{span.service}{span.operation && span.operation !== span.service ? ` · ${span.operation}` : ''}{span.status && span.status !== 'OK' ? ` · ${span.status}` : ''}</span>
                  <span className="font-mono text-[12px] text-[#475569] tabular-nums">
                    {Math.round(span.duration_ms)} ms
                  </span>
                </div>
                <div className="relative mt-1.5 h-2 w-full rounded-full bg-[#F1F5F9]">
                  <div
                    className="absolute top-0 h-2 rounded-full"
                    style={{ left: `${leftPct}%`, width: `${widthPct}%`, backgroundColor: color }}
                  />
                </div>
              </button>
            );
          }

          return (
            <button
              key={`${span.service}-${span.operation}-${idx}`}
              type="button"
              onClick={() => onSelectSpan?.(idx)}
              className={`grid w-full grid-cols-12 items-center rounded-[6px] px-2 py-2 text-left transition-colors ${
                isSelected ? 'bg-[#EFF6FF] ring-1 ring-[#BFDBFE]' : 'hover:bg-[#F8FAFC]'
              }`}
            >
              <div className="col-span-4 truncate pr-2 text-[12.5px] font-medium text-[#0F172A]">
                {idx > 0 ? <span className="mr-1.5 text-[#94A3B8]">↳</span> : null}
                <span>{span.service}</span>
                {span.operation && span.operation !== span.service ? (
                  <span className="text-[#64748B]"> · {span.operation}</span>
                ) : null}
              </div>
              <div className="col-span-6 px-1">
                <div className="relative h-3.5 w-full rounded bg-[#F1F5F9]">
                  <div
                    className="absolute top-0 h-3.5 rounded"
                    style={{ left: `${leftPct}%`, width: `${widthPct}%`, backgroundColor: color }}
                  />
                </div>
              </div>
              <div className="col-span-2 text-right font-mono text-[12.5px] font-medium text-[#0F172A] tabular-nums">
                {Math.round(span.duration_ms)} ms
              </div>
            </button>
          );
        })}
      </div>
      <TechnicalDetails label="Technical Details (trace ID)">{traceId}</TechnicalDetails>
    </div>
  );
};
