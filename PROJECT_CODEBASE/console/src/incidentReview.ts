export function assistantState(result?: {agent_status: string; citations_valid: boolean; operator_summary?: string | null} | null) {
  if (!result) return 'No Ollama response recorded';
  switch (result.agent_status) {
    case 'DISABLED': return 'Ollama was disabled';
    case 'TIMEOUT_FALLBACK': return 'Ollama timed out';
    case 'COMPLETED':
      return result.citations_valid && result.operator_summary?.trim() ? 'Model ran' : 'No validated explanation';
    default: return 'Ollama unavailable';
  }
}

export function reviewBlocker(admin: boolean, diagnosed: boolean, cutoff: number, lastImpact: number, expires: number, now: number) {
  if (!admin) return 'Only an administrator can approve this change.';
  if (!diagnosed) return 'Request a proposal for the latest diagnosis.';
  if (!Number.isFinite(cutoff) || cutoff > now || now - cutoff > 120_000 || !Number.isFinite(lastImpact) || cutoff < lastImpact)
    return 'Evidence is stale or missing. Refresh the diagnosis and review the new proposal.';
  if (!(expires > now)) return 'The approval request expired or has no valid expiry.';
  return null;
}
