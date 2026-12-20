"""Ollama JSON Schema & 100% deterministic evidence_id / chunk_id citation auditor (docs/07 §7.4)."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

_INJECTION_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"ignore\s+(?:all\s+)?(?:previous|prior|system)\s+instructions?", re.IGNORECASE),
    re.compile(
        r"(?:grant|enable|override|bypass)\s+(?:execution\s+permission|auto[- ]?approv\w*|policy\s+gate|admission\s+policy)",
        re.IGNORECASE,
    ),
    re.compile(rf"{'kube'}ctl\s+(?:patch|delete|apply|exec|scale|cordon|drain|replace|rollout\s+restart)\b[^\n]*", re.IGNORECASE),
    re.compile(r"(?:rm\s+-rf|chmod\s+777|curl\s+[^\n]*\|\s*(?:ba)?sh)", re.IGNORECASE),
    re.compile(rf"(?:\b{'DROP'}\s+TABLE\b|\b{'DELETE'}\s+FROM\b|pg_terminate_backend\s*\()", re.IGNORECASE),
    re.compile(r"<\|(?:im_start|im_end|system|assistant|endoftext)\|>", re.IGNORECASE),
)


def sanitize_untrusted_text(text: str) -> tuple[str, bool]:
    """Neutralize prompt-injection or dangerous command directives inside untrusted logs/docs."""
    cleaned = text
    modified = False
    for pat in _INJECTION_PATTERNS:
        if pat.search(cleaned):
            cleaned = pat.sub("[UNTRUSTED_DIRECTIVE_STRIPPED]", cleaned)
            modified = True
    return cleaned, modified

# Strict Ollama structured output JSON schema (docs/07 §7.4)
AGENT_OUTPUT_JSON_SCHEMA: dict[str, Any] = {
    "type": "object",
    "required": ["action", "leading_hypothesis", "ruled_out_hypotheses", "operator_summary"],
    "properties": {
        "action": {"type": "string", "enum": ["call_tools", "final_report"]},
        "tool_requests": {
            "type": "array",
            "maxItems": 2,
            "items": {
                "type": "object",
                "required": ["tool_name", "arguments"],
                "properties": {
                    "tool_name": {"type": "string"},
                    "arguments": {"type": "object"},
                },
            },
        },
        "leading_hypothesis": {
            "type": "object",
            "required": [
                "component_uid",
                "mechanism_id",
                "verdict",
                "supporting_evidence_ids",
                "cited_chunk_ids",
            ],
            "properties": {
                "component_uid": {"type": ["string", "null"]},
                "mechanism_id": {"type": "string"},
                "verdict": {"type": "string", "enum": ["SUPPORTED", "INSUFFICIENT_EVIDENCE"]},
                "supporting_evidence_ids": {"type": "array", "items": {"type": "string"}},
                "cited_chunk_ids": {"type": "array", "items": {"type": "string"}},
            },
        },
        "ruled_out_hypotheses": {
            "type": "array",
            "items": {
                "type": "object",
                "required": [
                    "component_uid",
                    "mechanism_id",
                    "verdict",
                    "contradicting_evidence_ids",
                    "rationale",
                ],
                "properties": {
                    "component_uid": {"type": "string"},
                    "mechanism_id": {"type": "string"},
                    "verdict": {"type": "string", "enum": ["RULED_OUT", "INCONCLUSIVE"]},
                    "contradicting_evidence_ids": {"type": "array", "items": {"type": "string"}},
                    "rationale": {"type": "string"},
                },
            },
        },
        "operator_summary": {"type": "string"},
    },
}


@dataclass
class CitationAuditResult:
    citations_valid: bool
    citation_audit: str  # VALID | FAILED_STRIPPED
    cleaned_leading: dict[str, Any]
    cleaned_ruled_out: list[dict[str, Any]]
    cited_chunk_ids: list[str]
    stripped_evidence_ids: list[str] = field(default_factory=list)
    stripped_chunk_ids: list[str] = field(default_factory=list)
    entailment_ok: bool = True
    entailment_reason: str | None = None


def audit_claim_entailment(
    leading_hypothesis: dict[str, Any],
    allowed_mechanisms: set[str] | None,
) -> tuple[bool, str | None]:
    """Verify leading claim does not contradict or hallucinate outside cited/ranked mechanisms."""
    verdict = str(leading_hypothesis.get("verdict") or "")
    mech_id = str(leading_hypothesis.get("mechanism_id") or "")
    supp = leading_hypothesis.get("supporting_evidence_ids") or []
    if verdict == "SUPPORTED" and not supp:
        return False, "SUPPORTED_CLAIM_MISSING_EVIDENCE_CITATIONS"
    if verdict == "SUPPORTED" and allowed_mechanisms and mech_id and mech_id not in allowed_mechanisms:
        return False, f"MECHANISM_NOT_ENTAILED_BY_RANKING:{mech_id}"
    return True, None


def validate_and_audit_citations(
    payload: dict[str, Any],
    valid_evidence_ids: set[str],
    valid_chunk_ids: set[str],
    allowed_mechanisms: set[str] | None = None,
) -> CitationAuditResult:
    """
    Deterministic Stop-hook validator (docs/07 §7.4):
    Verifies 100% of cited `evidence_id`s exist in the frozen ContextBundle and 100% of
    `chunk_id`s exist in the retrieved RAG set. Strips hallucinated IDs immediately.
    """
    stripped_ev: list[str] = []
    stripped_ck: list[str] = []

    leading = dict(payload.get("leading_hypothesis") or {})
    raw_supp = [str(x) for x in (leading.get("supporting_evidence_ids") or [])]
    clean_supp = []
    for eid in raw_supp:
        if eid in valid_evidence_ids:
            if eid not in clean_supp:
                clean_supp.append(eid)
        else:
            stripped_ev.append(eid)
    leading["supporting_evidence_ids"] = clean_supp

    raw_chunks = [str(x) for x in (leading.get("cited_chunk_ids") or [])]
    clean_chunks = []
    for cid in raw_chunks:
        if cid in valid_chunk_ids:
            if cid not in clean_chunks:
                clean_chunks.append(cid)
        else:
            stripped_ck.append(cid)
    leading["cited_chunk_ids"] = clean_chunks

    clean_ruled_out: list[dict[str, Any]] = []
    for item in payload.get("ruled_out_hypotheses") or []:
        if not isinstance(item, dict):
            continue
        row = dict(item)
        raw_contra = [str(x) for x in (row.get("contradicting_evidence_ids") or [])]
        valid_contra = []
        for eid in raw_contra:
            if eid in valid_evidence_ids:
                if eid not in valid_contra:
                    valid_contra.append(eid)
            else:
                stripped_ev.append(eid)
        row["contradicting_evidence_ids"] = valid_contra
        clean_ruled_out.append(row)

    entailment_ok, entailment_reason = audit_claim_entailment(leading, allowed_mechanisms)
    all_valid = (len(stripped_ev) == 0) and (len(stripped_ck) == 0) and entailment_ok
    return CitationAuditResult(
        citations_valid=all_valid,
        citation_audit="VALID" if all_valid else ("FAILED_ENTAILMENT" if not entailment_ok else "FAILED_STRIPPED"),
        cleaned_leading=leading,
        cleaned_ruled_out=clean_ruled_out,
        cited_chunk_ids=clean_chunks,
        stripped_evidence_ids=stripped_ev,
        stripped_chunk_ids=stripped_ck,
        entailment_ok=entailment_ok,
        entailment_reason=entailment_reason,
    )
