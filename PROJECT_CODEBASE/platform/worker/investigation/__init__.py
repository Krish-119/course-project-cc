"""Layer 6 Optional Bounded Read-Only Local Ollama Investigation Agent (docs/07 §7.4)."""

from .agent import AgentInvestigationResult, BoundedInvestigationAgent
from .tools import ALLOWED_TOOL_NAMES, ReadOnlyToolRegistry
from .validator import AGENT_OUTPUT_JSON_SCHEMA, CitationAuditResult, validate_and_audit_citations

__all__ = [
    "AGENT_OUTPUT_JSON_SCHEMA",
    "ALLOWED_TOOL_NAMES",
    "AgentInvestigationResult",
    "BoundedInvestigationAgent",
    "CitationAuditResult",
    "ReadOnlyToolRegistry",
    "validate_and_audit_citations",
]
