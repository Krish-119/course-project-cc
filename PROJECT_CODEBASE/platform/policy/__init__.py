"""Deterministic Remediation Policy Engine & Pool Connection Budget Gate.

Implements BR-13 through BR-18, BR-20, and docs/13 §13.1–§13.2.
Zero LLM execution power, zero shell access, strictly typed proposals only.
"""

from .models import (
    ActionProposal,
    ActionState,
    ActionType,
    DiagnosisInput,
    KnownGoodRevision,
    MechanismId,
    PolicyEvaluationResult,
    PolicyMode,
    PolicyRecord,
    PoolBudgetEvaluation,
    PoolClientBudget,
    PoolProfileSpec,
    TargetState,
)
from .planner import compute_action_digest, evaluate_remediation
from .pool_budget import evaluate_pool_budget

__all__ = [
    "ActionProposal",
    "ActionState",
    "ActionType",
    "DiagnosisInput",
    "KnownGoodRevision",
    "MechanismId",
    "PolicyEvaluationResult",
    "PolicyMode",
    "PolicyRecord",
    "PoolBudgetEvaluation",
    "PoolClientBudget",
    "PoolProfileSpec",
    "TargetState",
    "compute_action_digest",
    "evaluate_pool_budget",
    "evaluate_remediation",
]
