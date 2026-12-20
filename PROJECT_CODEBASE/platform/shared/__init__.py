"""Shared contracts, security primitives, logging, and PostgreSQL helpers."""

from .config import Settings, get_settings
from .db import DatabasePool, normalize_asyncpg_dsn
from .logging import get_json_logger
from .models import (
    ActionProposalV1,
    AgentInvestigationModel,
    CandidateRankingModel,
    CausalChainModel,
    ContextBundleV1,
    DiagnosisV1,
    ErrorDetail,
    ErrorResponse,
    VerificationReceiptV1,
    canonical_json_bytes,
    compute_action_digest,
    compute_context_digest,
    sha256_hex,
)
from .security import (
    create_access_token,
    decode_access_token,
    hash_password,
    redact_dict,
    sign_hmac_sha256,
    verify_hmac_sha256,
    verify_password,
)

__all__ = [
    "ActionProposalV1",
    "AgentInvestigationModel",
    "CandidateRankingModel",
    "CausalChainModel",
    "ContextBundleV1",
    "DatabasePool",
    "DiagnosisV1",
    "ErrorDetail",
    "ErrorResponse",
    "Settings",
    "VerificationReceiptV1",
    "canonical_json_bytes",
    "compute_action_digest",
    "compute_context_digest",
    "create_access_token",
    "decode_access_token",
    "get_json_logger",
    "get_settings",
    "hash_password",
    "normalize_asyncpg_dsn",
    "redact_dict",
    "sha256_hex",
    "sign_hmac_sha256",
    "verify_hmac_sha256",
    "verify_password",
]
