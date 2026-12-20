"""Independent Recovery Verifier (docs/13 §13.5, BR-19, BR-21, FR-14)."""

from .hmac_signing import (
    SIGNATURE_HEADER,
    SIGNATURE_PREFIX,
    canonical_json_bytes,
    sign_receipt,
    verify_receipt_signature,
)
from .probes import (
    AppDbSeatIntegrityReader,
    AsyncpgObservedActionStore,
    BookingGatewayProbeRunner,
    HttpReceiptSubmitter,
    MechanismClearanceResult,
    ObservedAction,
    ProbeResult,
    PrometheusMechanismClearanceReader,
    SeatIntegrityResult,
)
from .service import (
    RecoveryVerifier,
    VerificationReceiptPayload,
    VerifierConfig,
    WindowSummary,
    compute_p95,
)

__all__ = [
    "AppDbSeatIntegrityReader",
    "AsyncpgObservedActionStore",
    "BookingGatewayProbeRunner",
    "HttpReceiptSubmitter",
    "MechanismClearanceResult",
    "ObservedAction",
    "ProbeResult",
    "PrometheusMechanismClearanceReader",
    "RecoveryVerifier",
    "SIGNATURE_HEADER",
    "SIGNATURE_PREFIX",
    "SeatIntegrityResult",
    "VerificationReceiptPayload",
    "VerifierConfig",
    "WindowSummary",
    "canonical_json_bytes",
    "compute_p95",
    "sign_receipt",
    "verify_receipt_signature",
]
