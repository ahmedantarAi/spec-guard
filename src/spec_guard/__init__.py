"""Spec-Guard: External privacy wall and stateless orchestrator over Council CLI."""

from spec_guard.controller import (
    DEFAULT_PROVIDER_MODELS,
    OrchestratorController,
    build_minimal_env,
    default_host_for,
    extract_blind_findings,
    resolve_council_scripts,
    resolve_provider_model,
    stage_council_home,
    stage_provider_auth,
    verify_pinned_council_commit,
)
from spec_guard.ledger import StateLedger
from spec_guard.models import (
    PINNED_COUNCIL_COMMIT,
    BudgetConfig,
    CouncilAskOutcome,
    CouncilFinding,
    CouncilReviewOutcome,
    Disposition,
    FindingStatus,
    LedgerEvent,
    NormalizedFinding,
    Severity,
    TelemetryRecord,
    Tier,
    TokenUsage,
    Verdict,
    VerificationLevel,
    VerificationResult,
)
from spec_guard.snapshot import SnapshotBuilder, SnapshotResult, SnapshotSecurityError
from spec_guard.telemetry import TelemetryLogger
from spec_guard.triage import render_decisions_log, write_decisions_log
from spec_guard.verifier import DeterministicVerifier

__all__ = [
    "DEFAULT_PROVIDER_MODELS",
    "PINNED_COUNCIL_COMMIT",
    "BudgetConfig",
    "CouncilAskOutcome",
    "CouncilFinding",
    "CouncilReviewOutcome",
    "DeterministicVerifier",
    "Disposition",
    "FindingStatus",
    "LedgerEvent",
    "NormalizedFinding",
    "OrchestratorController",
    "Severity",
    "SnapshotBuilder",
    "SnapshotResult",
    "SnapshotSecurityError",
    "StateLedger",
    "TelemetryLogger",
    "TelemetryRecord",
    "Tier",
    "TokenUsage",
    "Verdict",
    "VerificationLevel",
    "VerificationResult",
    "build_minimal_env",
    "default_host_for",
    "extract_blind_findings",
    "render_decisions_log",
    "resolve_council_scripts",
    "resolve_provider_model",
    "stage_council_home",
    "stage_provider_auth",
    "verify_pinned_council_commit",
    "write_decisions_log",
]
__version__ = "0.1.0"
