"""Strict data models and enums for Spec-Guard."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from enum import StrEnum
from pathlib import Path
from typing import Any

SCHEMA_VERSION = "1.0"
PINNED_COUNCIL_COMMIT = "e254e9cb8c26b9974e1a835d37f5a91e75939c36"
COUNCIL_REQUIRED_FIELDS = frozenset({"id", "severity", "path", "evidence", "fix"})


class Severity(StrEnum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class Verdict(StrEnum):
    APPROVED = "APPROVED"
    REVISE = "REVISE"
    BLOCKED = "BLOCKED"


class FindingStatus(StrEnum):
    OPEN = "open"
    ACCEPTED = "accepted"
    REJECTED = "rejected"
    RESOLVED = "resolved"
    REOPENED = "reopened"


class Disposition(StrEnum):
    PENDING = "pending"
    ACCEPTED = "accepted"
    REJECTED = "rejected"
    DEFERRED = "deferred"
    RESOLVED = "resolved"
    REOPENED = "reopened"


class Tier(StrEnum):
    T1 = "T1"  # Single agent, 0 external reviewer calls
    T2 = "T2"  # Single external review round (max 1 call)
    T3 = "T3"  # Blind risk pass + up to 2 stateless review rounds (max 3; 4 w/ tie-break)


class VerificationLevel(StrEnum):
    DEPENDENCY_RESOLUTION = "dependency_resolution"
    ENVIRONMENT_COMPATIBILITY = "environment_compatibility"
    RUNTIME_VERIFICATION = "runtime_verification"


@dataclass(frozen=True, slots=True)
class TokenUsage:
    """Normalized provider token telemetry across Codex, Claude, and Antigravity."""

    input_tokens: int = 0
    output_tokens: int = 0
    cached_input_tokens: int = 0

    @property
    def total_tokens(self) -> int:
        return self.input_tokens + self.output_tokens

    def to_dict(self) -> dict[str, int]:
        return {
            "input_tokens": self.input_tokens,
            "output_tokens": self.output_tokens,
            "cached_input_tokens": self.cached_input_tokens,
            "total_tokens": self.total_tokens,
        }

    @classmethod
    def from_raw(cls, raw: dict[str, Any] | None) -> TokenUsage:
        if not isinstance(raw, dict):
            return cls()

        def _first_int(*keys: str) -> int:
            for key in keys:
                val = raw.get(key)
                if isinstance(val, bool):
                    continue
                if isinstance(val, int) and val >= 0:
                    return val
            return 0

        inp = _first_int("input_tokens", "prompt_tokens", "promptTokenCount", "input")
        out = _first_int(
            "output_tokens",
            "completion_tokens",
            "candidates_tokens",
            "candidatesTokenCount",
            "output",
        )
        cached = _first_int(
            "cached_input_tokens",
            "cache_read_input_tokens",
            "cachedContentTokenCount",
        )
        return cls(input_tokens=inp, output_tokens=out, cached_input_tokens=cached)


@dataclass(frozen=True, slots=True)
class CouncilFinding:
    """Exact 5-field finding schema accepted/emitted by Council's strict validator."""

    id: str
    severity: str
    path: str
    evidence: str
    fix: str

    @classmethod
    def from_raw(cls, payload: dict[str, Any]) -> CouncilFinding:
        keys = set(payload.keys())
        if keys != COUNCIL_REQUIRED_FIELDS:
            extra = sorted(keys - COUNCIL_REQUIRED_FIELDS)
            missing = sorted(COUNCIL_REQUIRED_FIELDS - keys)
            raise ValueError(
                f"Council finding schema mismatch (missing={missing}, extra={extra})."
            )
        return cls(
            id=str(payload["id"]).strip(),
            severity=str(payload["severity"]).strip().lower(),
            path=str(payload["path"]).strip(),
            evidence=str(payload["evidence"]).strip(),
            fix=str(payload["fix"]).strip(),
        )


@dataclass(frozen=True, slots=True)
class CouncilReviewOutcome:
    """Parsed outcome from a single stateless `runner.py review` run."""

    status: str
    verdict: Verdict | None
    summary: str
    findings: tuple[CouncilFinding, ...]
    coverage: tuple[str, ...]
    limitations: tuple[str, ...]
    provider: str
    model: str
    usage: TokenUsage
    elapsed_seconds: float
    session_id: str | None
    artifacts_dir: Path | None
    result_path: Path | None
    exit_code: int
    error: str | None = None
    rate_limit_failure: bool = False


@dataclass(frozen=True, slots=True)
class CouncilAskOutcome:
    """Parsed outcome from a single standalone `ask.py` run (e.g. Blind Risk Pass)."""

    ok: bool
    seat: str
    answer_text: str
    answer_path: Path | None
    model: str
    usage: TokenUsage
    elapsed_seconds: float
    verdict: str | None
    run_dir: Path | None
    exit_code: int
    error: str | None = None
    rate_limit_failure: bool = False


@dataclass(frozen=True, slots=True)
class NormalizedFinding:
    """Compact 6-field finding projection maintained by Spec-Guard."""

    issue_id: str
    category: str
    severity: Severity
    claim: str
    evidence: str
    status: FindingStatus

    def to_dict(self) -> dict[str, str]:
        return {
            "issue_id": self.issue_id,
            "category": self.category,
            "severity": self.severity.value,
            "claim": self.claim,
            "evidence": self.evidence,
            "status": self.status.value,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> NormalizedFinding:
        return cls(
            issue_id=str(data["issue_id"]),
            category=str(data["category"]),
            severity=Severity(str(data["severity"]).lower()),
            claim=str(data["claim"]),
            evidence=str(data["evidence"]),
            status=FindingStatus(str(data["status"]).lower()),
        )


@dataclass(frozen=True, slots=True)
class LedgerEvent:
    """Append-only event record stored in state.jsonl."""

    schema_version: str
    seq: int
    event_id: str
    round: int
    spec_hash: str
    provider: str
    model: str
    timestamp: str
    disposition: Disposition
    verification_ref: str | None
    finding: NormalizedFinding
    note: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "seq": self.seq,
            "event_id": self.event_id,
            "round": self.round,
            "spec_hash": self.spec_hash,
            "provider": self.provider,
            "model": self.model,
            "timestamp": self.timestamp,
            "disposition": self.disposition.value,
            "verification_ref": self.verification_ref,
            "finding": self.finding.to_dict(),
            "note": self.note,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> LedgerEvent:
        return cls(
            schema_version=str(data.get("schema_version", SCHEMA_VERSION)),
            seq=int(data["seq"]),
            event_id=str(data["event_id"]),
            round=int(data["round"]),
            spec_hash=str(data["spec_hash"]),
            provider=str(data["provider"]),
            model=str(data["model"]),
            timestamp=str(data["timestamp"]),
            disposition=Disposition(str(data["disposition"]).lower()),
            verification_ref=(
                str(data["verification_ref"]) if data.get("verification_ref") is not None else None
            ),
            finding=NormalizedFinding.from_dict(dict(data["finding"])),
            note=str(data.get("note", "")),
        )


@dataclass(frozen=True, slots=True)
class TelemetryRecord:
    """Single external-call telemetry event written to telemetry.jsonl."""

    schema_version: str
    timestamp: str
    spec_name: str
    spec_hash: str
    tier: str
    round: int
    phase: str
    provider: str
    model: str
    input_tokens: int
    output_tokens: int
    cached_input_tokens: int
    total_tokens: int
    wall_clock_seconds: float
    rate_limit_failure: bool
    verdict: str | None
    findings_count: int
    high_severity_count: int
    exit_code: int
    artifacts_dir: str | None = None
    error: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> TelemetryRecord:
        return cls(
            schema_version=str(data.get("schema_version", SCHEMA_VERSION)),
            timestamp=str(data["timestamp"]),
            spec_name=str(data["spec_name"]),
            spec_hash=str(data["spec_hash"]),
            tier=str(data["tier"]),
            round=int(data["round"]),
            phase=str(data["phase"]),
            provider=str(data["provider"]),
            model=str(data["model"]),
            input_tokens=int(data["input_tokens"]),
            output_tokens=int(data["output_tokens"]),
            cached_input_tokens=int(data.get("cached_input_tokens", 0)),
            total_tokens=int(data["total_tokens"]),
            wall_clock_seconds=float(data["wall_clock_seconds"]),
            rate_limit_failure=bool(data["rate_limit_failure"]),
            verdict=str(data["verdict"]) if data.get("verdict") is not None else None,
            findings_count=int(data["findings_count"]),
            high_severity_count=int(data["high_severity_count"]),
            exit_code=int(data["exit_code"]),
            artifacts_dir=(
                str(data["artifacts_dir"]) if data.get("artifacts_dir") is not None else None
            ),
            error=str(data["error"]) if data.get("error") is not None else None,
        )


@dataclass(frozen=True, slots=True)
class BudgetConfig:
    """Hard per-task call and token guardrails."""

    tier: Tier = Tier.T2
    allow_tie_break: bool = False
    max_total_tokens: int = 250_000
    max_concurrent_reviews: int = 1
    google_ai_credit_overage: str = "Never"

    @property
    def max_external_calls(self) -> int:
        if self.tier is Tier.T1:
            return 0
        if self.tier is Tier.T2:
            return 1
        return 4 if self.allow_tie_break else 3


@dataclass(frozen=True, slots=True)
class VerificationResult:
    """Structured outcome from a single verification level."""

    level: VerificationLevel
    command: list[str]
    exit_code: int
    passed: bool
    stdout: str
    stderr: str
    duration_seconds: float
    sandbox_isolated: bool = True
    notes: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        payload = asdict(self)
        payload["level"] = self.level.value
        return payload
