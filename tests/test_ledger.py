"""Offline unit tests for event-backed JSONL StateLedger and Council normalizer."""

from __future__ import annotations

from pathlib import Path

import pytest

from spec_guard.ledger import StateLedger, normalize_council_finding
from spec_guard.models import Disposition, FindingStatus, Severity


def test_normalize_council_strict_five_fields() -> None:
    raw = {
        "id": "F-001",
        "severity": "high",
        "path": "specs/01.md",
        "evidence": "Redis key omits tenant_id",
        "fix": "Namespace Redis keys by tenant_id",
    }
    norm = normalize_council_finding(raw, category="security")
    assert norm.issue_id == "F-001"
    assert norm.severity is Severity.HIGH
    assert norm.category == "security"
    assert norm.status is FindingStatus.OPEN
    assert "Namespace Redis keys" in norm.claim


def test_normalize_rejects_extra_council_fields() -> None:
    bad = {
        "id": "F-002",
        "severity": "high",
        "path": "specs/01.md",
        "evidence": "ev",
        "fix": "fix",
        "category": "not-allowed-by-council",
    }
    with pytest.raises(ValueError, match="schema mismatch"):
        normalize_council_finding(bad)


def test_append_only_transitions_reopen_and_stateless_feedback(tmp_path: Path) -> None:
    ledger = StateLedger(tmp_path / "state.jsonl")
    ledger.ingest_council_findings(
        [
            {
                "id": "SEC-1",
                "severity": "high",
                "path": "specs/01.md",
                "evidence": "Cache key lacks tenant_id",
                "fix": "Prefix key with tenant_id",
            }
        ],
        round_num=1,
        spec_hash="abc123",
        provider="codex",
        model="gpt-5",
        category="security",
    )
    ledger.record_transition(
        issue_id="SEC-1",
        new_status=FindingStatus.RESOLVED,
        disposition=Disposition.RESOLVED,
        round_num=1,
        spec_hash="def456",
        verification_ref="pytest:test_tenant_cache",
        note="Verified tenant prefix in spec rev2",
    )

    events = ledger.load_events()
    assert len(events) == 2
    assert [e.seq for e in events] == [1, 2]
    assert ledger.current_state()["SEC-1"].finding.status is FindingStatus.RESOLVED

    feedback = ledger.build_stateless_feedback(
        current_spec_hash="def456",
        blind_pass_summary="Blind check noted webhook auth gap.",
        snapshot_files=("specs/01.md",),
    )
    assert "Current Spec SHA-256: def456" in feedback
    assert "Snapshot File Manifest (1 file(s)):" in feedback
    assert "- specs/01.md" in feedback
    assert "Spec-only snapshot" in feedback
    assert "Stateless Finding-ID Continuity Rules:" in feedback
    assert "SEC-1 -> resolved" in feedback
    assert "pytest:test_tenant_cache" in feedback
    assert "Blind check noted webhook auth gap." in feedback

    # Re-reporting a previously resolved finding marks it REOPENED automatically.
    reopened = ledger.ingest_council_findings(
        [
            {
                "id": "SEC-1",
                "severity": "high",
                "path": "specs/01.md",
                "evidence": "Tenant prefix missing on secondary endpoint",
                "fix": "Prefix secondary cache key too",
            }
        ],
        round_num=2,
        spec_hash="def456",
        provider="gemini",
        model="gemini-4-neon-high",
    )
    assert len(reopened) == 1
    assert reopened[0].finding.status is FindingStatus.REOPENED
    assert reopened[0].disposition is Disposition.REOPENED
    assert ledger.current_state()["SEC-1"].finding.status is FindingStatus.REOPENED


def test_recover_truncated_trailing_line(tmp_path: Path) -> None:
    ledger_file = tmp_path / "state.jsonl"
    ledger = StateLedger(ledger_file)
    ledger.ingest_council_findings(
        [
            {
                "id": "ARC-1",
                "severity": "medium",
                "path": "specs/02.md",
                "evidence": "Missing lock",
                "fix": "Use SELECT FOR UPDATE",
            }
        ],
        round_num=1,
        spec_hash="hash1",
        provider="claude",
        model="claude-sonnet",
    )
    # Simulate crash mid-write on final line
    with ledger_file.open("a", encoding="utf-8") as handle:
        handle.write('{"schema_version":"1.0","seq":2,"event_id":"partial')

    recovered = ledger.load_events(recover_truncated_tail=True)
    assert len(recovered) == 1
    assert recovered[0].finding.issue_id == "ARC-1"
