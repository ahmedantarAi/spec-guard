"""Append-only event-backed JSONL ledger and Council 5-field normalizer."""

from __future__ import annotations

import json
import os
import tempfile
import uuid
from collections.abc import Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from spec_guard.models import (
    SCHEMA_VERSION,
    CouncilFinding,
    Disposition,
    FindingStatus,
    LedgerEvent,
    NormalizedFinding,
    Severity,
)


def _utc_now_iso() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds").replace("+00:00", "Z")


def normalize_council_finding(
    raw: dict[str, Any] | CouncilFinding,
    *,
    category: str = "architecture",
    status: FindingStatus = FindingStatus.OPEN,
) -> NormalizedFinding:
    """Convert Council's strict 5-field finding into Spec-Guard's 6-field projection."""
    finding = raw if isinstance(raw, CouncilFinding) else CouncilFinding.from_raw(raw)
    try:
        sev = Severity(finding.severity.lower())
    except ValueError:
        sev = Severity.MEDIUM
    claim = f"[{finding.path}] {finding.fix}" if finding.path else finding.fix
    return NormalizedFinding(
        issue_id=finding.id,
        category=category,
        severity=sev,
        claim=claim,
        evidence=finding.evidence,
        status=status,
    )


class StateLedger:
    """Append-only JSONL event log with sequence numbers and partial-line crash recovery."""

    def __init__(self, ledger_path: Path) -> None:
        self.ledger_path = ledger_path

    def load_events(self, *, recover_truncated_tail: bool = True) -> list[LedgerEvent]:
        if not self.ledger_path.exists():
            return []

        raw_lines = self.ledger_path.read_text(encoding="utf-8").splitlines()
        events: list[LedgerEvent] = []
        valid_lines: list[str] = []
        corrupted_tail = False

        for idx, line in enumerate(raw_lines):
            stripped = line.strip()
            if not stripped:
                continue
            try:
                data = json.loads(stripped)
                events.append(LedgerEvent.from_dict(data))
                valid_lines.append(stripped)
            except (json.JSONDecodeError, KeyError, ValueError) as exc:
                is_last = idx == len(raw_lines) - 1
                if is_last and recover_truncated_tail:
                    corrupted_tail = True
                    break
                raise ValueError(
                    f"Corrupted ledger record at line {idx + 1} in '{self.ledger_path}': {exc}"
                ) from exc

        if corrupted_tail:
            self._atomic_rewrite(valid_lines)

        return events

    def append_event(
        self,
        *,
        round_num: int,
        spec_hash: str,
        provider: str,
        model: str,
        finding: NormalizedFinding,
        disposition: Disposition = Disposition.PENDING,
        verification_ref: str | None = None,
        note: str = "",
    ) -> LedgerEvent:
        existing = self.load_events(recover_truncated_tail=True)
        next_seq = (existing[-1].seq + 1) if existing else 1
        event = LedgerEvent(
            schema_version=SCHEMA_VERSION,
            seq=next_seq,
            event_id=str(uuid.uuid4()),
            round=round_num,
            spec_hash=spec_hash,
            provider=provider,
            model=model,
            timestamp=_utc_now_iso(),
            disposition=disposition,
            verification_ref=verification_ref,
            finding=finding,
            note=note,
        )
        self.ledger_path.parent.mkdir(parents=True, exist_ok=True)
        lines = [
            json.dumps(e.to_dict(), ensure_ascii=False, separators=(",", ":")) for e in existing
        ]
        lines.append(json.dumps(event.to_dict(), ensure_ascii=False, separators=(",", ":")))
        self._atomic_rewrite(lines)
        return event

    def ingest_council_findings(
        self,
        raw_findings: Sequence[dict[str, Any] | CouncilFinding],
        *,
        round_num: int,
        spec_hash: str,
        provider: str,
        model: str,
        category: str = "architecture",
    ) -> list[LedgerEvent]:
        """Atomically append normalized Council findings, preserving finding-ID continuity."""
        if not raw_findings:
            return []

        existing = self.load_events(recover_truncated_tail=True)
        latest_by_id: dict[str, LedgerEvent] = {}
        for ev in existing:
            latest_by_id[ev.finding.issue_id] = ev

        next_seq = (existing[-1].seq + 1) if existing else 1
        created: list[LedgerEvent] = []
        now_ts = _utc_now_iso()

        for item in raw_findings:
            finding_obj = (
                item if isinstance(item, CouncilFinding) else CouncilFinding.from_raw(item)
            )
            prior = latest_by_id.get(finding_obj.id)
            if prior is not None and prior.finding.status in {
                FindingStatus.RESOLVED,
                FindingStatus.REJECTED,
            }:
                status = FindingStatus.REOPENED
                disposition = Disposition.REOPENED
                prior_status = prior.finding.status.value
                note = f"Re-reported in round {round_num} after prior status '{prior_status}'."
            else:
                status = FindingStatus.OPEN
                disposition = Disposition.PENDING
                note = ""

            normalized = normalize_council_finding(
                finding_obj,
                category=category,
                status=status,
            )
            event = LedgerEvent(
                schema_version=SCHEMA_VERSION,
                seq=next_seq,
                event_id=str(uuid.uuid4()),
                round=round_num,
                spec_hash=spec_hash,
                provider=provider,
                model=model,
                timestamp=now_ts,
                disposition=disposition,
                verification_ref=None,
                finding=normalized,
                note=note,
            )
            next_seq += 1
            created.append(event)
            latest_by_id[normalized.issue_id] = event

        lines = [
            json.dumps(e.to_dict(), ensure_ascii=False, separators=(",", ":"))
            for e in [*existing, *created]
        ]
        self._atomic_rewrite(lines)
        return created

    def record_transition(
        self,
        *,
        issue_id: str,
        new_status: FindingStatus,
        disposition: Disposition,
        round_num: int,
        spec_hash: str,
        provider: str = "human",
        model: str = "triage",
        verification_ref: str | None = None,
        note: str = "",
    ) -> LedgerEvent:
        latest = self.current_state().get(issue_id)
        if latest is None:
            raise KeyError(f"Cannot transition unknown issue_id '{issue_id}'.")
        updated_finding = NormalizedFinding(
            issue_id=latest.finding.issue_id,
            category=latest.finding.category,
            severity=latest.finding.severity,
            claim=latest.finding.claim,
            evidence=latest.finding.evidence,
            status=new_status,
        )
        return self.append_event(
            round_num=round_num,
            spec_hash=spec_hash,
            provider=provider,
            model=model,
            finding=updated_finding,
            disposition=disposition,
            verification_ref=verification_ref,
            note=note,
        )

    def current_state(self) -> dict[str, LedgerEvent]:
        """Return latest event per issue_id reconstructed from append-only history."""
        latest: dict[str, LedgerEvent] = {}
        for event in self.load_events(recover_truncated_tail=True):
            latest[event.finding.issue_id] = event
        return latest

    def build_stateless_feedback(
        self,
        *,
        current_spec_hash: str,
        blind_pass_summary: str | None = None,
        snapshot_files: Sequence[str] | None = None,
    ) -> str:
        """Build a self-contained --feedback brief with manifest and finding-ID continuity."""
        state = self.current_state()
        unresolved = [
            ev
            for ev in state.values()
            if ev.finding.status in {FindingStatus.OPEN, FindingStatus.REOPENED}
        ]
        decided = [
            ev
            for ev in state.values()
            if ev.finding.status
            in {FindingStatus.ACCEPTED, FindingStatus.REJECTED, FindingStatus.RESOLVED}
        ]

        lines = [
            f"Current Spec SHA-256: {current_spec_hash}",
            "",
        ]
        if snapshot_files is not None:
            sorted_files = sorted(snapshot_files)
            lines.append(f"Snapshot File Manifest ({len(sorted_files)} file(s)):")
            max_listed = 200
            for rel_path in sorted_files[:max_listed]:
                lines.append(f"- {rel_path}")
            if len(sorted_files) > max_listed:
                lines.append(f"- ... ({len(sorted_files) - max_listed} additional files omitted)")
            if len(sorted_files) <= 1:
                lines.append(
                    "- Scope Note: Spec-only snapshot — no additional source, schema, or test "
                    "files exist in this workspace. Do not probe missing files or return BLOCKED "
                    "solely because implementation code is absent."
                )
            lines.append("")

        lines.extend(
            [
                "Stateless Finding-ID Continuity Rules:",
                "- Reuse the exact existing issue_id (e.g. `SEC-1`) whenever confirming, "
                "updating, or reopening a finding listed below.",
                "- Do NOT relitigate accepted, rejected, or resolved findings unless you cite new "
                "concrete evidence in the current specification hash.",
                "- Mint a new unique finding id only for genuinely new defects not already "
                "tracked.",
                "",
                "Unresolved Findings:",
            ]
        )
        if not unresolved:
            lines.append("- None.")
        else:
            for ev in unresolved:
                f = ev.finding
                lines.append(
                    f"- [{f.severity.value.upper()}] {f.issue_id} ({f.status.value}, "
                    f"round {ev.round}, {ev.provider}/{ev.model}): {f.claim} | "
                    f"Evidence: {f.evidence}"
                )

        lines.extend(["", "Prior Decisions & Verified Evidence:"])
        if not decided:
            lines.append("- None.")
        else:
            for ev in decided:
                f = ev.finding
                ref = f" | Verification: {ev.verification_ref}" if ev.verification_ref else ""
                note = f" | Note: {ev.note}" if ev.note else ""
                lines.append(
                    f"- {f.issue_id} -> {ev.disposition.value} ({f.status.value}, "
                    f"round {ev.round}): {f.claim}{ref}{note}"
                )

        if blind_pass_summary and blind_pass_summary.strip():
            trimmed = blind_pass_summary.strip()
            if len(trimmed) > 4000:
                trimmed = trimmed[:4000] + "\n...[truncated]"
            lines.extend(
                [
                    "",
                    "Independent Blind Risk Pass Notes "
                    "(verify against the spec; do not trust blindly):",
                    trimmed,
                ]
            )

        return "\n".join(lines)

    def _atomic_rewrite(self, lines: list[str]) -> None:
        self.ledger_path.parent.mkdir(parents=True, exist_ok=True)
        content = ("\n".join(lines) + "\n") if lines else ""
        fd, tmp_name = tempfile.mkstemp(
            dir=str(self.ledger_path.parent), prefix=".state_", suffix=".tmp"
        )
        tmp_path = Path(tmp_name)
        try:
            with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as handle:
                handle.write(content)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(tmp_path, self.ledger_path)
        finally:
            if tmp_path.exists():
                tmp_path.unlink(missing_ok=True)
