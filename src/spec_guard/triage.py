"""Executive Markdown triage report generator (DECISIONS_LOG.md)."""

from __future__ import annotations

from pathlib import Path

from spec_guard.ledger import StateLedger
from spec_guard.models import FindingStatus, LedgerEvent, Severity

_SEVERITY_ORDER: dict[Severity, int] = {
    Severity.CRITICAL: 0,
    Severity.HIGH: 1,
    Severity.MEDIUM: 2,
    Severity.LOW: 3,
    Severity.INFO: 4,
}


def render_decisions_log(ledger: StateLedger, *, spec_name: str, spec_hash: str) -> str:
    """Render an executive human-approval Markdown log from the append-only ledger."""
    events = ledger.load_events(recover_truncated_tail=True)
    current = ledger.current_state()

    sorted_current: list[LedgerEvent] = sorted(
        current.values(),
        key=lambda ev: (_SEVERITY_ORDER[ev.finding.severity], ev.finding.issue_id),
    )

    open_count = sum(
        1
        for ev in sorted_current
        if ev.finding.status in {FindingStatus.OPEN, FindingStatus.REOPENED}
    )
    resolved_count = sum(
        1 for ev in sorted_current if ev.finding.status is FindingStatus.RESOLVED
    )

    lines = [
        f"# Executive Triage & Decisions Log — `{spec_name}`",
        "",
        f"- **Current Spec SHA-256:** `{spec_hash}`",
        f"- **Total Findings:** {len(sorted_current)} "
        f"(Open/Reopened: {open_count}, Resolved: {resolved_count})",
        f"- **Total Ledger Events:** {len(events)}",
        "",
        "## Current Findings",
        "",
        "| Issue ID | Severity | Status | Disposition | Provider / Model | "
        "Verification Ref | Claim |",
        "| --- | --- | --- | --- | --- | --- | --- |",
    ]

    if not sorted_current:
        lines.append("| _None_ | - | - | - | - | - | No findings recorded yet. |")
    else:
        for ev in sorted_current:
            f = ev.finding
            ref = ev.verification_ref or "pending"
            claim = f.claim.replace("|", "\\|")
            lines.append(
                f"| `{f.issue_id}` | **{f.severity.value.upper()}** | `{f.status.value}` | "
                f"`{ev.disposition.value}` | `{ev.provider}/{ev.model}` | `{ref}` | {claim} |"
            )

    lines.extend(
        [
            "",
            "## Human Approval Checklist",
            "",
            "- [ ] All CRITICAL/HIGH findings have verified dispositions or fixes.",
            "- [ ] Canary privacy gate passed before any non-synthetic review.",
            "- [ ] Spec SHA-256 matches the approved snapshot artifact.",
            "",
        ]
    )
    return "\n".join(lines)


def write_decisions_log(
    ledger: StateLedger,
    output_path: Path,
    *,
    spec_name: str,
    spec_hash: str,
) -> Path:
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(
        render_decisions_log(ledger, spec_name=spec_name, spec_hash=spec_hash),
        encoding="utf-8",
    )
    return output_path
