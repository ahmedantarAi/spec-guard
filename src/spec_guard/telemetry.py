"""Append-only telemetry logger for pilot scorecard metrics (telemetry.jsonl)."""

from __future__ import annotations

import json
import os
import tempfile
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from spec_guard.models import SCHEMA_VERSION, TelemetryRecord, TokenUsage


def _utc_now_iso() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds").replace("+00:00", "Z")


class TelemetryLogger:
    """Append-only JSONL telemetry log tracking token usage, calls, latency, and verdicts."""

    def __init__(self, telemetry_path: Path) -> None:
        self.telemetry_path = telemetry_path

    def load_records(self, *, recover_truncated_tail: bool = True) -> list[TelemetryRecord]:
        if not self.telemetry_path.exists():
            return []

        raw_lines = self.telemetry_path.read_text(encoding="utf-8").splitlines()
        records: list[TelemetryRecord] = []
        valid_lines: list[str] = []
        corrupted_tail = False

        for idx, line in enumerate(raw_lines):
            stripped = line.strip()
            if not stripped:
                continue
            try:
                data = json.loads(stripped)
                records.append(TelemetryRecord.from_dict(data))
                valid_lines.append(stripped)
            except (json.JSONDecodeError, KeyError, ValueError) as exc:
                is_last = idx == len(raw_lines) - 1
                if is_last and recover_truncated_tail:
                    corrupted_tail = True
                    break
                raise ValueError(
                    f"Corrupted telemetry record at line {idx + 1} in "
                    f"'{self.telemetry_path}': {exc}"
                ) from exc

        if corrupted_tail:
            self._atomic_rewrite(valid_lines)

        return records

    def record_call(
        self,
        *,
        spec_name: str,
        spec_hash: str,
        tier: str,
        round_num: int,
        phase: str,
        provider: str,
        model: str,
        usage: TokenUsage,
        wall_clock_seconds: float,
        rate_limit_failure: bool,
        verdict: str | None,
        findings_count: int,
        high_severity_count: int,
        exit_code: int,
        artifacts_dir: Path | None = None,
        error: str | None = None,
    ) -> TelemetryRecord:
        existing = self.load_records(recover_truncated_tail=True)
        record = TelemetryRecord(
            schema_version=SCHEMA_VERSION,
            timestamp=_utc_now_iso(),
            spec_name=spec_name,
            spec_hash=spec_hash,
            tier=tier,
            round=round_num,
            phase=phase,
            provider=provider,
            model=model,
            input_tokens=usage.input_tokens,
            output_tokens=usage.output_tokens,
            cached_input_tokens=usage.cached_input_tokens,
            total_tokens=usage.total_tokens,
            wall_clock_seconds=round(wall_clock_seconds, 2),
            rate_limit_failure=rate_limit_failure,
            verdict=verdict,
            findings_count=findings_count,
            high_severity_count=high_severity_count,
            exit_code=exit_code,
            artifacts_dir=str(artifacts_dir) if artifacts_dir is not None else None,
            error=error,
        )
        lines = [
            json.dumps(r.to_dict(), ensure_ascii=False, separators=(",", ":"))
            for r in [*existing, record]
        ]
        self._atomic_rewrite(lines)
        return record

    def summarize(self) -> dict[str, Any]:
        """Compute aggregate pilot metrics across all recorded calls."""
        records = self.load_records(recover_truncated_tail=True)
        providers = sorted({f"{r.provider} ({r.model})" for r in records})
        input_tokens = sum(r.input_tokens for r in records)
        output_tokens = sum(r.output_tokens for r in records)
        total_tokens = sum(r.total_tokens for r in records)
        wall_clock = round(sum(r.wall_clock_seconds for r in records), 2)
        rate_limits = sum(1 for r in records if r.rate_limit_failure)
        return {
            "provider_calls": len(records),
            "providers": providers,
            "input_tokens": input_tokens,
            "output_tokens": output_tokens,
            "total_tokens": total_tokens,
            "wall_clock_seconds": wall_clock,
            "rate_limit_failures": rate_limits,
            "last_verdict": records[-1].verdict if records else None,
        }

    def render_scorecard_row(self, *, spec_name: str, tier: str) -> str:
        """Render a Markdown table row compatible with pilot/README.md."""
        summary = self.summarize()
        providers_str = ", ".join(summary["providers"]) or "-"
        tokens_str = f"{summary['input_tokens']} / {summary['output_tokens']}"
        return (
            f"| `{spec_name}` | {tier} | {providers_str} | {tokens_str} | "
            f"{summary['provider_calls']} | {summary['wall_clock_seconds']} | "
            f"{summary['rate_limit_failures']} | _pending triage_ | _pending_ | _pending_ |"
        )

    def _atomic_rewrite(self, lines: list[str]) -> None:
        self.telemetry_path.parent.mkdir(parents=True, exist_ok=True)
        content = ("\n".join(lines) + "\n") if lines else ""
        fd, tmp_name = tempfile.mkstemp(
            dir=str(self.telemetry_path.parent), prefix=".telemetry_", suffix=".tmp"
        )
        tmp_path = Path(tmp_name)
        try:
            with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as handle:
                handle.write(content)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(tmp_path, self.telemetry_path)
        finally:
            if tmp_path.exists():
                tmp_path.unlink(missing_ok=True)
