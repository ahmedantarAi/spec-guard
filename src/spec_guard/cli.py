"""Command-line interface for Spec-Guard."""

from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path
from typing import Any

from spec_guard.controller import (
    DEFAULT_DOCKER_IMAGE,
    OrchestratorController,
    build_minimal_env,
    extract_blind_findings,
    resolve_provider_model,
)
from spec_guard.ledger import StateLedger
from spec_guard.models import (
    PINNED_COUNCIL_COMMIT,
    BudgetConfig,
    Disposition,
    FindingStatus,
    Tier,
    Verdict,
    VerificationLevel,
)
from spec_guard.snapshot import SnapshotBuilder
from spec_guard.telemetry import TelemetryLogger
from spec_guard.triage import write_decisions_log
from spec_guard.verifier import DeterministicVerifier


def _cmd_snapshot(args: argparse.Namespace) -> int:
    builder = SnapshotBuilder(
        run_gitleaks=not args.skip_gitleaks,
        init_fresh_git=not args.no_git,
    )
    result = builder.build(
        source_root=Path(args.source),
        spec_relative_path=args.spec,
        allow_patterns=args.allow,
        output_dir=Path(args.output),
    )
    print(
        json.dumps(
            {
                "snapshot_dir": str(result.snapshot_dir),
                "spec_path": str(result.spec_path),
                "spec_hash": result.spec_hash,
                "copied_files": list(result.copied_files),
                "gitleaks_checked": result.gitleaks_checked,
            },
            indent=2,
        )
    )
    return 0


def _cmd_triage(args: argparse.Namespace) -> int:
    ledger = StateLedger(Path(args.ledger))
    out = write_decisions_log(
        ledger,
        Path(args.output),
        spec_name=args.spec_name,
        spec_hash=args.spec_hash,
    )
    print(f"Wrote executive triage log to: {out}")
    return 0


def _cmd_decide(args: argparse.Namespace) -> int:
    ledger = StateLedger(Path(args.ledger))
    event = ledger.record_transition(
        issue_id=args.issue_id,
        new_status=FindingStatus(args.status),
        disposition=Disposition(args.disposition),
        round_num=args.round,
        spec_hash=args.spec_hash,
        provider=args.provider,
        model=args.model,
        verification_ref=args.verification_ref,
        note=args.note or "",
    )
    triage_path: str | None = None
    if args.triage_out:
        out = write_decisions_log(
            ledger,
            Path(args.triage_out),
            spec_name=args.spec_name or args.issue_id,
            spec_hash=args.spec_hash,
        )
        triage_path = str(out)
    print(
        json.dumps(
            {
                "event": event.to_dict(),
                "triage_out": triage_path,
            },
            indent=2,
        )
    )
    return 0


def _cmd_verify(args: argparse.Namespace) -> int:
    isolated_home = Path(args.isolated_home)
    verifier = DeterministicVerifier(
        isolated_home=isolated_home,
        minimal_env=build_minimal_env(isolated_home=isolated_home),
    )
    res = verifier.run_level(
        level=VerificationLevel(args.level),
        command=args.command,
        cwd=Path(args.cwd),
    )
    print(json.dumps(res.to_dict(), indent=2))
    return 0 if res.passed else 1


def _cmd_review(args: argparse.Namespace) -> int:
    tier = Tier(args.tier)
    confidential = not args.non_confidential
    run_dir = Path(args.run_dir).resolve()
    run_dir.mkdir(parents=True, exist_ok=True)

    snapshot_dir = run_dir / "snapshot"
    artifacts_dir = run_dir / "artifacts"
    isolated_home = run_dir / "isolated_home"
    ledger_path = run_dir / "state.jsonl"
    telemetry_path = run_dir / "telemetry.jsonl"
    decisions_path = run_dir / "DECISIONS_LOG.md"
    lock_file = run_dir / "review.lock"

    allow_patterns = list(args.allow) if args.allow else [str(args.spec)]
    builder = SnapshotBuilder(
        run_gitleaks=not args.skip_gitleaks,
        init_fresh_git=True,
    )
    snapshot = builder.build(
        source_root=Path(args.source),
        spec_relative_path=args.spec,
        allow_patterns=allow_patterns,
        output_dir=snapshot_dir,
    )

    spec_name = Path(args.spec).name
    ledger = StateLedger(ledger_path)
    telemetry = TelemetryLogger(telemetry_path)

    if tier is Tier.T1:
        write_decisions_log(
            ledger,
            decisions_path,
            spec_name=spec_name,
            spec_hash=snapshot.spec_hash,
        )
        print(
            json.dumps(
                {
                    "tier": tier.value,
                    "spec_name": spec_name,
                    "spec_hash": snapshot.spec_hash,
                    "external_calls_used": 0,
                    "final_verdict": None,
                    "ledger_path": str(ledger_path),
                    "decisions_log_path": str(decisions_path),
                    "telemetry_path": str(telemetry_path),
                },
                indent=2,
            )
        )
        return 0

    budget = BudgetConfig(
        tier=tier,
        allow_tie_break=args.allow_tie_break,
        max_total_tokens=args.max_tokens,
    )
    controller = OrchestratorController(
        council_dir=Path(args.council_dir),
        pinned_council_commit=args.pinned_commit,
        budget=budget,
        lock_file=lock_file,
        verify_commit=not args.skip_commit_check,
        docker_mode=args.docker,
        docker_image=args.docker_image,
    )

    provider_model_overrides: dict[str, str] = {}
    if args.codex_model:
        provider_model_overrides["codex"] = args.codex_model
    if args.gemini_model:
        provider_model_overrides["gemini"] = args.gemini_model
    if args.claude_model:
        provider_model_overrides["claude"] = args.claude_model

    def _model_for(provider_name: str, explicit: str | None = None) -> str | None:
        if (
            args.use_cli_default_model
            and not explicit
            and provider_name not in provider_model_overrides
        ):
            return None
        return resolve_provider_model(
            provider_name,
            explicit,
            provider_models=provider_model_overrides,
        )

    blind_summary: str | None = None
    rounds_summary: list[dict[str, Any]] = []
    final_verdict: str | None = None
    had_failure = False

    # Tier 3 begins with an independent Blind Risk Pass via ask.py.
    if tier is Tier.T3 and not args.skip_blind_pass:
        blind_provider = args.blind_provider or args.provider
        blind_model = _model_for(blind_provider, args.blind_model or args.model)
        blind_plan = controller.build_blind_pass_command(
            snapshot=snapshot,
            provider=blind_provider,
            artifacts_dir=artifacts_dir,
            host=args.host,
            confidential=confidential,
            model=blind_model,
            effort=args.effort,
            timeout_seconds=args.timeout,
        )
        t0 = time.monotonic()
        blind_proc = controller.execute_plan(
            blind_plan,
            isolated_home=isolated_home,
            stage_auth=not args.no_stage_auth,
            timeout_seconds=args.timeout + 30,
        )
        wall_blind = round(time.monotonic() - t0, 2)
        blind_outcome = controller.parse_ask_result(blind_plan, blind_proc)
        blind_findings = (
            extract_blind_findings(blind_outcome.answer_text) if blind_outcome.ok else []
        )
        if blind_findings:
            ledger.ingest_council_findings(
                blind_findings,
                round_num=0,
                spec_hash=snapshot.spec_hash,
                provider=blind_outcome.seat,
                model=blind_outcome.model,
                category="blind_risk",
            )
        if blind_outcome.answer_text:
            (run_dir / "blind_pass.md").write_text(
                blind_outcome.answer_text,
                encoding="utf-8",
            )
            blind_summary = blind_outcome.answer_text

        high_blind = sum(
            1 for f in blind_findings if str(f.get("severity", "")).lower() in {"high", "critical"}
        )
        telemetry.record_call(
            spec_name=spec_name,
            spec_hash=snapshot.spec_hash,
            tier=tier.value,
            round_num=0,
            phase="blind_pass",
            provider=blind_outcome.seat,
            model=blind_outcome.model,
            usage=blind_outcome.usage,
            wall_clock_seconds=blind_outcome.elapsed_seconds or wall_blind,
            rate_limit_failure=blind_outcome.rate_limit_failure,
            verdict=blind_outcome.verdict,
            findings_count=len(blind_findings),
            high_severity_count=high_blind,
            exit_code=blind_outcome.exit_code,
            artifacts_dir=blind_outcome.run_dir,
            error=blind_outcome.error,
        )
        rounds_summary.append(
            {
                "phase": "blind_pass",
                "round": 0,
                "provider": blind_outcome.seat,
                "ok": blind_outcome.ok,
                "findings": len(blind_findings),
                "tokens": blind_outcome.usage.total_tokens,
                "error": blind_outcome.error,
            }
        )
        if not blind_outcome.ok:
            had_failure = True

    default_max_rounds = 1 if tier is Tier.T2 else 2
    max_rounds = min(args.max_rounds or default_max_rounds, default_max_rounds)
    round_providers = list(args.round_provider) if args.round_provider else [args.provider]

    for round_num in range(1, max_rounds + 1):
        if controller.external_calls_used >= budget.max_external_calls:
            break
        if controller.total_tokens_used >= budget.max_total_tokens:
            break

        provider_for_round = round_providers[min(round_num - 1, len(round_providers) - 1)]
        round_model = _model_for(provider_for_round, args.model)
        plan = controller.build_review_command(
            snapshot=snapshot,
            provider=provider_for_round,
            round_num=round_num,
            ledger=ledger,
            artifacts_dir=artifacts_dir,
            host=args.host,
            confidential=confidential,
            blind_pass_summary=blind_summary if round_num == 1 else None,
            model=round_model,
            effort=args.effort,
            timeout_seconds=args.timeout,
        )
        t0 = time.monotonic()
        proc = controller.execute_plan(
            plan,
            isolated_home=isolated_home,
            stage_auth=not args.no_stage_auth,
            timeout_seconds=args.timeout + 30,
        )
        wall_round = round(time.monotonic() - t0, 2)
        outcome = controller.parse_review_result(plan, proc)

        if outcome.status == "completed" and outcome.findings:
            ledger.ingest_council_findings(
                outcome.findings,
                round_num=round_num,
                spec_hash=snapshot.spec_hash,
                provider=outcome.provider,
                model=outcome.model,
            )

        high_count = sum(
            1 for f in outcome.findings if f.severity.lower() in {"high", "critical"}
        )
        telemetry.record_call(
            spec_name=spec_name,
            spec_hash=snapshot.spec_hash,
            tier=tier.value,
            round_num=round_num,
            phase="review",
            provider=outcome.provider,
            model=outcome.model,
            usage=outcome.usage,
            wall_clock_seconds=outcome.elapsed_seconds or wall_round,
            rate_limit_failure=outcome.rate_limit_failure,
            verdict=outcome.verdict.value if outcome.verdict is not None else None,
            findings_count=len(outcome.findings),
            high_severity_count=high_count,
            exit_code=outcome.exit_code,
            artifacts_dir=outcome.artifacts_dir,
            error=outcome.error,
        )

        rounds_summary.append(
            {
                "phase": "review",
                "round": round_num,
                "provider": outcome.provider,
                "model": outcome.model,
                "status": outcome.status,
                "verdict": outcome.verdict.value if outcome.verdict is not None else None,
                "findings": len(outcome.findings),
                "tokens": outcome.usage.total_tokens,
                "error": outcome.error,
            }
        )

        write_decisions_log(
            ledger,
            decisions_path,
            spec_name=spec_name,
            spec_hash=snapshot.spec_hash,
        )

        if outcome.status != "completed":
            had_failure = True
            break

        final_verdict = outcome.verdict.value if outcome.verdict is not None else None
        if outcome.verdict is Verdict.APPROVED:
            break
        # Only short-circuit on BLOCKED when no findings could be extracted at all;
        # if concrete findings were returned (e.g. spec-only shell limitation), let Round 2 run.
        if outcome.verdict is Verdict.BLOCKED and not outcome.findings:
            break

    write_decisions_log(
        ledger,
        decisions_path,
        spec_name=spec_name,
        spec_hash=snapshot.spec_hash,
    )

    summary_payload = {
        "tier": tier.value,
        "execution_mode": "docker" if args.docker else "host",
        "docker_image": args.docker_image if args.docker else None,
        "spec_name": spec_name,
        "spec_hash": snapshot.spec_hash,
        "final_verdict": final_verdict,
        "external_calls_used": controller.external_calls_used,
        "total_tokens_used": controller.total_tokens_used,
        "rounds": rounds_summary,
        "telemetry_summary": telemetry.summarize(),
        "scorecard_row": telemetry.render_scorecard_row(spec_name=spec_name, tier=tier.value),
        "ledger_path": str(ledger_path),
        "decisions_log_path": str(decisions_path),
        "telemetry_path": str(telemetry_path),
    }
    print(json.dumps(summary_payload, indent=2))
    return 1 if had_failure else 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="spec-guard",
        description="External privacy wall and stateless orchestrator over Council CLI.",
    )
    sub = parser.add_subparsers(dest="subcommand", required=True)

    p_snap = sub.add_parser("snapshot", help="Build a sanitized disposable snapshot.")
    p_snap.add_argument("--source", required=True, help="Source repository root.")
    p_snap.add_argument("--spec", required=True, help="Relative path to SPEC.md inside source.")
    p_snap.add_argument(
        "--allow",
        action="append",
        required=True,
        help="Allowlist glob pattern (repeatable).",
    )
    p_snap.add_argument("--output", required=True, help="Disposable snapshot output directory.")
    p_snap.add_argument("--skip-gitleaks", action="store_true", help="Skip gitleaks (dev/tests).")
    p_snap.add_argument("--no-git", action="store_true", help="Skip fresh git init.")
    p_snap.set_defaults(func=_cmd_snapshot)

    p_triage = sub.add_parser("triage", help="Render DECISIONS_LOG.md from state.jsonl.")
    p_triage.add_argument("--ledger", required=True, help="Path to state.jsonl.")
    p_triage.add_argument("--output", required=True, help="Path to output DECISIONS_LOG.md.")
    p_triage.add_argument("--spec-name", required=True, help="Display name of the specification.")
    p_triage.add_argument("--spec-hash", required=True, help="SHA-256 hash of the specification.")
    p_triage.set_defaults(func=_cmd_triage)

    p_decide = sub.add_parser(
        "decide",
        help="Append a human disposition transition for a tracked finding in state.jsonl.",
    )
    p_decide.add_argument("--ledger", required=True, help="Path to state.jsonl.")
    p_decide.add_argument("--issue-id", required=True, help="Existing finding issue_id.")
    p_decide.add_argument(
        "--status",
        required=True,
        choices=[s.value for s in FindingStatus],
        help="New finding status.",
    )
    p_decide.add_argument(
        "--disposition",
        required=True,
        choices=[d.value for d in Disposition],
        help="Human triage disposition.",
    )
    p_decide.add_argument("--round", type=int, required=True, help="Review round number.")
    p_decide.add_argument("--spec-hash", required=True, help="Current specification SHA-256.")
    p_decide.add_argument("--provider", default="human", help="Actor label (default: human).")
    p_decide.add_argument("--model", default="triage", help="Decision source (default: triage).")
    p_decide.add_argument(
        "--verification-ref",
        default=None,
        help="Optional verification evidence ref.",
    )
    p_decide.add_argument("--note", default="", help="Optional triage rationale.")
    p_decide.add_argument(
        "--triage-out",
        default=None,
        help="Optional DECISIONS_LOG.md to refresh.",
    )
    p_decide.add_argument("--spec-name", default=None, help="Spec display name for --triage-out.")
    p_decide.set_defaults(func=_cmd_decide)

    p_verify = sub.add_parser("verify", help="Run a single deterministic verification level.")
    p_verify.add_argument(
        "--level",
        required=True,
        choices=[lvl.value for lvl in VerificationLevel],
    )
    p_verify.add_argument("--cwd", required=True, help="Working directory inside sandbox.")
    p_verify.add_argument("--isolated-home", required=True, help="Isolated HOME directory.")
    p_verify.add_argument("command", nargs=argparse.REMAINDER, help="Command to execute after --.")
    p_verify.set_defaults(func=_cmd_verify)

    p_rev = sub.add_parser(
        "review",
        help="Run a stateless T1/T2/T3 specification review with snapshot, ledger, and telemetry.",
    )
    p_rev.add_argument("--source", required=True, help="Source repository root.")
    p_rev.add_argument("--spec", required=True, help="Relative path to SPEC.md inside source.")
    p_rev.add_argument(
        "--allow",
        action="append",
        default=[],
        help="Allowlist glob pattern (repeatable; defaults to --spec).",
    )
    p_rev.add_argument("--run-dir", required=True, help="Run workspace outside source_root.")
    p_rev.add_argument(
        "--tier",
        default=Tier.T2.value,
        choices=[t.value for t in Tier],
        help="Routing tier (T1, T2, or T3).",
    )
    p_rev.add_argument(
        "--provider",
        default="codex",
        choices=("claude", "codex", "gemini"),
        help="Primary external reviewer provider (default: codex).",
    )
    p_rev.add_argument(
        "--round-provider",
        action="append",
        default=[],
        help=(
            "Optional per-round provider sequence "
            "(repeatable, e.g. --round-provider codex --round-provider gemini)."
        ),
    )
    p_rev.add_argument(
        "--blind-provider",
        default=None,
        choices=("claude", "codex", "gemini"),
        help="Provider for T3 Blind Risk Pass via ask.py (defaults to --provider).",
    )
    p_rev.add_argument(
        "--host",
        default=None,
        choices=("claude", "codex", "gemini"),
        help="Council --host role (defaults to a distinct seat from reviewer).",
    )
    p_rev.add_argument(
        "--council-dir",
        default=".vendor/council",
        help="Path to pinned chaseai-yt/council checkout (default: .vendor/council).",
    )
    p_rev.add_argument(
        "--pinned-commit",
        default=PINNED_COUNCIL_COMMIT,
        help="Expected Council Git commit SHA.",
    )
    p_rev.add_argument("--max-rounds", type=int, default=None, help="Cap stateless review rounds.")
    p_rev.add_argument(
        "--max-tokens",
        type=int,
        default=250_000,
        help="Hard total token budget across calls (default: 250000).",
    )
    p_rev.add_argument("--model", default=None, help="Explicit model override for all rounds.")
    p_rev.add_argument(
        "--blind-model",
        default=None,
        help="Optional explicit model override for the T3 blind pass.",
    )
    p_rev.add_argument("--codex-model", default=None, help="Explicit model override for codex.")
    p_rev.add_argument("--gemini-model", default=None, help="Explicit model override for gemini.")
    p_rev.add_argument("--claude-model", default=None, help="Explicit model override for claude.")
    p_rev.add_argument(
        "--use-cli-default-model",
        action="store_true",
        help="Omit --model and defer to each provider CLI's default model.",
    )
    p_rev.add_argument(
        "--effort",
        default=None,
        choices=("low", "medium", "high", "xhigh", "max"),
        help="Optional reasoning effort override.",
    )
    p_rev.add_argument("--timeout", type=int, default=600, help="Per-call timeout in seconds.")
    p_rev.add_argument(
        "--non-confidential",
        action="store_true",
        help="Explicitly mark spec as non-confidential (required to permit Gemini/agy).",
    )
    p_rev.add_argument("--allow-tie-break", action="store_true", help="Allow 4th call in T3.")
    p_rev.add_argument("--skip-blind-pass", action="store_true", help="Skip T3 blind pass.")
    p_rev.add_argument(
        "--skip-gitleaks",
        action="store_true",
        help="Skip gitleaks (dev/tests only).",
    )
    p_rev.add_argument(
        "--skip-commit-check",
        action="store_true",
        help="Skip git SHA check (dev/offline fake-CLI tests only).",
    )
    p_rev.add_argument(
        "--no-stage-auth",
        action="store_true",
        help="Do not stage host provider auth into isolated_home (tests only).",
    )
    p_rev.add_argument(
        "--docker",
        action="store_true",
        help="Execute external reviewer CLIs inside the hardened Linux Docker container.",
    )
    p_rev.add_argument(
        "--docker-image",
        default=DEFAULT_DOCKER_IMAGE,
        help=f"Docker reviewer image tag for --docker mode (default: {DEFAULT_DOCKER_IMAGE}).",
    )
    p_rev.set_defaults(func=_cmd_review)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.subcommand == "verify" and args.command and args.command[0] == "--":
        args.command = args.command[1:]
    func = args.func
    return int(func(args))


if __name__ == "__main__":
    sys.exit(main())
