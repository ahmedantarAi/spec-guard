"""Offline contract tests for Verifier, Controller, Minimal Env, Telemetry, and CLI."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from spec_guard.cli import main as cli_main
from spec_guard.controller import (
    DEFAULT_DOCKER_IMAGE,
    DEFAULT_PROVIDER_MODELS,
    DOCKER_CONTAINER_AUTH_DIR,
    DOCKER_CONTAINER_OUT_DIR,
    DOCKER_CONTAINER_SNAPSHOT_DIR,
    OrchestratorController,
    build_docker_host_env,
    build_docker_run_command,
    build_minimal_env,
    extract_blind_findings,
    resolve_provider_model,
    stage_docker_auth_dir,
    stage_provider_auth,
    verify_pinned_council_commit,
)
from spec_guard.ledger import StateLedger
from spec_guard.models import (
    BudgetConfig,
    FindingStatus,
    Tier,
    TokenUsage,
    Verdict,
    VerificationLevel,
)
from spec_guard.snapshot import SnapshotResult
from spec_guard.telemetry import TelemetryLogger
from spec_guard.triage import render_decisions_log
from spec_guard.verifier import DeterministicVerifier, _sanitize_npm_command

FAKE_RUNNER_SCRIPT = r"""
import argparse, json, os, sys, tempfile
from pathlib import Path

if os.environ.get("COUNCIL_GUEST") or os.environ.get("JURY_GUEST"):
    print("claudex-loop: guest cannot invoke runner", file=sys.stderr)
    sys.exit(1)

ap = argparse.ArgumentParser()
ap.add_argument("mode", choices=("review", "build", "inspect", "check", "roles", "seats", "setup"))
ap.add_argument("--host", required=True)
ap.add_argument("--reviewer")
ap.add_argument("--provider")
ap.add_argument("--repo", required=True)
ap.add_argument("--plan", required=True)
ap.add_argument("--artifacts", required=True)
ap.add_argument("--feedback")
ap.add_argument("--model")
ap.add_argument("--effort")
ap.add_argument("--timeout", type=int)
args = ap.parse_args()

provider = args.reviewer or args.provider
assert provider != args.host, "host must differ from reviewer"
feedback_text = Path(args.feedback).read_text(encoding="utf-8") if args.feedback else ""

artifacts_root = Path(args.artifacts)
artifacts_root.mkdir(parents=True, exist_ok=True)
run_dir = Path(tempfile.mkdtemp(prefix="claudex-", dir=artifacts_root))
banner = {
    "provider": provider,
    "model": "fake-model",
    "mode": args.mode,
    "artifacts": str(run_dir),
}
print(json.dumps(banner), flush=True)

# Round 1 returns BLOCKED with 1 concrete finding (tests Round-2 continuation);
# Round 2 sees unresolved SEC-1 in feedback and returns APPROVED.
if "- [HIGH] SEC-1" in feedback_text:
    response = {
        "verdict": "APPROVED",
        "summary": "All prior findings addressed.",
        "findings": [],
        "coverage": [Path(args.plan).name],
        "limitations": [],
    }
else:
    response = {
        "verdict": "BLOCKED",
        "summary": "Found tenant isolation flaw despite read-only shell restriction.",
        "findings": [
            {
                "id": "SEC-1",
                "severity": "high",
                "path": Path(args.plan).name,
                "evidence": "Redis key omits tenant_id.",
                "fix": "Namespace key with tenant_id.",
            }
        ],
        "coverage": [Path(args.plan).name],
        "limitations": ["Shell disabled in synthetic test."],
    }

record = {
    "status": "completed",
    "mode": args.mode,
    "provider": provider,
    "requested_model": args.model,
    "session_id": "11111111-1111-4111-8111-111111111111",
    "observed_models": [],
    "usage": {"input_tokens": 1200, "output_tokens": 300},
    "elapsed_seconds": 1.25,
    "response": response,
}
(run_dir / "result.json").write_text(json.dumps(record, indent=2), encoding="utf-8")
print(json.dumps(record, indent=2))
"""

FAKE_ASK_SCRIPT = r"""
import argparse, json, os, sys
from pathlib import Path

if os.environ.get("COUNCIL_GUEST") or os.environ.get("JURY_GUEST"):
    print(json.dumps({"ok": False, "error": "guest cannot invoke ask"}))
    sys.exit(2)

ap = argparse.ArgumentParser()
ap.add_argument("seat")
ap.add_argument("--standalone", action="store_true")
ap.add_argument("--host")
ap.add_argument("--brief", required=True)
ap.add_argument("--run-dir", required=True)
ap.add_argument("--cwd", required=True)
ap.add_argument("--model")
ap.add_argument("--effort")
ap.add_argument("--timeout", type=int)
args = ap.parse_args()

assert Path(args.brief).is_file(), "brief must exist"
run_dir = Path(args.run_dir)
run_dir.mkdir(parents=True, exist_ok=True)
answer_path = run_dir / "r1-answer.md"
answer_path.write_text(
    "## Blind Risk Pass\nDetected webhook authentication gap.\n\n"
    "```json\n"
    '[{"id":"BLIND-1","severity":"high","path":"SPEC.md",'
    '"evidence":"Webhook lacks HMAC signature.","fix":"Verify HMAC-SHA256 signature."}]\n'
    "```\n",
    encoding="utf-8",
)
print(json.dumps({
    "ok": True,
    "seat": args.seat,
    "run_dir": str(run_dir),
    "answer": str(answer_path),
    "verdict": None,
    "model": args.model,
    "seconds": 0.9,
    "usage": {"input_tokens": 800, "output_tokens": 200},
    "error": None,
}))
"""


def _make_fake_council_dir(base: Path) -> Path:
    council_dir = base / "fake_council"
    scripts = council_dir / "skills" / "council" / "scripts"
    scripts.mkdir(parents=True)
    (scripts / "runner.py").write_text(FAKE_RUNNER_SCRIPT, encoding="utf-8")
    (scripts / "ask.py").write_text(FAKE_ASK_SCRIPT, encoding="utf-8")
    return council_dir


def test_minimal_env_strips_secrets_and_omits_guest_guards(tmp_path: Path) -> None:
    fake_env = {
        "PATH": "/usr/bin",
        "OPENAI_API_KEY": "sk-secret",
        "AWS_SECRET_ACCESS_KEY": "aws-secret",
        "SSH_AUTH_SOCK": "/tmp/agent",
        "COUNCIL_GUEST": "1",
        "JURY_GUEST": "1",
    }
    minimal = build_minimal_env(isolated_home=tmp_path / "home", base_env=fake_env)
    assert "COUNCIL_GUEST" not in minimal
    assert "JURY_GUEST" not in minimal
    assert "COUNCIL_HOME" in minimal
    assert "OPENAI_API_KEY" not in minimal
    assert "AWS_SECRET_ACCESS_KEY" not in minimal
    assert "SSH_AUTH_SOCK" not in minimal

    with pytest.raises(ValueError, match="COUNCIL_GUEST"):
        build_minimal_env(
            isolated_home=tmp_path / "home",
            allowed_provider_env={"COUNCIL_GUEST": "1"},
            base_env=fake_env,
        )


def test_stage_provider_auth_codex_copies_only_auth_json(tmp_path: Path) -> None:
    host_home = tmp_path / "host_home"
    codex_dir = host_home / ".codex"
    codex_dir.mkdir(parents=True)
    (codex_dir / "auth.json").write_text('{"access":"ok"}\n', encoding="utf-8")
    (codex_dir / "history.jsonl").write_text("SECRET_HISTORY\n", encoding="utf-8")
    (codex_dir / "sessions").mkdir()
    (codex_dir / "sessions" / "s1.jsonl").write_text("SECRET_SESSION\n", encoding="utf-8")

    iso = tmp_path / "iso"
    env = stage_provider_auth("codex", isolated_home=iso, host_home=host_home)
    staged = Path(env["CODEX_HOME"])
    assert (staged / "auth.json").is_file()
    cfg_text = (staged / "config.toml").read_text(encoding="utf-8")
    if os.name == "nt":
        assert "[windows]" in cfg_text
        assert 'sandbox = "unelevated"' in cfg_text
    assert not (staged / "history.jsonl").exists()
    assert not (staged / "sessions").exists()


def test_resolve_provider_model_defaults_and_overrides() -> None:
    assert resolve_provider_model("codex") == DEFAULT_PROVIDER_MODELS["codex"]
    assert resolve_provider_model("gemini") == DEFAULT_PROVIDER_MODELS["gemini"]
    assert resolve_provider_model("codex", "custom-codex") == "custom-codex"
    assert (
        resolve_provider_model("gemini", provider_models={"gemini": "gemini-4-carbon-high"})
        == "gemini-4-carbon-high"
    )


def test_npm_dependency_resolution_enforces_ignore_scripts() -> None:
    cmd = _sanitize_npm_command(
        ["npm", "install", "--package-lock-only"],
        VerificationLevel.DEPENDENCY_RESOLUTION,
    )
    assert "--ignore-scripts" in cmd


def test_verifier_runs_in_isolated_env(tmp_path: Path) -> None:
    home = tmp_path / "iso_home"
    verifier = DeterministicVerifier(
        isolated_home=home,
        minimal_env=build_minimal_env(isolated_home=home),
    )
    result = verifier.run_level(
        level=VerificationLevel.RUNTIME_VERIFICATION,
        command=[sys.executable, "-c", "print('ok')"],
        cwd=tmp_path,
    )
    assert result.passed is True
    assert result.stdout.strip() == "ok"


def test_controller_contract_tier_caps_token_budget_and_stale_lock(tmp_path: Path) -> None:
    snap_dir = tmp_path / "snap"
    snap_dir.mkdir()
    spec = snap_dir / "SPEC.md"
    spec.write_text("# Spec\n", encoding="utf-8")
    snapshot = SnapshotResult(
        snapshot_dir=snap_dir,
        spec_path=spec,
        spec_hash="deadbeef",
        copied_files=("SPEC.md",),
        gitleaks_checked=True,
    )
    ledger = StateLedger(tmp_path / "state.jsonl")
    artifacts_dir = tmp_path / "artifacts"

    # Tier 1 forbids external calls
    c_t1 = OrchestratorController(
        council_runner_path=None,
        budget=BudgetConfig(tier=Tier.T1),
        lock_file=tmp_path / "review.lock",
        verify_commit=False,
    )
    with pytest.raises(RuntimeError, match="Tier T1"):
        c_t1.build_review_command(
            snapshot=snapshot,
            provider="codex",
            round_num=1,
            ledger=ledger,
            artifacts_dir=artifacts_dir,
        )

    # Tier 2 enforces confidential Gemini block and real runner.py flags
    c_t2 = OrchestratorController(
        council_runner_path=None,
        budget=BudgetConfig(tier=Tier.T2),
        lock_file=tmp_path / "review.lock",
        verify_commit=False,
    )
    with pytest.raises(PermissionError, match="Gemini is blocked"):
        c_t2.build_review_command(
            snapshot=snapshot,
            provider="gemini",
            round_num=1,
            ledger=ledger,
            artifacts_dir=artifacts_dir,
            confidential=True,
        )

    plan = c_t2.build_review_command(
        snapshot=snapshot,
        provider="codex",
        round_num=1,
        ledger=ledger,
        artifacts_dir=artifacts_dir,
        confidential=True,
    )
    assert plan.command[0] == sys.executable
    assert plan.command[2] == "review"
    assert "--mode" not in plan.command
    assert "--resume" not in plan.command
    assert "--host" in plan.command
    assert "--reviewer" in plan.command
    assert "--artifacts" in plan.command
    assert plan.feedback_file is not None and plan.feedback_file.is_file()
    fb_idx = plan.command.index("--feedback")
    assert Path(plan.command[fb_idx + 1]) == plan.feedback_file

    with pytest.raises(RuntimeError, match="External call budget exhausted"):
        c_t2.build_review_command(
            snapshot=snapshot,
            provider="claude",
            round_num=2,
            ledger=ledger,
            artifacts_dir=artifacts_dir,
            confidential=True,
        )

    # Token budget enforcement
    c_tok = OrchestratorController(
        council_runner_path=None,
        budget=BudgetConfig(tier=Tier.T3, max_total_tokens=1000),
        lock_file=tmp_path / "tok.lock",
        verify_commit=False,
    )
    c_tok.record_usage(TokenUsage(input_tokens=800, output_tokens=250))
    with pytest.raises(RuntimeError, match="Token budget exhausted"):
        c_tok.build_review_command(
            snapshot=snapshot,
            provider="codex",
            round_num=1,
            ledger=ledger,
            artifacts_dir=artifacts_dir,
        )

    # Stale PID lock is automatically recovered; live PID lock raises RuntimeError
    stale_lock = tmp_path / "stale.lock"
    stale_lock.write_text(json.dumps({"pid": 999_999_999, "created_at": 0}), encoding="utf-8")
    c_lock = OrchestratorController(
        council_runner_path=None,
        budget=BudgetConfig(tier=Tier.T2),
        lock_file=stale_lock,
        verify_commit=False,
    )
    with c_lock.acquire_review_lock():
        assert stale_lock.exists()
        with (
            pytest.raises(RuntimeError, match="Concurrent review lock active"),
            c_lock.acquire_review_lock(),
        ):
            pass
    assert not stale_lock.exists()


def test_verify_pinned_council_commit(tmp_path: Path) -> None:
    repo = tmp_path / "council_git"
    repo.mkdir()
    env = build_minimal_env(isolated_home=tmp_path / "git_home")
    env.update(
        {
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_AUTHOR_NAME": "test",
            "GIT_AUTHOR_EMAIL": "test@local",
            "GIT_COMMITTER_NAME": "test",
            "GIT_COMMITTER_EMAIL": "test@local",
        }
    )
    subprocess.run(["git", "init", "-q", "-b", "main"], cwd=repo, env=env, check=True)
    (repo / "README.md").write_text("hi\n", encoding="utf-8")
    subprocess.run(["git", "add", "."], cwd=repo, env=env, check=True)
    subprocess.run(["git", "commit", "-q", "-m", "init"], cwd=repo, env=env, check=True)
    head = subprocess.run(
        ["git", "rev-parse", "HEAD"],
        cwd=repo,
        env=env,
        capture_output=True,
        text=True,
        check=True,
    ).stdout.strip()

    assert verify_pinned_council_commit(repo, expected_commit=head) == head
    with pytest.raises(RuntimeError, match="Council commit mismatch"):
        verify_pinned_council_commit(repo, expected_commit="0" * 40)


def test_cli_end_to_end_t3_review_and_decide(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    council_dir = _make_fake_council_dir(tmp_path)
    src = tmp_path / "src_repo"
    src.mkdir()
    (src / "SPEC.md").write_text("# Synthetic Spec\nCache key report:{id}\n", encoding="utf-8")
    run_dir = tmp_path / "run_t3"

    rc = cli_main(
        [
            "review",
            "--source",
            str(src),
            "--spec",
            "SPEC.md",
            "--run-dir",
            str(run_dir),
            "--tier",
            "T3",
            "--provider",
            "codex",
            "--blind-provider",
            "gemini",
            "--round-provider",
            "codex",
            "--round-provider",
            "gemini",
            "--council-dir",
            str(council_dir),
            "--non-confidential",
            "--skip-gitleaks",
            "--skip-commit-check",
            "--no-stage-auth",
        ]
    )
    assert rc == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["final_verdict"] == Verdict.APPROVED.value
    assert payload["external_calls_used"] == 3  # 1 blind pass + 2 stateless review rounds
    assert payload["total_tokens_used"] == 4000  # 1000 + 1500 + 1500

    ledger = StateLedger(run_dir / "state.jsonl")
    state = ledger.current_state()
    assert "BLIND-1" in state
    assert "SEC-1" in state

    telemetry = TelemetryLogger(run_dir / "telemetry.jsonl")
    records = telemetry.load_records()
    assert len(records) == 3
    assert [r.phase for r in records] == ["blind_pass", "review", "review"]
    # Explicit model provenance must be recorded instead of "CLI default (unresolved)".
    assert records[0].model == DEFAULT_PROVIDER_MODELS["gemini"]
    assert records[1].model == DEFAULT_PROVIDER_MODELS["codex"]
    assert records[2].model == DEFAULT_PROVIDER_MODELS["gemini"]
    assert (run_dir / "DECISIONS_LOG.md").is_file()
    assert (run_dir / "blind_pass.md").is_file()
    fb1 = (run_dir / "artifacts" / "feedback_round_1.md").read_text(encoding="utf-8")
    assert "Snapshot File Manifest (1 file(s)):" in fb1
    assert "- SPEC.md" in fb1

    # Test `spec-guard decide` recording a human disposition transition
    rc_dec = cli_main(
        [
            "decide",
            "--ledger",
            str(run_dir / "state.jsonl"),
            "--issue-id",
            "SEC-1",
            "--status",
            "resolved",
            "--disposition",
            "resolved",
            "--round",
            "2",
            "--spec-hash",
            payload["spec_hash"],
            "--verification-ref",
            "pytest:test_tenant_cache",
            "--note",
            "Fixed in rev2",
            "--triage-out",
            str(run_dir / "DECISIONS_LOG.md"),
            "--spec-name",
            "SPEC.md",
        ]
    )
    assert rc_dec == 0
    assert ledger.current_state()["SEC-1"].finding.status is FindingStatus.RESOLVED
    assert "pytest:test_tenant_cache" in (run_dir / "DECISIONS_LOG.md").read_text(encoding="utf-8")


def test_extract_blind_findings_and_triage_markdown(tmp_path: Path) -> None:
    md_answer = (
        "Summary text.\n```json\n"
        '[{"id":"BLIND-2","severity":"high","path":"specs/01.md",'
        '"evidence":"Unauthenticated webhook","fix":"Require HMAC-SHA256 signature"}]\n'
        "```\n"
    )
    extracted = extract_blind_findings(md_answer)
    assert len(extracted) == 1
    assert extracted[0]["id"] == "BLIND-2"

    ledger = StateLedger(tmp_path / "state.jsonl")
    ledger.ingest_council_findings(
        extracted,
        round_num=0,
        spec_hash="hash999",
        provider="codex",
        model="fake-model",
    )
    md = render_decisions_log(ledger, spec_name="01_tenant_isolation_flaw.md", spec_hash="hash999")
    assert "# Executive Triage & Decisions Log" in md
    assert "`BLIND-2`" in md
    assert "HIGH" in md


def test_docker_auth_staging_and_hardened_command(tmp_path: Path) -> None:
    host_home = tmp_path / "host_home"
    codex_dir = host_home / ".codex"
    codex_dir.mkdir(parents=True)
    (codex_dir / "auth.json").write_text('{"access":"ok"}\n', encoding="utf-8")
    (codex_dir / "history.jsonl").write_text("SECRET_HISTORY\n", encoding="utf-8")
    (codex_dir / "sessions").mkdir()
    (codex_dir / "sessions" / "s1.jsonl").write_text("SECRET_SESSION\n", encoding="utf-8")

    staged_codex = stage_docker_auth_dir(
        "codex",
        auth_dir=tmp_path / "docker_auth" / "codex",
        host_home=host_home,
    )
    assert (staged_codex / "auth.json").is_file()
    cfg = (staged_codex / "config.toml").read_text(encoding="utf-8")
    assert "[windows]" not in cfg
    assert not (staged_codex / "history.jsonl").exists()
    assert not (staged_codex / "sessions").exists()

    claude_dir = host_home / ".claude"
    claude_dir.mkdir(parents=True)
    (claude_dir / ".credentials.json").write_text('{"claudeAiOauth":{}}\n', encoding="utf-8")
    (claude_dir / "history.jsonl").write_text("SECRET_CLAUDE_HISTORY\n", encoding="utf-8")
    staged_claude = stage_docker_auth_dir(
        "claude",
        auth_dir=tmp_path / "docker_auth" / "claude",
        host_home=host_home,
    )
    assert (staged_claude / ".credentials.json").is_file()
    assert not (staged_claude / "history.jsonl").exists()

    with pytest.raises(ValueError, match="not supported in --docker mode"):
        stage_docker_auth_dir(
            "gemini",
            auth_dir=tmp_path / "docker_auth" / "gemini",
            host_home=host_home,
        )

    docker_host_env = build_docker_host_env(
        base_env={
            "PATH": "/usr/bin",
            "CANARY_SECRET_TOKEN": "LEAK",
            "OPENAI_API_KEY": "sk-secret",
            "AWS_SECRET_ACCESS_KEY": "aws-secret",
            "SSH_AUTH_SOCK": "/tmp/agent.sock",
            "COUNCIL_GUEST": "1",
            "JURY_GUEST": "1",
        }
    )
    for forbidden in (
        "CANARY_SECRET_TOKEN",
        "OPENAI_API_KEY",
        "AWS_SECRET_ACCESS_KEY",
        "SSH_AUTH_SOCK",
        "COUNCIL_GUEST",
        "JURY_GUEST",
    ):
        assert forbidden not in docker_host_env

    snap_dir = tmp_path / "snap"
    snap_dir.mkdir()
    artifacts_dir = tmp_path / "out"
    artifacts_dir.mkdir()
    cmd = build_docker_run_command(
        image=DEFAULT_DOCKER_IMAGE,
        snapshot_dir=snap_dir,
        artifacts_dir=artifacts_dir,
        auth_dir=staged_codex,
        inner_command=("python3", "/opt/council/skills/council/scripts/runner.py", "review"),
    )
    assert cmd[:6] == [
        "docker",
        "run",
        "--rm",
        "--read-only",
        "--cap-drop=ALL",
        "--security-opt=no-new-privileges:true",
    ]
    mount_args = [cmd[i + 1] for i, tok in enumerate(cmd) if tok == "-v"]
    assert len(mount_args) == 3
    assert mount_args[0].endswith(f":{DOCKER_CONTAINER_SNAPSHOT_DIR}:ro")
    assert mount_args[1].endswith(f":{DOCKER_CONTAINER_OUT_DIR}:rw")
    assert mount_args[2].endswith(f":{DOCKER_CONTAINER_AUTH_DIR}:ro")
    assert not any("docker.sock" in m for m in mount_args)

    with pytest.raises(ValueError, match="COUNCIL_GUEST"):
        build_docker_run_command(
            image=DEFAULT_DOCKER_IMAGE,
            snapshot_dir=snap_dir,
            artifacts_dir=artifacts_dir,
            inner_command=("python3",),
            allowed_provider_env={"COUNCIL_GUEST": "1"},
        )


def test_docker_controller_plan_and_path_remapping(tmp_path: Path) -> None:
    snap_dir = tmp_path / "snap"
    (snap_dir / "specs").mkdir(parents=True)
    spec = snap_dir / "specs" / "01.md"
    spec.write_text("# Spec\n", encoding="utf-8")
    snapshot = SnapshotResult(
        snapshot_dir=snap_dir,
        spec_path=spec,
        spec_hash="abc123",
        copied_files=("specs/01.md",),
        gitleaks_checked=True,
    )
    ledger = StateLedger(tmp_path / "state.jsonl")
    artifacts_dir = tmp_path / "artifacts"

    controller = OrchestratorController(
        budget=BudgetConfig(tier=Tier.T3),
        lock_file=tmp_path / "review.lock",
        docker_mode=True,
        docker_image=DEFAULT_DOCKER_IMAGE,
    )
    with pytest.raises(ValueError, match="not supported in --docker mode"):
        controller.build_review_command(
            snapshot=snapshot,
            provider="gemini",
            round_num=1,
            ledger=ledger,
            artifacts_dir=artifacts_dir,
            confidential=False,
        )

    plan = controller.build_review_command(
        snapshot=snapshot,
        provider="codex",
        round_num=1,
        ledger=ledger,
        artifacts_dir=artifacts_dir,
        confidential=True,
    )
    assert plan.docker_mode is True
    assert plan.container_out_dir == DOCKER_CONTAINER_OUT_DIR
    assert plan.command[0] == "python3"
    assert plan.command[1] == "/opt/council/skills/council/scripts/runner.py"
    assert "--repo" in plan.command and DOCKER_CONTAINER_SNAPSHOT_DIR in plan.command
    assert f"{DOCKER_CONTAINER_SNAPSHOT_DIR}/specs/01.md" in plan.command
    assert f"{DOCKER_CONTAINER_OUT_DIR}/feedback_round_1.md" in plan.command

    # Simulate container runner.py writing to /workspace/out/claudex-abc and printing container path
    host_run_dir = artifacts_dir / "claudex-abc"
    host_run_dir.mkdir(parents=True)
    (host_run_dir / "result.json").write_text(
        json.dumps(
            {
                "status": "completed",
                "provider": "codex",
                "requested_model": "gpt-5.6-luna",
                "usage": {"input_tokens": 500, "output_tokens": 100},
                "elapsed_seconds": 2.0,
                "response": {
                    "verdict": "APPROVED",
                    "summary": "Clean spec.",
                    "findings": [],
                    "coverage": ["specs/01.md"],
                    "limitations": [],
                },
            }
        ),
        encoding="utf-8",
    )
    fake_proc = subprocess.CompletedProcess(
        args=list(plan.command),
        returncode=0,
        stdout=json.dumps({"artifacts": f"{DOCKER_CONTAINER_OUT_DIR}/claudex-abc"}) + "\n",
        stderr="",
    )
    outcome = controller.parse_review_result(plan, fake_proc)
    assert outcome.status == "completed"
    assert outcome.verdict is Verdict.APPROVED
    assert outcome.artifacts_dir == host_run_dir.resolve()
    assert outcome.result_path == (host_run_dir / "result.json").resolve()

    # Verify container path traversal in stdout banner is ignored
    assert (
        OrchestratorController._remap_artifact_path(
            "/workspace/out/../../etc/passwd",
            artifacts_root=artifacts_dir,
            container_out_dir=DOCKER_CONTAINER_OUT_DIR,
        )
        is None
    )
