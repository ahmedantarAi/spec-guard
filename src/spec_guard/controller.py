"""External tiered orchestrator over a commit-pinned Council CLI."""

from __future__ import annotations

import ctypes
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import time
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from spec_guard.ledger import StateLedger
from spec_guard.models import (
    PINNED_COUNCIL_COMMIT,
    BudgetConfig,
    CouncilAskOutcome,
    CouncilFinding,
    CouncilReviewOutcome,
    Tier,
    TokenUsage,
    Verdict,
)
from spec_guard.snapshot import SnapshotResult

SAFE_BASE_ENV_KEYS: tuple[str, ...] = (
    "PATH",
    "PATHEXT",
    "SYSTEMROOT",
    "COMSPEC",
    "WINDIR",
    "LANG",
    "LC_ALL",
    "PYTHONUTF8",
    "NUMBER_OF_PROCESSORS",
    "PROCESSOR_ARCHITECTURE",
)

SUPPORTED_PROVIDERS: tuple[str, ...] = ("claude", "codex", "gemini")
DOCKER_SUPPORTED_PROVIDERS: tuple[str, ...] = ("codex", "claude")
DEFAULT_DOCKER_IMAGE = "spec-guard-reviewer:latest"
DOCKER_CONTAINER_COUNCIL_DIR = "/opt/council"
DOCKER_CONTAINER_SNAPSHOT_DIR = "/workspace/snapshot"
DOCKER_CONTAINER_OUT_DIR = "/workspace/out"
DOCKER_CONTAINER_AUTH_DIR = "/workspace/auth"

SAFE_DOCKER_HOST_ENV_KEYS: tuple[str, ...] = (
    "PATH",
    "PATHEXT",
    "SYSTEMROOT",
    "COMSPEC",
    "WINDIR",
    "TMP",
    "TEMP",
    "HOME",
    "USERPROFILE",
    "LOCALAPPDATA",
    "APPDATA",
    "DOCKER_HOST",
    "DOCKER_CONTEXT",
    "DOCKER_CONFIG",
)

DEFAULT_PROVIDER_MODELS: dict[str, str] = {
    "codex": "gpt-5.6-luna",
    "gemini": "gemini-4-neon-high",
    "claude": "claude-sonnet-4-6",
}


def resolve_provider_model(
    provider: str,
    explicit_model: str | None = None,
    *,
    provider_models: dict[str, str] | None = None,
) -> str:
    """Resolve an explicit model identifier for provenance in ledger and telemetry."""
    prov = provider.lower()
    if prov not in SUPPORTED_PROVIDERS:
        raise ValueError(
            f"Unsupported provider '{provider}'. Expected one of {SUPPORTED_PROVIDERS}."
        )
    if explicit_model and explicit_model.strip():
        return explicit_model.strip()
    if provider_models:
        override = provider_models.get(prov)
        if override and override.strip():
            return override.strip()
    return DEFAULT_PROVIDER_MODELS[prov]

_RATE_LIMIT_PATTERNS: tuple[str, ...] = (
    "rate limit",
    "rate_limit",
    "too many requests",
    "http 429",
    "status 429",
    "quota exceeded",
    "usage limit",
    "resource_exhausted",
)

_WINDOWS_PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
_WINDOWS_STILL_ACTIVE = 259


def _looks_like_rate_limit(*texts: str | None) -> bool:
    combined = " ".join(t for t in texts if t).lower()
    return any(marker in combined for marker in _RATE_LIMIT_PATTERNS)


def _is_reparse_or_symlink(path: Path) -> bool:
    if path.is_symlink():
        return True
    try:
        st = os.lstat(path)
    except OSError:
        return False
    if stat.S_ISLNK(st.st_mode):
        return True
    return bool(getattr(st, "st_file_attributes", 0) & 0x0400)


def _is_pid_alive(pid: int) -> bool:
    """Return True if the given OS process ID appears to be running."""
    if pid <= 0:
        return False
    if os.name == "nt":
        kernel32 = getattr(ctypes, "windll", None)
        if kernel32 is None:
            return True
        handle = kernel32.kernel32.OpenProcess(
            _WINDOWS_PROCESS_QUERY_LIMITED_INFORMATION,
            False,
            int(pid),
        )
        if not handle:
            return False
        try:
            exit_code = ctypes.c_ulong()
            if kernel32.kernel32.GetExitCodeProcess(handle, ctypes.byref(exit_code)) == 0:
                return False
            return int(exit_code.value) == _WINDOWS_STILL_ACTIVE
        finally:
            kernel32.kernel32.CloseHandle(handle)
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except OSError:
        return False
    return True


def build_minimal_env(
    *,
    isolated_home: Path,
    allowed_provider_env: dict[str, str] | None = None,
    base_env: dict[str, str] | None = None,
    council_home: Path | None = None,
) -> dict[str, str]:
    """Build an explicit minimal environment; never inherit os.environ wholesale.

    IMPORTANT: Do NOT set COUNCIL_GUEST or JURY_GUEST here. Upstream Council
    aborts if those variables are present when runner.py/ask.py is invoked;
    runner.py injects them automatically into its own child provider process.
    """
    source = os.environ if base_env is None else base_env
    isolated_home.mkdir(parents=True, exist_ok=True)
    tmp_dir = isolated_home / "tmp"
    tmp_dir.mkdir(parents=True, exist_ok=True)
    resolved_council_home = (
        council_home if council_home is not None else (isolated_home / ".council")
    )
    resolved_council_home.mkdir(parents=True, exist_ok=True)

    minimal: dict[str, str] = {
        "HOME": str(isolated_home),
        "USERPROFILE": str(isolated_home),
        "TMP": str(tmp_dir),
        "TEMP": str(tmp_dir),
        "PYTHONNOUSERSITE": "1",
        "COUNCIL_HOME": str(resolved_council_home),
    }
    for key in SAFE_BASE_ENV_KEYS:
        value = source.get(key)
        if value is not None:
            minimal[key] = value

    if allowed_provider_env:
        for key, value in allowed_provider_env.items():
            if key in {"COUNCIL_GUEST", "JURY_GUEST"}:
                raise ValueError(
                    f"Refusing to inject '{key}' into Council runner env; "
                    "Council sets guest guards itself for child processes."
                )
            minimal[key] = value

    return minimal


def stage_council_home(
    council_home: Path,
    *,
    seats: tuple[str, ...] = SUPPORTED_PROVIDERS,
) -> Path:
    """Create a clean, deterministic COUNCIL_HOME config isolated from host ~/.council."""
    council_home.mkdir(parents=True, exist_ok=True)
    config_payload = {
        "version": 1,
        "seats": list(seats),
        "build_connectors": False,
        "windows_claude_login": False,
    }
    (council_home / "config.json").write_text(
        json.dumps(config_payload, indent=2) + "\n",
        encoding="utf-8",
    )
    return council_home


def stage_provider_auth(
    provider: str,
    *,
    isolated_home: Path,
    host_home: Path | None = None,
    base_env: dict[str, str] | None = None,
    extra_env: dict[str, str] | None = None,
    windows_sandbox: str | None = "unelevated",
) -> dict[str, str]:
    """Stage minimal per-provider auth files without exposing host $HOME or history.

    - codex: copies ONLY ~/.codex/auth.json into isolated_home/.codex with a clean config.toml
      (setting `[windows] sandbox = "unelevated"` on Windows for read-only shell access).
    - gemini (agy): stages ONLY ~/.gemini/antigravity-unified-session (non-confidential only)
      plus LOCALAPPDATA/APPDATA required by Windows credential/session lookup.
    - claude: isolates CLAUDE_CONFIG_DIR and accepts only explicit token overrides.
    """
    prov = provider.lower()
    if prov not in SUPPORTED_PROVIDERS:
        raise ValueError(
            f"Unsupported provider '{provider}'. Expected one of {SUPPORTED_PROVIDERS}."
        )

    resolved_host_home = Path.home() if host_home is None else host_home
    source_env = os.environ if base_env is None else base_env
    staged_env: dict[str, str] = {}

    if prov == "codex":
        staged_codex = isolated_home / ".codex"
        staged_codex.mkdir(parents=True, exist_ok=True)
        src_auth = resolved_host_home / ".codex" / "auth.json"
        if src_auth.is_file() and not _is_reparse_or_symlink(src_auth):
            shutil.copy2(src_auth, staged_codex / "auth.json")
        # Write a clean config.toml with zero user plugins, hooks, or MCP servers.
        config_lines = [
            "# Spec-Guard isolated Codex config (no host plugins, hooks, or MCP servers)"
        ]
        if os.name == "nt" and windows_sandbox:
            config_lines.extend(["", "[windows]", f'sandbox = "{windows_sandbox}"'])
        (staged_codex / "config.toml").write_text(
            "\n".join(config_lines) + "\n",
            encoding="utf-8",
        )
        staged_env["CODEX_HOME"] = str(staged_codex)
    elif prov == "gemini":
        staged_gemini = isolated_home / ".gemini"
        staged_gemini.mkdir(parents=True, exist_ok=True)
        src_session = resolved_host_home / ".gemini" / "antigravity-unified-session"
        if src_session.exists() and not _is_reparse_or_symlink(src_session):
            dest_session = staged_gemini / "antigravity-unified-session"
            if dest_session.exists():
                if dest_session.is_dir():
                    shutil.rmtree(dest_session)
                else:
                    dest_session.unlink()
            if src_session.is_dir():
                shutil.copytree(src_session, dest_session, symlinks=False)
            else:
                shutil.copy2(src_session, dest_session)
        for win_key in ("LOCALAPPDATA", "APPDATA"):
            val = source_env.get(win_key)
            if val:
                staged_env[win_key] = val
    elif prov == "claude":
        staged_claude = isolated_home / ".claude"
        staged_claude.mkdir(parents=True, exist_ok=True)
        staged_env["CLAUDE_CONFIG_DIR"] = str(staged_claude)

    if extra_env:
        staged_env.update(extra_env)

    return staged_env


def build_docker_host_env(
    *,
    base_env: dict[str, str] | None = None,
) -> dict[str, str]:
    """Build a minimal environment for invoking the host `docker` CLI binary.

    Strips host secrets, SSH agent sockets, and COUNCIL_GUEST/JURY_GUEST while
    keeping only what the Docker client needs to reach the local Docker daemon.
    """
    source = os.environ if base_env is None else base_env
    env: dict[str, str] = {}
    for key in SAFE_DOCKER_HOST_ENV_KEYS:
        val = source.get(key)
        if val is not None:
            env[key] = val
    return env


def stage_docker_auth_dir(
    provider: str,
    *,
    auth_dir: Path,
    host_home: Path | None = None,
) -> Path:
    """Stage a minimal auth-only directory to mount read-only at `/workspace/auth:ro`.

    - codex: copies ONLY `~/.codex/auth.json` + writes a clean Linux `config.toml`
      (no `[windows]` block, no host plugins/hooks/MCP servers, no history/sessions).
    - claude: copies ONLY `~/.claude/.credentials.json` if present.
    - gemini: rejected (Antigravity `agy` is host-only).
    """
    prov = provider.lower()
    if prov not in DOCKER_SUPPORTED_PROVIDERS:
        raise ValueError(
            f"Provider '{provider}' is not supported in --docker mode. "
            f"Linux reviewer image supports {DOCKER_SUPPORTED_PROVIDERS} only."
        )

    resolved_host_home = Path.home() if host_home is None else host_home
    resolved_auth = auth_dir.resolve()
    if resolved_auth.exists():
        shutil.rmtree(resolved_auth)
    resolved_auth.mkdir(parents=True, exist_ok=True)

    if prov == "codex":
        src_auth = resolved_host_home / ".codex" / "auth.json"
        if src_auth.is_file() and not _is_reparse_or_symlink(src_auth):
            shutil.copy2(src_auth, resolved_auth / "auth.json")
        (resolved_auth / "config.toml").write_text(
            "# Spec-Guard isolated Linux Codex config (no host plugins, hooks, or MCP servers)\n",
            encoding="utf-8",
        )
    elif prov == "claude":
        src_creds = resolved_host_home / ".claude" / ".credentials.json"
        if src_creds.is_file() and not _is_reparse_or_symlink(src_creds):
            shutil.copy2(src_creds, resolved_auth / ".credentials.json")

    return resolved_auth


def verify_docker_image_available(
    image: str = DEFAULT_DOCKER_IMAGE,
    *,
    base_env: dict[str, str] | None = None,
) -> str:
    """Verify Docker CLI is installed and the reviewer image exists locally."""
    docker_exe = shutil.which("docker")
    if docker_exe is None:
        raise RuntimeError("docker binary not found on PATH; cannot run --docker mode.")
    proc = subprocess.run(
        [docker_exe, "image", "inspect", image, "--format", "{{.Id}}"],
        env=build_docker_host_env(base_env=base_env),
        capture_output=True,
        text=True,
        timeout=20,
        check=False,
    )
    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout).strip()
        raise RuntimeError(
            f"Docker reviewer image '{image}' is not available locally ({detail}). "
            f"Build it first with: docker build -f docker/Dockerfile.reviewer -t {image} ."
        )
    return proc.stdout.strip()


def build_docker_run_command(
    *,
    image: str,
    snapshot_dir: Path,
    artifacts_dir: Path,
    inner_command: tuple[str, ...] | list[str],
    auth_dir: Path | None = None,
    allowed_provider_env: dict[str, str] | None = None,
    docker_executable: str = "docker",
) -> list[str]:
    """Build a hardened, ephemeral `docker run --rm` command for a single reviewer call."""
    cmd: list[str] = [
        docker_executable,
        "run",
        "--rm",
        "--read-only",
        "--cap-drop=ALL",
        "--security-opt=no-new-privileges:true",
        "--tmpfs",
        "/tmp:rw,nosuid,size=128m",
        "--tmpfs",
        "/home/reviewer:rw,nosuid,size=256m,uid=1000,gid=1000",
        "-v",
        f"{snapshot_dir.resolve()}:{DOCKER_CONTAINER_SNAPSHOT_DIR}:ro",
        "-v",
        f"{artifacts_dir.resolve()}:{DOCKER_CONTAINER_OUT_DIR}:rw",
    ]
    if auth_dir is not None:
        cmd.extend(["-v", f"{auth_dir.resolve()}:{DOCKER_CONTAINER_AUTH_DIR}:ro"])
    cmd.extend(["-w", DOCKER_CONTAINER_SNAPSHOT_DIR])

    if allowed_provider_env:
        for key, value in allowed_provider_env.items():
            if key in {"COUNCIL_GUEST", "JURY_GUEST"}:
                raise ValueError(
                    f"Refusing to inject '{key}' into Docker reviewer env; "
                    "Council sets guest guards itself for child processes."
                )
            cmd.extend(["-e", f"{key}={value}"])

    cmd.append(image)
    cmd.extend(inner_command)
    return cmd


def resolve_council_scripts(council_dir: Path) -> tuple[Path, Path]:
    """Return (runner.py, ask.py) paths from a pinned chaseai-yt/council checkout."""
    scripts_dir = council_dir.resolve() / "skills" / "council" / "scripts"
    runner_path = scripts_dir / "runner.py"
    ask_path = scripts_dir / "ask.py"
    if not runner_path.is_file():
        raise FileNotFoundError(f"Council runner.py not found at '{runner_path}'.")
    if not ask_path.is_file():
        raise FileNotFoundError(f"Council ask.py not found at '{ask_path}'.")
    return runner_path, ask_path


def verify_pinned_council_commit(
    council_dir: Path,
    *,
    expected_commit: str = PINNED_COUNCIL_COMMIT,
) -> str:
    """Verify the local Council checkout is pinned to the exact expected Git commit SHA."""
    git_exe = shutil.which("git")
    if git_exe is None:
        raise RuntimeError("git binary not found on PATH; cannot verify pinned Council commit.")
    resolved = council_dir.resolve()
    if not resolved.is_dir():
        raise FileNotFoundError(f"Council checkout directory not found: '{resolved}'.")

    env: dict[str, str] = {"GIT_CONFIG_NOSYSTEM": "1"}
    for key in ("PATH", "SYSTEMROOT", "COMSPEC", "WINDIR", "TMP", "TEMP"):
        val = os.environ.get(key)
        if val is not None:
            env[key] = val

    proc = subprocess.run(
        [git_exe, "-C", str(resolved), "rev-parse", "HEAD"],
        env=env,
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(
            f"Failed to read git HEAD of Council checkout '{resolved}': "
            f"{(proc.stderr or proc.stdout).strip()}"
        )
    actual = proc.stdout.strip().lower()
    expected = expected_commit.strip().lower()
    if not expected or (actual != expected and not actual.startswith(expected)):
        raise RuntimeError(
            f"Council commit mismatch at '{resolved}': expected '{expected}', got '{actual}'."
        )
    return actual


def default_host_for(provider: str) -> str:
    """Select a distinct valid Council --host for the given reviewer provider."""
    prov = provider.lower()
    if prov == "codex":
        return "gemini"
    if prov == "gemini":
        return "codex"
    if prov == "claude":
        return "codex"
    raise ValueError(f"Unsupported provider '{provider}'.")


@dataclass(frozen=True, slots=True)
class CouncilInvocationPlan:
    """Stateless CLI command plan for a single Council review or blind pass."""

    round_num: int
    phase: str  # "review" | "blind_pass"
    provider: str
    host: str
    command: tuple[str, ...]
    cwd: Path
    artifacts_dir: Path
    feedback_file: Path | None
    feedback: str
    requested_model: str | None = None
    docker_mode: bool = False
    docker_image: str | None = None
    container_out_dir: str | None = None


class OrchestratorController:
    """Controls tiered routing, call/token budgets, stateless rounds, and concurrency locks."""

    def __init__(
        self,
        *,
        council_dir: Path | None = None,
        council_runner_path: Path | None = None,
        council_ask_path: Path | None = None,
        pinned_council_commit: str = PINNED_COUNCIL_COMMIT,
        budget: BudgetConfig,
        lock_file: Path,
        verify_commit: bool = True,
        docker_mode: bool = False,
        docker_image: str = DEFAULT_DOCKER_IMAGE,
    ) -> None:
        self.council_dir = council_dir
        self._council_runner_path = council_runner_path
        self._council_ask_path = council_ask_path
        self.pinned_council_commit = pinned_council_commit
        self.budget = budget
        self.lock_file = lock_file
        self.verify_commit = verify_commit
        self.docker_mode = docker_mode
        self.docker_image = docker_image
        self._external_calls_used = 0
        self._total_tokens_used = 0
        self._commit_verified = False

    @property
    def council_runner_path(self) -> Path | None:
        if self._council_runner_path is not None:
            return self._council_runner_path
        if self.council_dir is not None:
            runner, _ = resolve_council_scripts(self.council_dir)
            return runner
        return None

    @property
    def council_ask_path(self) -> Path | None:
        if self._council_ask_path is not None:
            return self._council_ask_path
        if self.council_dir is not None:
            _, ask = resolve_council_scripts(self.council_dir)
            return ask
        return None

    @property
    def external_calls_used(self) -> int:
        return self._external_calls_used

    @property
    def total_tokens_used(self) -> int:
        return self._total_tokens_used

    def record_usage(self, usage: TokenUsage) -> int:
        """Record observed token usage against the hard per-task token cap."""
        self._total_tokens_used += usage.total_tokens
        return self._total_tokens_used

    def _ensure_commit_verified(self) -> None:
        if self.docker_mode or not self.verify_commit or self._commit_verified:
            return
        if self.council_dir is None:
            return
        verify_pinned_council_commit(
            self.council_dir,
            expected_commit=self.pinned_council_commit,
        )
        self._commit_verified = True

    def _check_budget_and_policy(
        self,
        *,
        snapshot: SnapshotResult,
        provider: str,
        confidential: bool,
    ) -> str:
        prov = provider.lower()
        if prov not in SUPPORTED_PROVIDERS:
            raise ValueError(
                f"Unsupported provider '{provider}'. Expected one of {SUPPORTED_PROVIDERS}."
            )
        if self.docker_mode and prov not in DOCKER_SUPPORTED_PROVIDERS:
            raise ValueError(
                f"Provider '{provider}' is not supported in --docker mode. "
                f"Linux reviewer image supports {DOCKER_SUPPORTED_PROVIDERS} only."
            )
        if self.budget.tier is Tier.T1:
            raise RuntimeError("Tier T1 forbids external Council reviewer calls.")
        if self._external_calls_used >= self.budget.max_external_calls:
            raise RuntimeError(
                f"External call budget exhausted "
                f"({self._external_calls_used}/{self.budget.max_external_calls}) "
                f"for tier {self.budget.tier.value}."
            )
        if self._total_tokens_used >= self.budget.max_total_tokens:
            raise RuntimeError(
                f"Token budget exhausted "
                f"({self._total_tokens_used}/{self.budget.max_total_tokens}) "
                f"for tier {self.budget.tier.value}."
            )
        if confidential and prov == "gemini":
            raise PermissionError(
                "Gemini is blocked for confidential specifications under its current "
                "web-search/helper-agent permission model."
            )
        if not snapshot.spec_path.resolve().is_relative_to(snapshot.snapshot_dir.resolve()):
            raise ValueError("Snapshot spec_path escapes snapshot_dir.")
        return prov

    def _validate_artifacts_dir(self, artifacts_dir: Path, snapshot: SnapshotResult) -> Path:
        resolved_artifacts = artifacts_dir.resolve()
        resolved_snap = snapshot.snapshot_dir.resolve()
        if resolved_artifacts == resolved_snap or resolved_artifacts.is_relative_to(resolved_snap):
            raise ValueError("artifacts_dir must reside strictly outside snapshot_dir.")
        resolved_artifacts.mkdir(parents=True, exist_ok=True)
        return resolved_artifacts

    def build_review_command(
        self,
        *,
        snapshot: SnapshotResult,
        provider: str,
        round_num: int,
        ledger: StateLedger,
        artifacts_dir: Path,
        host: str | None = None,
        confidential: bool = True,
        blind_pass_summary: str | None = None,
        model: str | None = None,
        effort: str | None = None,
        timeout_seconds: int | None = None,
        cli_override: Path | None = None,
    ) -> CouncilInvocationPlan:
        """Build a stateless `runner.py review` command matching upstream Council's exact CLI."""
        self._ensure_commit_verified()
        prov = self._check_budget_and_policy(
            snapshot=snapshot,
            provider=provider,
            confidential=confidential,
        )
        resolved_host = (host or default_host_for(prov)).lower()
        if resolved_host not in SUPPORTED_PROVIDERS:
            raise ValueError(f"Unsupported host '{resolved_host}'.")
        if resolved_host == prov:
            raise ValueError(
                f"Council --host ('{resolved_host}') must differ from --reviewer ('{prov}')."
            )

        resolved_artifacts = self._validate_artifacts_dir(artifacts_dir, snapshot)
        feedback = ledger.build_stateless_feedback(
            current_spec_hash=snapshot.spec_hash,
            blind_pass_summary=blind_pass_summary,
            snapshot_files=snapshot.copied_files,
        )
        feedback_filename = f"feedback_round_{round_num}.md"
        feedback_file = resolved_artifacts / feedback_filename
        feedback_file.write_text(feedback + "\n", encoding="utf-8")

        if self.docker_mode:
            spec_rel = (
                snapshot.spec_path.resolve()
                .relative_to(snapshot.snapshot_dir.resolve())
                .as_posix()
            )
            python_exe = "python3"
            runner_str = f"{DOCKER_CONTAINER_COUNCIL_DIR}/skills/council/scripts/runner.py"
            repo_arg = DOCKER_CONTAINER_SNAPSHOT_DIR
            plan_arg = f"{DOCKER_CONTAINER_SNAPSHOT_DIR}/{spec_rel}"
            artifacts_arg = DOCKER_CONTAINER_OUT_DIR
            feedback_arg = f"{DOCKER_CONTAINER_OUT_DIR}/{feedback_filename}"
        else:
            runner_path = self.council_runner_path
            python_exe = sys.executable
            runner_str = str(runner_path) if runner_path is not None else "runner.py"
            repo_arg = str(snapshot.snapshot_dir)
            plan_arg = str(snapshot.spec_path)
            artifacts_arg = str(resolved_artifacts)
            feedback_arg = str(feedback_file)

        # Exact upstream runner.py contract: positional `review`, required `--host`,
        # `--feedback` as UTF-8 file path, `--artifacts` outside repo, never `--resume`.
        cmd: list[str] = [
            python_exe,
            runner_str,
            "review",
            "--host",
            resolved_host,
            "--reviewer",
            prov,
            "--repo",
            repo_arg,
            "--plan",
            plan_arg,
            "--artifacts",
            artifacts_arg,
            "--feedback",
            feedback_arg,
        ]
        if model:
            cmd.extend(["--model", model])
        if effort:
            cmd.extend(["--effort", effort])
        if timeout_seconds is not None:
            cmd.extend(["--timeout", str(timeout_seconds)])
        if cli_override is not None:
            cmd.extend(["--cli", str(cli_override)])

        self._external_calls_used += 1
        return CouncilInvocationPlan(
            round_num=round_num,
            phase="review",
            provider=prov,
            host=resolved_host,
            command=tuple(cmd),
            cwd=snapshot.snapshot_dir,
            artifacts_dir=resolved_artifacts,
            feedback_file=feedback_file,
            feedback=feedback,
            requested_model=model,
            docker_mode=self.docker_mode,
            docker_image=self.docker_image if self.docker_mode else None,
            container_out_dir=DOCKER_CONTAINER_OUT_DIR if self.docker_mode else None,
        )

    def build_blind_pass_command(
        self,
        *,
        snapshot: SnapshotResult,
        provider: str,
        artifacts_dir: Path,
        host: str | None = None,
        confidential: bool = True,
        model: str | None = None,
        effort: str | None = None,
        timeout_seconds: int = 600,
    ) -> CouncilInvocationPlan:
        """Build a standalone `ask.py` Tier-3 Blind Risk Pass command."""
        self._ensure_commit_verified()
        prov = self._check_budget_and_policy(
            snapshot=snapshot,
            provider=provider,
            confidential=confidential,
        )
        if self.budget.tier is not Tier.T3:
            raise RuntimeError(
                f"Blind Risk Pass is reserved for Tier T3 (current tier: {self.budget.tier.value})."
            )
        resolved_host = (host or default_host_for(prov)).lower()
        if resolved_host not in SUPPORTED_PROVIDERS:
            raise ValueError(f"Unsupported host '{resolved_host}'.")

        resolved_artifacts = self._validate_artifacts_dir(artifacts_dir, snapshot)
        spec_text = snapshot.spec_path.read_text(encoding="utf-8")
        spec_rel = (
            snapshot.spec_path.resolve()
            .relative_to(snapshot.snapshot_dir.resolve())
            .as_posix()
        )
        manifest_lines = "\n".join(f"- {p}" for p in sorted(snapshot.copied_files))
        brief_text = (
            "You are performing an independent BLIND RISK PASS on a technical specification.\n"
            "Do not assume the spec is safe or complete. Identify concrete architectural, "
            "security, multi-tenant isolation, concurrency, idempotency, or data-integrity flaws.\n"
            "Do not invent defects if the specification is sound.\n\n"
            f"SPEC PATH: {spec_rel}\n"
            f"SPEC SHA-256: {snapshot.spec_hash}\n"
            f"SNAPSHOT FILES ({len(snapshot.copied_files)}):\n{manifest_lines}\n\n"
            "Return a concise Markdown risk assessment followed by a fenced ```json block "
            "containing a JSON array of objects with EXACTLY these 5 string keys "
            '(use `[]` if there are no material defects): '
            '{"id":"BLIND-1","severity":"high|medium|low","path":"<spec path>",'
            '"evidence":"<concrete failure scenario>","fix":"<actionable fix>"}.\n\n'
            "<specification>\n"
            f"{spec_text}\n"
            "</specification>\n"
        )
        brief_file = resolved_artifacts / "blind_brief.md"
        brief_file.write_text(brief_text, encoding="utf-8")
        blind_run_dir = resolved_artifacts / "blind_pass_run"

        if self.docker_mode:
            python_exe = "python3"
            ask_str = f"{DOCKER_CONTAINER_COUNCIL_DIR}/skills/council/scripts/ask.py"
            brief_arg = f"{DOCKER_CONTAINER_OUT_DIR}/blind_brief.md"
            run_dir_arg = f"{DOCKER_CONTAINER_OUT_DIR}/blind_pass_run"
            cwd_arg = DOCKER_CONTAINER_SNAPSHOT_DIR
        else:
            ask_path = self.council_ask_path
            python_exe = sys.executable
            ask_str = str(ask_path) if ask_path is not None else "ask.py"
            brief_arg = str(brief_file)
            run_dir_arg = str(blind_run_dir)
            cwd_arg = str(snapshot.snapshot_dir)

        cmd: list[str] = [
            python_exe,
            ask_str,
            prov,
            "--standalone",
            "--host",
            resolved_host,
            "--brief",
            brief_arg,
            "--run-dir",
            run_dir_arg,
            "--cwd",
            cwd_arg,
            "--timeout",
            str(timeout_seconds),
        ]
        if model:
            cmd.extend(["--model", model])
        if effort:
            cmd.extend(["--effort", effort])

        self._external_calls_used += 1
        return CouncilInvocationPlan(
            round_num=0,
            phase="blind_pass",
            provider=prov,
            host=resolved_host,
            command=tuple(cmd),
            cwd=snapshot.snapshot_dir,
            artifacts_dir=resolved_artifacts,
            feedback_file=brief_file,
            feedback=brief_text,
            requested_model=model,
            docker_mode=self.docker_mode,
            docker_image=self.docker_image if self.docker_mode else None,
            container_out_dir=DOCKER_CONTAINER_OUT_DIR if self.docker_mode else None,
        )

    def _read_lock_pid(self) -> int | None:
        try:
            text = self.lock_file.read_text(encoding="utf-8").strip()
        except OSError:
            return None
        if not text:
            return None
        try:
            payload = json.loads(text)
            if isinstance(payload, dict) and isinstance(payload.get("pid"), int):
                return int(payload["pid"])
        except ValueError:
            pass
        match = re.search(r"pid=(\d+)", text)
        return int(match.group(1)) if match else None

    @contextmanager
    def acquire_review_lock(self) -> Iterator[None]:
        """Prevent simultaneous reviews with automatic stale-PID recovery."""
        self.lock_file.parent.mkdir(parents=True, exist_ok=True)
        for attempt in range(2):
            try:
                fd = os.open(str(self.lock_file), os.O_CREAT | os.O_EXCL | os.O_WRONLY)
                break
            except FileExistsError as exc:
                existing_pid = self._read_lock_pid()
                if attempt == 0 and (existing_pid is None or not _is_pid_alive(existing_pid)):
                    self.lock_file.unlink(missing_ok=True)
                    continue
                raise RuntimeError(
                    f"Concurrent review lock active at '{self.lock_file}' "
                    f"(pid={existing_pid}). Wait for the active review to finish."
                ) from exc
        else:
            raise RuntimeError(f"Unable to acquire review lock at '{self.lock_file}'.")

        try:
            payload = json.dumps({"pid": os.getpid(), "created_at": time.time()}) + "\n"
            os.write(fd, payload.encode("utf-8"))
            os.close(fd)
            yield
        finally:
            self.lock_file.unlink(missing_ok=True)

    def execute_plan(
        self,
        plan: CouncilInvocationPlan,
        *,
        isolated_home: Path,
        allowed_provider_env: dict[str, str] | None = None,
        stage_auth: bool = False,
        host_home: Path | None = None,
        timeout_seconds: int = 600,
    ) -> subprocess.CompletedProcess[str]:
        """Execute a Council plan inside an isolated minimal env (or Docker container) and lock."""
        if plan.docker_mode:
            image = plan.docker_image or self.docker_image
            verify_docker_image_available(image)
            docker_exe = shutil.which("docker")
            if docker_exe is None:
                raise RuntimeError("docker binary not found on PATH; cannot run --docker mode.")

            staged_auth_dir: Path | None = None
            if stage_auth:
                staged_auth_dir = stage_docker_auth_dir(
                    plan.provider,
                    auth_dir=isolated_home / "docker_auth" / plan.provider,
                    host_home=host_home,
                )

            docker_cmd = build_docker_run_command(
                image=image,
                snapshot_dir=plan.cwd,
                artifacts_dir=plan.artifacts_dir,
                inner_command=plan.command,
                auth_dir=staged_auth_dir,
                allowed_provider_env=allowed_provider_env,
                docker_executable=docker_exe,
            )
            docker_env = build_docker_host_env()
            with self.acquire_review_lock():
                return subprocess.run(
                    docker_cmd,
                    cwd=plan.artifacts_dir,
                    env=docker_env,
                    capture_output=True,
                    text=True,
                    timeout=timeout_seconds,
                    check=False,
                )

        council_home = stage_council_home(isolated_home / ".council")
        provider_env: dict[str, str] = {}
        if stage_auth:
            provider_env.update(
                stage_provider_auth(
                    plan.provider,
                    isolated_home=isolated_home,
                    host_home=host_home,
                )
            )
        if allowed_provider_env:
            provider_env.update(allowed_provider_env)

        env = build_minimal_env(
            isolated_home=isolated_home,
            allowed_provider_env=provider_env or None,
            council_home=council_home,
        )
        with self.acquire_review_lock():
            return subprocess.run(
                list(plan.command),
                cwd=plan.cwd,
                env=env,
                capture_output=True,
                text=True,
                timeout=timeout_seconds,
                check=False,
            )

    def parse_review_result(
        self,
        plan: CouncilInvocationPlan,
        proc: subprocess.CompletedProcess[str],
    ) -> CouncilReviewOutcome:
        """Parse `<run_dir>/result.json` produced by `runner.py review`."""
        run_dir = self._locate_runner_artifacts_dir(
            plan.artifacts_dir,
            proc.stdout,
            container_out_dir=plan.container_out_dir,
        )
        result_path = (run_dir / "result.json") if run_dir is not None else None

        if result_path is None or not result_path.is_file():
            err_msg = (proc.stderr or proc.stdout).strip() or f"runner.py exited {proc.returncode}"
            return CouncilReviewOutcome(
                status="failed",
                verdict=None,
                summary="",
                findings=(),
                coverage=(),
                limitations=(),
                provider=plan.provider,
                model="unknown",
                usage=TokenUsage(),
                elapsed_seconds=0.0,
                session_id=None,
                artifacts_dir=run_dir,
                result_path=None,
                exit_code=proc.returncode,
                error=err_msg,
                rate_limit_failure=_looks_like_rate_limit(err_msg, proc.stderr, proc.stdout),
            )

        record = json.loads(result_path.read_text(encoding="utf-8"))
        usage = TokenUsage.from_raw(record.get("usage"))
        self.record_usage(usage)

        model = self._extract_model_name(record, fallback=plan.requested_model)
        status = str(record.get("status", "failed"))
        error = str(record["error"]) if record.get("error") else None
        elapsed = float(record.get("elapsed_seconds") or 0.0)
        session_id = str(record["session_id"]) if record.get("session_id") else None

        if status != "completed":
            stderr_file = run_dir / "stderr.txt" if run_dir is not None else None
            child_stderr = (
                stderr_file.read_text(encoding="utf-8", errors="replace")
                if stderr_file is not None and stderr_file.is_file()
                else ""
            )
            return CouncilReviewOutcome(
                status=status,
                verdict=None,
                summary="",
                findings=(),
                coverage=(),
                limitations=(),
                provider=str(record.get("provider", plan.provider)),
                model=model,
                usage=usage,
                elapsed_seconds=elapsed,
                session_id=session_id,
                artifacts_dir=run_dir,
                result_path=result_path,
                exit_code=proc.returncode,
                error=error or f"runner.py status={status} (exit={proc.returncode})",
                rate_limit_failure=_looks_like_rate_limit(error, proc.stderr, child_stderr),
            )

        response = record.get("response")
        if not isinstance(response, dict):
            raise ValueError(f"Missing response object in '{result_path}'.")

        verdict = Verdict(str(response["verdict"]).upper())
        raw_findings = response.get("findings", [])
        if not isinstance(raw_findings, list):
            raise ValueError(f"Invalid findings list in '{result_path}'.")
        findings = tuple(CouncilFinding.from_raw(dict(item)) for item in raw_findings)
        coverage = tuple(str(x) for x in response.get("coverage", []))
        limitations = tuple(str(x) for x in response.get("limitations", []))

        return CouncilReviewOutcome(
            status="completed",
            verdict=verdict,
            summary=str(response.get("summary", "")),
            findings=findings,
            coverage=coverage,
            limitations=limitations,
            provider=str(record.get("provider", plan.provider)),
            model=model,
            usage=usage,
            elapsed_seconds=elapsed,
            session_id=session_id,
            artifacts_dir=run_dir,
            result_path=result_path,
            exit_code=proc.returncode,
            error=None,
            rate_limit_failure=False,
        )

    def parse_ask_result(
        self,
        plan: CouncilInvocationPlan,
        proc: subprocess.CompletedProcess[str],
    ) -> CouncilAskOutcome:
        """Parse single-line JSON output and answer file produced by `ask.py`."""
        payload = self._parse_last_json_object(proc.stdout)
        if payload is None:
            err_msg = (proc.stderr or proc.stdout).strip() or f"ask.py exited {proc.returncode}"
            return CouncilAskOutcome(
                ok=False,
                seat=plan.provider,
                answer_text="",
                answer_path=None,
                model="unknown",
                usage=TokenUsage(),
                elapsed_seconds=0.0,
                verdict=None,
                run_dir=None,
                exit_code=proc.returncode,
                error=err_msg,
                rate_limit_failure=_looks_like_rate_limit(err_msg, proc.stderr, proc.stdout),
            )

        usage = TokenUsage.from_raw(payload.get("usage"))
        self.record_usage(usage)

        answer_raw = payload.get("answer") or payload.get("partial_answer")
        answer_path = (
            self._remap_artifact_path(
                str(answer_raw),
                artifacts_root=plan.artifacts_dir,
                container_out_dir=plan.container_out_dir,
            )
            if answer_raw
            else None
        )
        answer_text = (
            answer_path.read_text(encoding="utf-8", errors="replace")
            if answer_path is not None and answer_path.is_file()
            else ""
        )
        run_dir = (
            self._remap_artifact_path(
                str(payload["run_dir"]),
                artifacts_root=plan.artifacts_dir,
                container_out_dir=plan.container_out_dir,
            )
            if payload.get("run_dir")
            else None
        )
        error = str(payload["error"]) if payload.get("error") else None
        ok = bool(payload.get("ok")) and proc.returncode == 0
        raw_model = payload.get("model")
        model = (
            str(raw_model).strip()
            if isinstance(raw_model, str) and raw_model.strip()
            else (plan.requested_model or "CLI default (unresolved)")
        )
        verdict = str(payload["verdict"]) if payload.get("verdict") else None
        elapsed = float(payload.get("seconds") or 0.0)

        return CouncilAskOutcome(
            ok=ok,
            seat=str(payload.get("seat", plan.provider)),
            answer_text=answer_text,
            answer_path=answer_path,
            model=model,
            usage=usage,
            elapsed_seconds=elapsed,
            verdict=verdict,
            run_dir=run_dir,
            exit_code=proc.returncode,
            error=error,
            rate_limit_failure=_looks_like_rate_limit(error, proc.stderr),
        )

    @staticmethod
    def _remap_artifact_path(
        raw_path: str,
        *,
        artifacts_root: Path,
        container_out_dir: str | None = None,
    ) -> Path | None:
        """Translate container `/workspace/out/...` paths safely back to host `artifacts_root`."""
        if container_out_dir:
            prefix = container_out_dir.rstrip("/")
            normalized = raw_path.replace("\\", "/")
            if normalized == prefix:
                return artifacts_root.resolve()
            if normalized.startswith(prefix + "/"):
                rel = normalized[len(prefix) + 1 :]
                resolved_root = artifacts_root.resolve()
                candidate = (resolved_root / rel).resolve()
                if candidate.is_relative_to(resolved_root):
                    return candidate
                return None
            return None
        return Path(raw_path)

    @classmethod
    def _locate_runner_artifacts_dir(
        cls,
        artifacts_root: Path,
        stdout: str,
        *,
        container_out_dir: str | None = None,
    ) -> Path | None:
        # runner.py prints a single-line JSON banner with {"artifacts": "..."} first.
        for line in stdout.splitlines():
            stripped = line.strip()
            if not stripped.startswith("{"):
                continue
            try:
                banner = json.loads(stripped)
            except ValueError:
                continue
            if isinstance(banner, dict) and isinstance(banner.get("artifacts"), str):
                candidate = cls._remap_artifact_path(
                    banner["artifacts"],
                    artifacts_root=artifacts_root,
                    container_out_dir=container_out_dir,
                )
                if candidate is not None and candidate.is_dir():
                    return candidate
        if artifacts_root.is_dir():
            claudex_dirs = sorted(
                (
                    p
                    for p in artifacts_root.iterdir()
                    if p.is_dir() and p.name.startswith("claudex-")
                ),
                key=lambda p: p.stat().st_mtime,
                reverse=True,
            )
            if claudex_dirs:
                return claudex_dirs[0]
        return None

    @staticmethod
    def _parse_last_json_object(stdout: str) -> dict[str, Any] | None:
        for line in reversed(stdout.splitlines()):
            stripped = line.strip()
            if not stripped.startswith("{"):
                continue
            try:
                obj = json.loads(stripped)
            except ValueError:
                continue
            if isinstance(obj, dict):
                return obj
        return None

    @staticmethod
    def _extract_model_name(
        record: dict[str, Any],
        *,
        fallback: str | None = None,
    ) -> str:
        observed = record.get("observed_models")
        if isinstance(observed, list) and observed and isinstance(observed[0], str):
            return observed[0]
        for key in ("effective_model", "requested_model"):
            val = record.get(key)
            if isinstance(val, str) and val.strip():
                return val.strip()
        if fallback and fallback.strip():
            return fallback.strip()
        return "CLI default (unresolved)"


def extract_blind_findings(answer_text: str) -> list[dict[str, Any]]:
    """Best-effort extraction of strict 5-field JSON findings from a Blind Risk Pass answer."""
    blocks = re.findall(r"```json\s*(.*?)```", answer_text, flags=re.DOTALL | re.IGNORECASE)
    for block in reversed(blocks):
        try:
            parsed = json.loads(block.strip())
        except ValueError:
            continue
        items = parsed.get("findings") if isinstance(parsed, dict) else parsed
        if not isinstance(items, list):
            continue
        valid: list[dict[str, Any]] = []
        for item in items:
            if not isinstance(item, dict):
                continue
            try:
                CouncilFinding.from_raw(item)
            except ValueError:
                continue
            valid.append(item)
        if valid or items == []:
            return valid
    return []
