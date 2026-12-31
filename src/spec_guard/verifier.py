"""Three-level deterministic verifier with isolated minimal environment."""

from __future__ import annotations

import subprocess
import time
from pathlib import Path

from spec_guard.models import VerificationLevel, VerificationResult


def _sanitize_npm_command(command: list[str], level: VerificationLevel) -> list[str]:
    """Enforce --ignore-scripts on npm dependency-resolution checks."""
    if not command:
        raise ValueError("Verification command cannot be empty.")
    exe_name = Path(command[0]).name.lower()
    if (
        level is VerificationLevel.DEPENDENCY_RESOLUTION
        and exe_name in {"npm", "npm.cmd", "npm.exe"}
        and "--ignore-scripts" not in command
    ):
        return [*command, "--ignore-scripts"]
    return list(command)


class DeterministicVerifier:
    """Runs sandboxed verification checks without conflating resolution and runtime."""

    def __init__(self, *, isolated_home: Path, minimal_env: dict[str, str]) -> None:
        self.isolated_home = isolated_home
        self.minimal_env = dict(minimal_env)

    def run_level(
        self,
        *,
        level: VerificationLevel,
        command: list[str],
        cwd: Path,
        timeout_seconds: int = 120,
    ) -> VerificationResult:
        safe_cmd = _sanitize_npm_command(command, level)
        self.isolated_home.mkdir(parents=True, exist_ok=True)
        env = dict(self.minimal_env)
        env["HOME"] = str(self.isolated_home)
        env["USERPROFILE"] = str(self.isolated_home)

        notes: list[str] = []
        if level is VerificationLevel.DEPENDENCY_RESOLUTION:
            notes.append(
                "Dependency resolution proves version-constraint compatibility only; "
                "it does NOT establish runtime build or test correctness."
            )
        if safe_cmd != command:
            notes.append("Automatically appended --ignore-scripts for npm safety.")

        start = time.monotonic()
        proc = subprocess.run(
            safe_cmd,
            cwd=cwd,
            env=env,
            capture_output=True,
            text=True,
            timeout=timeout_seconds,
            check=False,
        )
        duration = round(time.monotonic() - start, 3)

        return VerificationResult(
            level=level,
            command=safe_cmd,
            exit_code=proc.returncode,
            passed=(proc.returncode == 0),
            stdout=proc.stdout,
            stderr=proc.stderr,
            duration_seconds=duration,
            sandbox_isolated=True,
            notes=notes,
        )
