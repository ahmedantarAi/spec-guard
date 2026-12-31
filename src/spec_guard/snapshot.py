"""Hardened disposable snapshot builder with filesystem escape & secret guards."""

from __future__ import annotations

import fnmatch
import hashlib
import os
import shutil
import stat
import subprocess
import sys
import tempfile
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

FILE_ATTRIBUTE_REPARSE_POINT = 0x0400

DEFAULT_DENY_PATTERNS: tuple[str, ...] = (
    ".env",
    ".env.*",
    "*.pem",
    "*.key",
    "*.p12",
    "*.pfx",
    "*.jks",
    "*.keystore",
    "*.kdbx",
    "*.token",
    "id_rsa*",
    "id_ed25519*",
    "id_ecdsa*",
    ".git",
    ".git/*",
    "**/.git",
    "**/.git/*",
    ".ssh",
    ".ssh/*",
    ".aws",
    ".aws/*",
    ".kube",
    ".kube/*",
    ".codex",
    ".codex/*",
    ".claude",
    ".claude/*",
    ".gemini",
    ".gemini/*",
    ".npmrc",
    ".pypirc",
    ".netrc",
    "*.sqlite",
    "*.sqlite-*",
    "*.db",
    "*.db-*",
    "*credentials*.json",
    "*secrets*.yaml",
    "*secrets*.yml",
    "*secrets*.json",
)

DEFAULT_SKIP_DIRS: frozenset[str] = frozenset(
    {
        "node_modules",
        ".venv",
        "venv",
        "__pycache__",
        ".mypy_cache",
        ".pytest_cache",
        ".ruff_cache",
        ".vendor",
        ".runs",
        "dist",
        "build",
    }
)

_SAFE_SUBPROCESS_ENV_KEYS: tuple[str, ...] = (
    "PATH",
    "PATHEXT",
    "SYSTEMROOT",
    "COMSPEC",
    "WINDIR",
    "LANG",
    "LC_ALL",
)


class SnapshotSecurityError(RuntimeError):
    """Raised when a snapshot input violates the trust boundary."""


@dataclass(frozen=True, slots=True)
class SnapshotResult:
    """Metadata for a verified, sanitized disposable snapshot."""

    snapshot_dir: Path
    spec_path: Path
    spec_hash: str
    copied_files: tuple[str, ...]
    gitleaks_checked: bool


def _is_reparse_point_or_symlink(path: Path) -> bool:
    """Detect POSIX symlinks as well as Windows junctions and reparse points."""
    if path.is_symlink():
        return True
    try:
        st = os.lstat(path)
    except OSError as exc:
        raise SnapshotSecurityError(f"Unable to lstat path '{path}': {exc}") from exc
    if stat.S_ISLNK(st.st_mode):
        return True
    file_attrs = getattr(st, "st_file_attributes", 0)
    return bool(file_attrs & FILE_ATTRIBUTE_REPARSE_POINT)


def _matches_any(
    rel_posix: str,
    name: str,
    patterns: tuple[str, ...],
    *,
    case_insensitive: bool = False,
) -> bool:
    rel_target = rel_posix.lower() if case_insensitive else rel_posix
    name_target = name.lower() if case_insensitive else name
    for pattern in patterns:
        pat = pattern.lower() if case_insensitive else pattern
        if fnmatch.fnmatchcase(rel_target, pat) or fnmatch.fnmatchcase(name_target, pat):
            return True
    return False


def _should_skip_unmatched_dir(
    *,
    rel_dir: str,
    dirname: str,
    spec_rel_posix: str,
    allow_patterns: tuple[str, ...],
    skip_dirs: frozenset[str],
) -> bool:
    """Skip heavy dependency/build folders unless explicitly targeted by spec or allowlist."""
    if dirname not in skip_dirs:
        return False
    prefix = f"{rel_dir}/"
    if spec_rel_posix == rel_dir or spec_rel_posix.startswith(prefix):
        return False
    rel_lower = rel_dir.lower()
    dir_lower = dirname.lower()
    for pat in allow_patterns:
        norm = pat.replace("\\", "/").lstrip("./").lower()
        if (
            norm in (rel_lower, dir_lower)
            or norm.startswith(f"{rel_lower}/")
            or norm.startswith(f"{dir_lower}/")
        ):
            return False
    return True


def _rmtree_force(path: Path) -> None:
    """Remove a directory tree cleanly on Windows even with read-only .git objects."""

    def _clear_readonly_and_retry(
        func: Callable[..., Any],
        target: str,
        _exc: Any,
    ) -> None:
        os.chmod(target, stat.S_IWRITE | stat.S_IREAD)
        func(target)

    if sys.version_info >= (3, 12):
        shutil.rmtree(path, onexc=_clear_readonly_and_retry)
    else:
        shutil.rmtree(path, onerror=_clear_readonly_and_retry)


def _minimal_tool_env(isolated_home: Path) -> dict[str, str]:
    """Construct a minimal environment for snapshot helper binaries (git, gitleaks)."""
    isolated_home.mkdir(parents=True, exist_ok=True)
    tmp_dir = isolated_home / "tmp"
    tmp_dir.mkdir(parents=True, exist_ok=True)
    env: dict[str, str] = {
        "HOME": str(isolated_home),
        "USERPROFILE": str(isolated_home),
        "TMP": str(tmp_dir),
        "TEMP": str(tmp_dir),
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_AUTHOR_NAME": "spec-guard",
        "GIT_AUTHOR_EMAIL": "spec-guard@local",
        "GIT_COMMITTER_NAME": "spec-guard",
        "GIT_COMMITTER_EMAIL": "spec-guard@local",
    }
    for key in _SAFE_SUBPROCESS_ENV_KEYS:
        val = os.environ.get(key)
        if val is not None:
            env[key] = val
    return env


def _validate_ancestors(path: Path, approved_root: Path) -> None:
    """Ensure no path component between approved_root and path is a symlink/junction."""
    current = path
    while True:
        if _is_reparse_point_or_symlink(current):
            raise SnapshotSecurityError(
                f"Rejected symlink/reparse point in path hierarchy: '{current}'"
            )
        if current == approved_root:
            break
        parent = current.parent
        if parent == current:
            raise SnapshotSecurityError(
                f"Path '{path}' is not contained within approved root '{approved_root}'."
            )
        current = parent


def compute_sha256(file_path: Path) -> str:
    digest = hashlib.sha256()
    with file_path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


class SnapshotBuilder:
    """Copies allowlisted files into a fresh git repo and enforces trust boundaries."""

    def __init__(
        self,
        *,
        deny_patterns: tuple[str, ...] = DEFAULT_DENY_PATTERNS,
        skip_dirs: frozenset[str] = DEFAULT_SKIP_DIRS,
        allow_submodules: bool = False,
        run_gitleaks: bool = True,
        init_fresh_git: bool = True,
    ) -> None:
        self.deny_patterns = deny_patterns
        self.skip_dirs = skip_dirs
        self.allow_submodules = allow_submodules
        self.run_gitleaks = run_gitleaks
        self.init_fresh_git = init_fresh_git

    def build(
        self,
        *,
        source_root: Path,
        spec_relative_path: str | Path,
        allow_patterns: list[str] | tuple[str, ...],
        output_dir: Path,
    ) -> SnapshotResult:
        if not allow_patterns:
            raise SnapshotSecurityError(
                "allow_patterns must contain at least one explicit pattern."
            )

        if _is_reparse_point_or_symlink(source_root):
            raise SnapshotSecurityError(
                f"Source root cannot be a symlink/junction: '{source_root}'"
            )

        approved_root = source_root.resolve(strict=True)
        if not approved_root.is_dir():
            raise SnapshotSecurityError(f"Source root is not a directory: '{approved_root}'")

        # Enforce that the requested spec path stays strictly inside approved_root.
        raw_spec = Path(spec_relative_path)
        if raw_spec.is_absolute():
            raise SnapshotSecurityError(
                f"spec_relative_path must be relative to source_root, got absolute: '{raw_spec}'"
            )
        candidate_spec = approved_root / raw_spec
        if not candidate_spec.exists():
            raise SnapshotSecurityError(f"Specification file not found: '{candidate_spec}'")
        _validate_ancestors(candidate_spec, approved_root)
        resolved_spec = candidate_spec.resolve(strict=True)
        if not resolved_spec.is_relative_to(approved_root):
            raise SnapshotSecurityError(
                f"Specification path escapes approved root: '{resolved_spec}'"
            )

        spec_rel_posix = resolved_spec.relative_to(approved_root).as_posix()
        if _matches_any(
            spec_rel_posix,
            resolved_spec.name,
            self.deny_patterns,
            case_insensitive=True,
        ):
            raise SnapshotSecurityError(f"Specification path matches deny list: '{spec_rel_posix}'")

        # Prepare clean output directory (handles read-only .git files on Windows).
        snapshot_dir = output_dir.resolve()
        if snapshot_dir == approved_root or approved_root.is_relative_to(snapshot_dir):
            raise SnapshotSecurityError("Snapshot output_dir cannot overlap source_root.")
        if snapshot_dir.exists():
            _rmtree_force(snapshot_dir)
        snapshot_dir.mkdir(parents=True, exist_ok=True)

        copied: list[str] = []
        allow_tuple = tuple(p.replace("\\", "/") for p in allow_patterns)

        for dirpath, dirnames, filenames in os.walk(approved_root, followlinks=False):
            current_dir = Path(dirpath)

            # Inspect subdirectories before descending.
            safe_dirnames: list[str] = []
            for dirname in sorted(dirnames):
                sub_path = current_dir / dirname
                rel_dir = sub_path.relative_to(approved_root).as_posix()

                if dirname == ".git":
                    if current_dir != approved_root and not self.allow_submodules:
                        raise SnapshotSecurityError(
                            f"Nested git repository/submodule rejected: '{sub_path}'"
                        )
                    continue

                if _should_skip_unmatched_dir(
                    rel_dir=rel_dir,
                    dirname=dirname,
                    spec_rel_posix=spec_rel_posix,
                    allow_patterns=allow_tuple,
                    skip_dirs=self.skip_dirs,
                ):
                    continue

                if _is_reparse_point_or_symlink(sub_path):
                    raise SnapshotSecurityError(
                        f"Symlink or Windows junction directory rejected: '{sub_path}'"
                    )

                if _matches_any(rel_dir, dirname, self.deny_patterns, case_insensitive=True):
                    continue
                safe_dirnames.append(dirname)
            dirnames[:] = safe_dirnames

            for filename in sorted(filenames):
                file_path = current_dir / filename
                rel_posix = file_path.relative_to(approved_root).as_posix()

                # Always reject symlinks/junctions anywhere in the scanned tree.
                if _is_reparse_point_or_symlink(file_path):
                    raise SnapshotSecurityError(
                        f"Symlink or reparse-point file rejected: '{file_path}'"
                    )

                if filename == ".git" and not self.allow_submodules:
                    raise SnapshotSecurityError(
                        f"Git submodule pointer file rejected: '{file_path}'"
                    )

                if _matches_any(rel_posix, filename, self.deny_patterns, case_insensitive=True):
                    continue

                is_spec = rel_posix == spec_rel_posix
                if not is_spec and not _matches_any(rel_posix, filename, allow_tuple):
                    continue

                resolved_file = file_path.resolve(strict=True)
                if not resolved_file.is_relative_to(approved_root):
                    raise SnapshotSecurityError(
                        f"Resolved file escapes approved root: '{resolved_file}'"
                    )

                dest_path = snapshot_dir / Path(rel_posix)
                dest_path.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(resolved_file, dest_path)
                copied.append(rel_posix)

        snapshot_spec = (snapshot_dir / Path(spec_rel_posix)).resolve(strict=True)
        if not snapshot_spec.is_relative_to(snapshot_dir):
            raise SnapshotSecurityError(
                f"Final snapshot spec path escapes snapshot_dir: '{snapshot_spec}'"
            )

        gitleaks_checked = False
        with tempfile.TemporaryDirectory(prefix="spec_guard_tool_home_") as tool_home:
            tool_env = _minimal_tool_env(Path(tool_home))
            if self.run_gitleaks:
                self._run_gitleaks_gate(snapshot_dir, tool_env)
                gitleaks_checked = True

            if self.init_fresh_git:
                self._init_fresh_git_repo(snapshot_dir, tool_env)

        return SnapshotResult(
            snapshot_dir=snapshot_dir,
            spec_path=snapshot_spec,
            spec_hash=compute_sha256(snapshot_spec),
            copied_files=tuple(sorted(copied)),
            gitleaks_checked=gitleaks_checked,
        )

    def _run_gitleaks_gate(self, snapshot_dir: Path, tool_env: dict[str, str]) -> None:
        exe = shutil.which("gitleaks")
        if exe is None:
            raise SnapshotSecurityError(
                "gitleaks binary not found on PATH (fail-closed secret gate)."
            )
        proc = subprocess.run(
            [exe, "detect", "--no-git", "--source", str(snapshot_dir), "--redact"],
            env=tool_env,
            capture_output=True,
            text=True,
            check=False,
        )
        if proc.returncode != 0:
            raise SnapshotSecurityError(
                f"gitleaks secret gate failed (exit={proc.returncode}): "
                f"{(proc.stderr or proc.stdout).strip()}"
            )

    def _init_fresh_git_repo(self, snapshot_dir: Path, tool_env: dict[str, str]) -> None:
        git_exe = shutil.which("git")
        if git_exe is None:
            raise SnapshotSecurityError("git binary not found on PATH.")
        subprocess.run(
            [git_exe, "init", "-q", "-b", "main"],
            cwd=snapshot_dir,
            env=tool_env,
            check=True,
            capture_output=True,
            text=True,
        )
        subprocess.run(
            [git_exe, "add", "."],
            cwd=snapshot_dir,
            env=tool_env,
            check=True,
            capture_output=True,
            text=True,
        )
        subprocess.run(
            [git_exe, "commit", "-q", "-m", "chore: sanitized spec-guard snapshot"],
            cwd=snapshot_dir,
            env=tool_env,
            check=True,
            capture_output=True,
            text=True,
        )
