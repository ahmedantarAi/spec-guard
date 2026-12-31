"""Offline unit tests for SnapshotBuilder trust boundary and secret guards."""

from __future__ import annotations

import os
import subprocess
from pathlib import Path

import pytest

from spec_guard.snapshot import SnapshotBuilder, SnapshotSecurityError


def test_snapshot_allowlist_deny_list_and_windows_rerun(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "SPEC.md").write_text("# Spec\n", encoding="utf-8")
    (repo / "notes.md").write_text("Allowed note\n", encoding="utf-8")
    (repo / "secret.txt").write_text("Not in allowlist\n", encoding="utf-8")
    (repo / ".ENV").write_text("SECRET_KEY=12345\n", encoding="utf-8")
    (repo / ".codex").mkdir()
    (repo / ".codex" / "config.toml").write_text("model = 'x'\n", encoding="utf-8")

    out = tmp_path / "snap"
    builder = SnapshotBuilder(run_gitleaks=False, init_fresh_git=True)
    result = builder.build(
        source_root=repo,
        spec_relative_path="SPEC.md",
        allow_patterns=["*.md", ".codex/*"],
        output_dir=out,
    )

    assert result.spec_path == (out / "SPEC.md").resolve()
    assert result.copied_files == ("SPEC.md", "notes.md")
    assert not (out / ".ENV").exists()
    assert not (out / ".codex").exists()
    assert not (out / "secret.txt").exists()
    assert (out / ".git").is_dir()
    assert len(result.spec_hash) == 64

    # Re-building into the same output dir containing a .git repo must succeed on Windows.
    result2 = builder.build(
        source_root=repo,
        spec_relative_path="SPEC.md",
        allow_patterns=["*.md"],
        output_dir=out,
    )
    assert result2.spec_hash == result.spec_hash


def test_snapshot_skips_unmatched_venv_with_symlink(tmp_path: Path) -> None:
    outside = tmp_path / "outside_pkg"
    outside.mkdir()
    (outside / "lib.py").write_text("print('hi')\n", encoding="utf-8")

    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "SPEC.md").write_text("# Spec\n", encoding="utf-8")
    venv_dir = repo / ".venv"
    venv_dir.mkdir()
    link = venv_dir / "linked"
    if os.name == "nt":
        subprocess.run(
            ["cmd", "/c", "mklink", "/J", str(link), str(outside)],
            check=True,
            capture_output=True,
            text=True,
        )
    else:
        link.symlink_to(outside, target_is_directory=True)

    builder = SnapshotBuilder(run_gitleaks=False, init_fresh_git=False)
    res = builder.build(
        source_root=repo,
        spec_relative_path="SPEC.md",
        allow_patterns=["SPEC.md"],
        output_dir=tmp_path / "snap",
    )
    assert res.copied_files == ("SPEC.md",)
    assert not (res.snapshot_dir / ".venv").exists()


def test_snapshot_rejects_spec_path_escape(tmp_path: Path) -> None:
    outside = tmp_path / "outside.md"
    outside.write_text("outside", encoding="utf-8")
    repo = tmp_path / "repo"
    repo.mkdir()

    builder = SnapshotBuilder(run_gitleaks=False, init_fresh_git=False)
    with pytest.raises(SnapshotSecurityError):
        builder.build(
            source_root=repo,
            spec_relative_path="../outside.md",
            allow_patterns=["*.md"],
            output_dir=tmp_path / "snap",
        )


def test_snapshot_rejects_nested_git_submodule(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "SPEC.md").write_text("# Spec\n", encoding="utf-8")
    nested = repo / "sub" / ".git"
    nested.mkdir(parents=True)

    builder = SnapshotBuilder(run_gitleaks=False, init_fresh_git=False)
    with pytest.raises(SnapshotSecurityError, match="Nested git"):
        builder.build(
            source_root=repo,
            spec_relative_path="SPEC.md",
            allow_patterns=["*.md"],
            output_dir=tmp_path / "snap",
        )


def test_snapshot_rejects_windows_junction_or_symlink(tmp_path: Path) -> None:
    outside = tmp_path / "outside_dir"
    outside.mkdir()
    (outside / "leak.md").write_text("TOP SECRET", encoding="utf-8")

    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "SPEC.md").write_text("# Spec\n", encoding="utf-8")

    link_path = repo / "linked"
    if os.name == "nt":
        subprocess.run(
            ["cmd", "/c", "mklink", "/J", str(link_path), str(outside)],
            check=True,
            capture_output=True,
            text=True,
        )
    else:
        link_path.symlink_to(outside, target_is_directory=True)

    builder = SnapshotBuilder(run_gitleaks=False, init_fresh_git=False)
    with pytest.raises(SnapshotSecurityError, match="junction|Symlink"):
        builder.build(
            source_root=repo,
            spec_relative_path="SPEC.md",
            allow_patterns=["*.md", "linked/*.md"],
            output_dir=tmp_path / "snap",
        )
