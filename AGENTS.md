# AGENTS.md — Engineering Rules for Antigravity & Coding Agents

> **START HERE (Before Any Code Changes):** Read `docs/FULL_DESIGN_CONTEXT.md` (full v1→v3 reasoning, upstream `council` audit findings, cost analysis, and contested tradeoffs) and `docs/ANTIGRAVITY_REVIEW_BRIEF.md` (critical feasibility review instructions) before proposing or writing code.

Follow these non-negotiable rules whenever editing or extending this repository (`spec-guard`).

## 1. Architectural Boundaries
- **Do NOT fork or modify `chaseai-yt/council` internals.** Invoke Council only through its documented CLI interface (`runner.py` / `ask.py`) pinned to an exact Git commit SHA in config.
- **Keep sessions stateless.** Never pass `--resume` across review rounds. Always reconstruct `--feedback` solely from `state.jsonl`, the current `spec_hash`, and verified evidence artifacts.
- **Always use `mode=review`** for specification validation so Council does not trigger build-fix (`MAX_FIX_ROUNDS`) or code-inspection (`MAX_INSPECTION_ROUNDS`) loops.

## 2. Security & Privacy Wall (Fail-Closed)
- **Never inherit `os.environ`** when spawning reviewer or verifier subprocesses. Always build subprocess environments through `spec_guard.controller.build_minimal_env()`.
- **Reject filesystem escapes in `snapshot.py`:**
  - Reject any symbolic link (`Path.is_symlink()`).
  - Reject Windows junctions and reparse points (`FILE_ATTRIBUTE_REPARSE_POINT`).
  - Verify `resolved.is_relative_to(approved_root)` for every copied file **and** for the target `SPEC.md` path.
  - Reject nested `.git` directories and secret/config files (`.env*`, `*.pem`, `*.key`, credentials).
- **Never run npm dependency resolution without `--ignore-scripts`.**
- **Never test on proprietary/client repositories** until `python scripts/canary_test.py` passes and the synthetic pilot in `pilot/` is complete.

## 3. Data Integrity (Event-Backed JSONL)
- `state.jsonl` is **append-only**. Never mutate or overwrite prior lines when a finding's status changes — append a new event with incremented `seq` and a fresh `event_id`.
- Preserve the normalization boundary: Council's strict 5-field output (`id`, `severity`, `path`, `evidence`, `fix`) is converted externally into `NormalizedFinding` + `LedgerEvent`.
- Keep trailing-line crash recovery intact in `StateLedger.load_events()`.

## 4. Verification & Code Quality
- Pure Python 3.11+ standard library for core runtime (zero unnecessary third-party runtime dependencies).
- Before finishing any change, run:
  ```powershell
  python -m pytest -q
  ```
- Maintain strict type annotations (`from __future__ import annotations`) and keep unit tests 100% offline and deterministic.
