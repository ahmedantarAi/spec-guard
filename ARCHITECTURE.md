# Spec-Guard — External Multi-Model Plan Review Orchestrator (Architecture v3)

> **Status:** Approved v3 baseline (consensus across Gemini, Claude, and ChatGPT Round 2 audits).
> **Strategy:** External Python wrapper around an unmodified, commit-pinned `chaseai-yt/council` CLI — **no fork for v1**.

## 1. Core Architectural Principle

Separate **execution isolation**, **deterministic verification**, **event-backed state**, and **tiered routing** into a lightweight external wrapper outside `Council`. Never rely on conversational memory across review rounds; every review round must be 100% reproducible from its on-disk artifacts alone.

```text
                    SOURCE REPO
                         |
                         v
            +-------------------------+
            |   SPEC-GUARD WRAPPER    |
            +-------------------------+
             /           |           \
            v            v            v
     [Snapshot]     [Verifier]    [Event Ledger]
     Allowlist      3-Level       Append-only
     No symlinks    Sandbox       state.jsonl
     Fresh git      Minimal env   + Normalizer
     gitleaks       --ignore-
                    scripts
            \            |            /
             v           v           v
           +---------------------------+
           |  ISOLATED REVIEWER ENV    |
           |  (Docker / Minimal Env)   |
           +---------------------------+
                         |
                         v
               PINNED COUNCIL CLI
             (mode=review, no --resume)
             /           |           \
            v            v            v
         Claude        Codex       Gemini*
                         |
                         v
               STRUCTURED RESULT
             (5-field Council schema)
                         |
                         v
            NORMALIZER + TRIAGE MD
               (DECISIONS_LOG.md)
                         |
                         v
                 HUMAN APPROVAL
```

*\*Gemini is permitted only for non-confidential / externally approved material until its web-search and helper-agent permission boundaries can be hard-disabled per run.*

## 2. The Four Core Components

### 2.1 Hardened Snapshot Builder (`src/spec_guard/snapshot.py`)
- Copies only explicitly allowlisted files into a disposable snapshot directory.
- Initializes a **fresh `git init`** inside the snapshot so historical commits and deleted secrets are never exposed.
- **Hard filesystem boundary:** Explicitly rejects:
  - Symbolic links (`is_symlink`).
  - Windows junctions and reparse points (`FILE_ATTRIBUTE_REPARSE_POINT`).
  - Resolved paths escaping the approved source root.
  - Nested `.git` repositories / submodules unless explicitly approved.
  - Unapproved secret/config files (`.env*`, `*.pem`, `*.key`, `.ssh`, credentials).
- **Plan-path binding:** Verifies that the final resolved specification path (`SPEC.md`) resides **inside** the sanitized snapshot root (mitigating `runner.py`'s independent plan-path resolution).
- **Secret gate:** Runs `gitleaks detect --no-git` fail-closed before any external CLI is invoked, and computes the canonical SHA-256 `spec_hash`.

### 2.2 Isolated Execution Boundary (`docker/Dockerfile.reviewer` + `minimal_env`)
- Upstream `council/runner.py` inherits `os.environ` by default.
- Spec-Guard constructs an explicit **minimal environment** allowlist (`PATH`, `HOME` pointing to an isolated temp directory, `LANG`, and only the single provider auth variable needed when running locally) — stripping all cloud keys, SSH agent sockets, Docker sockets, and unrelated tokens.
- For production/real repos, reviewers run inside `docker/Dockerfile.reviewer` as a non-root user with the snapshot mounted read-only.
- **Canary Gate (`scripts/canary_test.py`):** Must pass 100% before any real repository is ever reviewed.

### 2.3 Three-Level Deterministic Verifier (`src/spec_guard/verifier.py`)
Never conflate dependency resolution with runtime compatibility. Verification is strictly split into three levels:

| Level | Command Example | What It Proves |
|---|---|---|
| `dependency_resolution` | `npm install --package-lock-only --ignore-scripts` / `pip check` | Compatible version constraints resolve without executing untrusted post-install scripts. |
| `environment_compatibility` | Containerized install for target OS/runtime/arch | Packages install cleanly for the target platform. |
| `runtime_verification` | Build + `pytest` / test suite in disposable sandbox | The application actually compiles and passes tests. |

### 2.4 Event-Backed Append-Only Ledger & Normalizer (`src/spec_guard/ledger.py`)
- Council's strict validator only accepts 5 finding fields: `id`, `severity`, `path`, `evidence`, `fix`.
- Spec-Guard's normalization layer maps each Council finding into a 6-field projection (`issue_id`, `category`, `severity`, `claim`, `evidence`, `status`) wrapped inside an **append-only JSONL event record** (`state.jsonl`) carrying:
  - `schema_version`, `seq`, `event_id`, `round`, `spec_hash`, `provider`, `model`, `timestamp`, `disposition`, `verification_ref`.
- Supports atomic writes and automatic recovery if a trailing line is partially written.
- Generates `DECISIONS_LOG.md` via `src/spec_guard/triage.py` for executive human review.

## 3. Three-Tier Routing & Budget Controls (`src/spec_guard/controller.py`)

| Tier | Workflow | Max External Reviewer Calls | Controls |
|---|---|---:|---|
| **T1** | Single host agent | 0 | No automatic second opinion. |
| **T2** | Single `mode=review` round | 1 | One external provider; no build/inspect loop. |
| **T3** | Blind risk pass + up to 2 stateless review rounds | 3 (4 with explicit tie-break) | Fresh sessions (no `--resume`), `--feedback` built from ledger, concurrency lock, explicit call/token cap, Google AI credit overage set to `Never` during pilot. |

## 4. Synthetic Pilot Protocol (`pilot/`)
Run first on the 3 synthetic specifications in `pilot/specs/` (2 with planted architectural/security defects, 1 clean control) and record all 8 telemetry metrics in `pilot/README.md` before authorizing any proprietary repository.
