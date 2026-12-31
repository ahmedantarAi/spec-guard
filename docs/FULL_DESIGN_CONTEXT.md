# Full Design Context & Multi-Model Audit History (v1 → v2 → v3)

> **Purpose:** This document captures the complete reasoning, upstream code findings, security audits, cost critiques, and contested tradeoffs from our planning sessions (Gemini + Claude + ChatGPT Round 2 adversarial audit) so that Antigravity has full context—not just a summary—before evaluating feasibility or writing code.

---

## 1. Original Goal & Problem Statement

We want to build a lightweight, local-first **Multi-Model Specification & Plan Review Orchestrator** (`spec-guard`) designed to operate reliably for an individual engineer or a ~5-engineer team using existing subscription CLIs (**Claude Code**, **OpenAI Codex**, and **Google Antigravity / Gemini**).

The core problems we are trying to solve:
1. **Conversational rollover & sycophancy:** Multi-turn debates in a single chat session drift, lose track of prior decisions, or converge on polite agreement instead of evidence-backed verification.
2. **Privacy & secret leakage:** Letting external CLI agents inspect a local repo risks exposing `.env` files, git history, host environment variables (`os.environ`), SSH keys, or files reachable via symlinks/junctions.
3. **False determinism:** Claiming a plan is "verified" based on model consensus or shallow commands (like `npm install --package-lock-only`) without real runtime proof.
4. **Runaway subscription burn:** Launching unbounded multi-agent loops across a 5-engineer team can silently drain shared quotas or trigger unexpected credit overages.

---

## 2. Strategic Decision: External Wrapper vs. Forking `chaseai-yt/council`

### Verdict: **EXTERNAL_WRAPPER (No Fork for v1)**
We audited the actual `chaseai-yt/council` repository (`README.md`, `VALIDATION.md`, `skills/council/scripts/runner.py`, `ask.py`, `seats/codex.md`, `seats/gemini.md`).

**What Council already provides:**
- Four modes: `Ask`, `Back and forth`, `Hand-off`, and `Loop`.
- Separation of free-form delegation (`ask.py`) from plan-bound execution (`runner.py`).
- Provider-specific permission handling, structured plan reviews, hash-bound approvals, review artifacts, model/effort overrides, and a local review log viewer.

**Why NOT fork for v1:**
- `runner.py` and `ask.py` are substantial scripts handling provider authentication, subprocess management, permission flags, output validation, and session handling.
- Forking them creates immediate maintenance drag and makes us responsible for reconciling upstream security fixes.
- Instead, **pin `chaseai-yt/council` to an exact Git commit SHA** (never `main`), invoke it strictly through its documented CLI interface, and maintain contract tests against that pinned commit.

**When a fork would become justified (future trigger only):**
- Only if a verified requirement genuinely cannot be solved externally (e.g., a new provider permission boundary, mandatory internal schema change, new provider integration, or an unavailable execution lifecycle hook).

---

## 3. Code-Level Findings from Upstream `chaseai-yt/council`

These exact implementation details were found by inspecting Council's actual codebase and drove the v3 hardening requirements:

1. **Subprocess `os.environ` inheritance (`runner.py`):**
   ```python
   env={**(child_env or os.environ), "COUNCIL_GUEST": "1", "JURY_GUEST": "1"}
   ```
   - Guest CLI processes inherit the host orchestrator's environment variables by default.
   - Codex's read-only reviewer still has shell access for read operations. A prompt-injection payload inside an allowed repo file could instruct Codex to inspect `os.environ` and exfiltrate host keys even if `.env` was never copied into the snapshot.

2. **Provider-specific egress & helper-agent limitations (`seats/gemini.md`, `seats/codex.md`):**
   - Gemini's web search and research helpers remain available during read-only reviews.
   - Antigravity plugin hooks cannot be disabled per run.
   - Codex retains built-in web search during read-only reviews.
   - **Consequence:** A sanitized snapshot still contains proprietary business logic (`gitleaks` only catches secrets, not IP). **Gemini is blocked for confidential specs** under its currently documented permission model.

3. **Independent `--plan` path resolution (`runner.py`):**
   - Council resolves the plan path independently of the repository path. Its hash check verifies that the approved plan did not change, **not** that the plan resides inside the sanitized snapshot directory.
   - **Consequence:** The external wrapper must verify that the final resolved `SPEC.md` path is strictly inside the sanitized snapshot root.

4. **Strict 5-field finding validator (`runner.py`):**
   - Council's validator enforces an exact field set: `id`, `severity`, `path`, `evidence`, `fix`.
   - It rejects extra fields like `category` or `claim`.
   - **Consequence:** Spec-Guard must run an **external normalization layer** that accepts Council's 5 fields and projects them into Spec-Guard's 6-field finding + event metadata in `state.jsonl`.

5. **Loop semantics (`README.md`):**
   - Council's `MAX_FIX_ROUNDS=2` controls **build-fix** attempts, and `MAX_INSPECTION_ROUNDS=2` controls **code inspection**—neither is an extra plan-review allowance.
   - Native `Loop` resumes the same reviewer session between rounds (`--resume`).
   - **Consequence:** For architectural/spec review, our wrapper must run `mode=review` (not full build+inspect) and invoke fresh stateless `runner.py review` rounds **without `--resume`**, passing current state through `--feedback`.

6. **Platform validation gap (`VALIDATION.md`):**
   - Council's live CLI verification was performed primarily on **Windows**; macOS and Linux coverage was mostly via simulated CLI tests.
   - **Consequence:** Good enough for a Windows prototype, but we must test real provider auth, subprocess termination, permissions, and isolation on every target platform (especially Windows host vs. Linux Docker container).

---

## 4. The Four Mandatory v3 Architectural Requirements

### A. Privacy Wall & Execution Boundary
- Build a disposable snapshot containing only explicitly allowlisted files inside a fresh `git init` repo (no git history).
- Explicitly reject:
  - POSIX symlinks.
  - Windows junctions and reparse points (`FILE_ATTRIBUTE_REPARSE_POINT`).
  - Resolved paths escaping the approved source root.
  - Nested `.git` repositories / submodules unless explicitly approved.
  - Unapproved secret/config files (`.env*`, `*.pem`, `*.key`, `.ssh`, credentials).
- Run `gitleaks detect --no-git` fail-closed.
- Execute reviewers in an isolated container or minimal-env identity:
  - Explicit minimal environment (never wholesale `os.environ`).
  - Isolated `$HOME` and CLI authentication.
  - No SSH agent, Docker socket, cloud credentials, or unrelated OAuth tokens.
  - Strictly controlled outbound access.
- **Canary Gate:** Must pass `scripts/canary_test.py` before any non-synthetic repo is ever touched.

### B. Three-Level Deterministic Verifier
Never treat dependency resolution as proof of runtime correctness. Split verification into:
1. **Dependency resolution:** Proves compatible version constraints resolve. Must explicitly pass `--ignore-scripts` for `npm` (disabled by default in npm).
2. **Environment compatibility:** Proves dependencies install for the target OS, runtime, and architecture.
3. **Runtime verification:** Proves the application builds and passes relevant tests inside a disposable sandbox with no production credentials.

### C. Event-Backed Append-Only State Ledger (`state.jsonl`)
- Keep JSONL for v1 (SQLite is unnecessary overhead right now).
- Do **not** store 6 mutable fields as the authoritative history. Wrap the 6-field projection (`issue_id`, `category`, `severity`, `claim`, `evidence`, `status`) inside an **append-only event record** with:
  - `schema_version`, `seq`, `event_id`, `round`, `spec_hash`, `provider`, `model`, `timestamp`, `disposition`, `verification_ref`, `note`.
- Enforce atomic file writes and automatic recovery if the final line is partially written after a crash.
- Every stateless round must be 100% reproducible from artifacts alone (current `spec_hash`, all unresolved findings, relevant resolved findings, prior human decisions, and verification evidence).

### D. Three-Tier Routing & Subscription Economics Guardrails
One CLI invocation is **not** a fixed unit of subscription cost:
- **OpenAI Codex:** Variable consumption by model/task; some plans share usage between ChatGPT and Codex.
- **Claude Code:** Non-interactive `claude -p` sessions do not get the same automatic usage-limit pause behavior as interactive terminal sessions.
- **Google Antigravity:** Baseline quotas + separate AI-credit overage; reported usage counts the main agent only, not helper agents.

**Approved Routing Policy:**
| Tier | Routing | Max External Calls | Hard Controls |
|---|---|---:|---|
| **T1** | Single host agent | 0 | No automatic second opinion. |
| **T2** | Council Ask or 1 `mode=review` round | 1 | One external provider; no build/inspect. |
| **T3** | Blind Risk Pass + max 2 stateless review rounds | 3 (4 w/ budgeted tie-break) | Total per-task token/quota cap, concurrency lock, Google AI credit overage set to `Never` during pilot. |

---

## 5. Contested Tradeoffs (Explicitly Open for Engineering Scrutiny)

1. **Stateless rounds vs. session continuity:** Reproducible and drift-free, but re-sending the spec + findings every round increases input token consumption.
2. **Event-backed JSONL vs. SQLite:** Simpler for sequential v1, but may hit limits if multi-engineer concurrency grows.
3. **`research=none` default for high-risk specs:** Disputed — external API behavior, runtime versions, CVEs, and cloud limits cannot always be verified from local code alone; the verifier/evidence policy (not the model itself) should gate targeted web/doc lookups.
4. **Windows Host vs. Linux Docker Auth:** Running Council inside Docker gives strong isolation, *but* passing subscription CLI authentication (Claude Code / Codex OAuth sessions) into a disposable Linux container on Windows without leaking host `$HOME` is a real operational challenge that needs a concrete, tested design.
5. **Blind Risk Pass:** Must remain separate (Model B independently analyzes raw requirements before reviewing Model A's spec) rather than collapsing into a simple two-model chat.

---

## 6. Pilot Scope & Success Criteria

- **Milestone:** Demonstrate that the wrapper can run two independent stateless reviews on **synthetic specs only** without leaking anything outside the approved snapshot, preserve every decision across fresh sessions, and catch known planted architectural/security flaws.
- **Synthetic Pilot Pack (`pilot/specs/`):**
  - `01_tenant_isolation_flaw.md` (2 planted critical flaws: missing `tenant_id` in Redis cache key + unauthenticated webhook).
  - `02_async_billing_race.md` (2 planted flaws: non-idempotent charge retry + missing DB transaction lock on quota upgrade).
  - `03_clean_control_audit_log.md` (clean control to measure false-positive rate).
- **8 Mandatory Pilot Telemetry Metrics:** Total input/output tokens, per-provider usage (before/after account consumption + CLI telemetry), provider call count, wall-clock time, rate-limit failures, verified blockers discovered, false positives, and human review time. (Do **not** invent a fake dollar-per-task figure by dividing subscription price by assumed messages.)
