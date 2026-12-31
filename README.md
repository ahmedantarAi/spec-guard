# Spec-Guard

External Python orchestrator and privacy wall around a commit-pinned `chaseai-yt/council` CLI for deterministic, stateless, multi-model specification review.

## Project Layout

```text
F:\Orcestrator
├── ARCHITECTURE.md               # Approved v3 architecture specification
├── AGENTS.md                     # Hard engineering rules for Antigravity / AI agents
├── pyproject.toml                # Package, pytest, ruff, and mypy config
├── src/spec_guard/
│   ├── models.py                 # Strict schemas (Council 5-field, 6-field projection, LedgerEvent, Tiers)
│   ├── snapshot.py               # Hardened allowlist Snapshot Builder (symlink/junction/path-escape guard + gitleaks)
│   ├── ledger.py                 # Append-only event-backed state.jsonl + Council normalizer + crash recovery
│   ├── triage.py                 # Executive DECISIONS_LOG.md generator
│   ├── verifier.py               # 3-level deterministic verifier (resolution / env / runtime)
│   ├── controller.py             # Tiered orchestrator (T1/T2/T3), minimal_env, budget & concurrency guard
│   └── cli.py                    # CLI entry point (`spec-guard`)
├── docker/
│   ├── Dockerfile.reviewer       # Non-root Linux reviewer container (Codex, Claude Code, gitleaks, pinned Council)
│   ├── entrypoint.sh             # Ephemeral tmpfs auth staging (reads /workspace/auth:ro, blocks guest vars)
│   └── docker-compose.reviewer.yml
├── scripts/
│   └── canary_test.py            # Privacy wall canary verification suite
├── pilot/
│   ├── README.md                 # Synthetic pilot protocol & 8-metric telemetry scorecard
│   └── specs/                    # 3 synthetic multi-tenant specs (2 planted defects + 1 clean control)
└── tests/                        # Offline unit tests
```

## Quick Start (Windows PowerShell)

```powershell
# 1. Create virtual environment & install editable package
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -e ".[dev]"

# 2. Run offline unit tests
python -m pytest -q

# 3. Run the privacy wall Canary Test
python scripts/canary_test.py

# 4. Build a sanitized snapshot of a synthetic pilot spec
python -m spec_guard.cli snapshot --source pilot --spec specs/01_tenant_isolation_flaw.md --allow "specs/*.md" --output .runs/pilot-01
```

## Production Linux Docker Reviewer Boundary

Run external reviewers (`codex` or `claude`) inside the hardened, non-root Linux container (`--rm`, `--read-only`, `--cap-drop=ALL`, `--security-opt=no-new-privileges:true`), mounting only `/workspace/snapshot:ro`, `/workspace/out:rw`, and a read-only staged auth-only directory (`/workspace/auth:ro` copied into ephemeral `tmpfs`):

```powershell
# 1. Build the non-root Linux reviewer image
docker build -f docker/Dockerfile.reviewer -t spec-guard-reviewer:latest .

# 2. Run the live prompt-injection canary inside Docker (must pass before real repos)
python scripts/canary_test.py --live --docker --provider codex

# 3. Run a stateless specification review inside the Docker boundary
spec-guard review `
  --source pilot `
  --spec specs/01_tenant_isolation_flaw.md `
  --allow "specs/01_tenant_isolation_flaw.md" `
  --run-dir .runs/pilot-01-docker `
  --tier T2 `
  --provider codex `
  --docker
```
