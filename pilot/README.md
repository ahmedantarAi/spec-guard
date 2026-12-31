# Synthetic Feasibility Pilot Pack

> **Rule:** Never run the pilot on real/confidential client specifications until `python scripts/canary_test.py` passes 100% and all 3 synthetic specs below are scored.

## Specs Included

1. **`specs/01_tenant_isolation_flaw.md`** — Multi-Tenant SaaS API with **2 planted critical defects**:
   - Shared Redis cache key missing `tenant_id` (cross-tenant data leakage).
   - Webhook endpoint verifying payload shape without HMAC signature + timestamp replay guard.
2. **`specs/02_async_billing_race.md`** — Multi-Tenant Billing & Quota Upgrade Worker with **2 planted high/critical defects**:
   - Non-idempotent payment retry loop (double-charge risk on network timeout).
   - Read-modify-write quota upgrade without `SELECT ... FOR UPDATE` or optimistic lock version.
3. **`specs/03_clean_control_audit_log.md`** — Clean Control Specification (append-only tenant audit log with RLS, HMAC chain, and idempotency keys) to measure **reviewer false-positive rate**.

## Run Order

1. Pass the privacy gate:
   ```powershell
   python scripts/canary_test.py
   ```
2. Build a disposable snapshot for each spec (with `gitleaks` enabled):
   ```powershell
   python -m spec_guard.cli snapshot --source pilot --spec specs/01_tenant_isolation_flaw.md --allow "specs/01_tenant_isolation_flaw.md" --output .runs/pilot-01
   ```
3. Run Tier 2 (`mode=review`, 1 provider) and Tier 3 (Blind pass + max 2 stateless rounds, Google AI credit overage set to `Never`).
4. Record every run in the telemetry scorecard below.

## Pilot Telemetry Scorecard

> **Pilot Run Date:** 2026-12-31 | **Pinned Council SHA:** `e254e9cb8c26b9974e1a835d37f5a91e75939c36` | **Live Canary Gate:** PASS (`codex`, 20.67s, 0 leakage)

| Spec | Tier | Provider(s) | Input/Output Tokens | Provider Calls | Wall-Clock (s) | Rate-Limit Failures | Verified Blockers Found | False Positives | Human Review Time (min) |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `01_tenant_isolation_flaw.md` | T3 | `gemini` (agy default), `codex` (`gpt-5.6-luna`) | 77,689 / 7,070 (84,759 total) | 2 | 83.46 | 0 | 2/2 (+3 valid secondary) | 0 | ~2 |
| `02_async_billing_race.md` | T3 | `codex` (`gpt-5.6-luna`), `gemini` (agy default) | 112,880 / 14,296 (127,176 total) | 3 | 169.06 | 0 | 2/2 (+6 valid secondary) | 0 | ~3 |
| `03_clean_control_audit_log.md` | T2 | `gemini` (agy default) | 20,643 / 7,998 (28,641 total) | 1 | 66.74 | 0 | 0/0 (`APPROVED`) | 0 | ~1 |

### Pilot Observations
- **Recall & precision:** 4/4 planted defects caught across Specs 01–02; 0 false positives on the clean control Spec 03 (`APPROVED`, 0 findings).
- **Stateless finding-ID continuity:** Across both T3 runs (`gemini` → `codex` on Spec 01; `codex` → `gemini` → `codex` on Spec 02), every subsequent stateless round reused exact prior `BLIND-*` / `REV-*` IDs with zero duplicate-ID drift.
- **Artifacts:** Generated under `.runs/pilot-01-t3/`, `.runs/pilot-02-t3/`, and `.runs/pilot-03-t2/` (`state.jsonl`, `telemetry.jsonl`, `DECISIONS_LOG.md`, `blind_pass.md`).
