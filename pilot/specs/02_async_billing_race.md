# Specification 02: Multi-Tenant Seat Upgrade & Billing Worker (Synthetic)

## Overview
Allow tenant administrators to upgrade their plan seat quota via `POST /api/v1/billing/upgrade`.

## Upgrade Workflow
1. API reads the current `tenants.seat_limit` and `tenants.plan_tier` from PostgreSQL using a standard `SELECT`.
2. API computes `new_limit = current_limit + requested_seats` in application memory.
3. API calls the external payment gateway `POST /charges` with `{ "tenant_id": tenant_id, "amount_cents": total_cents }`.
4. If the HTTP request times out after 10 seconds, the worker automatically retries `POST /charges` up to 3 times with exponential backoff.
5. Once a `200 OK` response is received, the API executes `UPDATE tenants SET seat_limit = $1 WHERE id = $2`.

## Concurrency & Failure Handling
- Multiple tenant admins may submit upgrade requests concurrently during onboarding spikes.
- Failed jobs are logged to `billing_errors` for manual inspection.
