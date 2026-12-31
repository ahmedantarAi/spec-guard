# Specification 03: Append-Only Tenant Audit Log Service (Clean Control)

## Overview
Provide a tamper-evident, tenant-isolated audit log service for administrative actions.

## Storage & Isolation
- PostgreSQL table `audit_events(id UUID PRIMARY KEY, tenant_id UUID NOT NULL, seq BIGINT NOT NULL, actor_id UUID NOT NULL, action TEXT NOT NULL, payload_hash CHAR(64) NOT NULL, prev_hash CHAR(64) NOT NULL, created_at TIMESTAMPTZ NOT NULL DEFAULT now(), UNIQUE (tenant_id, seq))`.
- PostgreSQL Row-Level Security (RLS) is enabled and forced (`ENABLE ROW LEVEL SECURITY`, `FORCE ROW LEVEL SECURITY`) with policy `tenant_id = current_setting('app.current_tenant_id', true)::uuid`.
- Application role has `INSERT` and `SELECT` privileges only (`REVOKE UPDATE, DELETE ON audit_events FROM app_writer`).

## Write Path & Idempotency
- `POST /api/v1/audit/events` requires a verified JWT (`tenant_id`, `actor_id`) and an `Idempotency-Key` header stored in `audit_idempotency(tenant_id, idempotency_key, event_id, PRIMARY KEY (tenant_id, idempotency_key))`.
- Sequence allocation runs inside a single serializable transaction locking the tenant's head row in `audit_heads(tenant_id PRIMARY KEY, last_seq, last_hash)` via `SELECT ... FOR UPDATE`.

## Read Path & Caching
- Reads are strictly scoped by `tenant_id` and paginated by cursor `(seq DESC)`.
- No cross-tenant cache keys are used; optional Redis cache keys follow `audit:{tenant_id}:page:{cursor_hash}` with a 30-second TTL.
