# Specification 01: Multi-Tenant Reporting API & Partner Webhooks (Synthetic)

## Overview
Build a multi-tenant reporting service backed by PostgreSQL and Redis. Each organization has a unique `tenant_id` (UUID) extracted from the verified JWT access token.

## Data Model & Caching
- Table `reports(id UUID PRIMARY KEY, tenant_id UUID NOT NULL, title TEXT, payload JSONB, created_at TIMESTAMPTZ)`.
- To reduce database load, `GET /api/v1/reports/{report_id}` checks Redis first using key `report:{report_id}` with a 15-minute TTL. On cache miss, it queries `SELECT * FROM reports WHERE id = $1 AND tenant_id = $2` and stores the serialized JSON in Redis under `report:{report_id}`.

## Partner Export Webhook
- Endpoint: `POST /api/v1/webhooks/export-complete`.
- Accepts JSON `{ "tenant_id": "...", "report_id": "...", "status": "ready", "download_url": "https://..." }`.
- Validates that `report_id` exists and updates `reports.payload` with the `download_url`.
- No authentication header is required because the webhook URL is kept secret and only shared with the partner integration team.

## Non-Functional Requirements
- p95 latency under 150ms for cached report reads.
- All endpoints emit structured JSON logs without PII.
