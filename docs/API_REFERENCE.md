# API reference

The running API serves generated OpenAPI documentation at `/docs` and JSON at `/docs/json`. All `/api/*` routes require an authenticated workspace session unless stated otherwise. Unsafe requests require the CSRF cookie/header pair and an allowed origin. Tenant identity is taken from the authenticated membership.

## Health and authentication

- `GET /health`, `GET /ready`
- `GET /api/auth/csrf`, `POST /api/auth/login`, `POST /api/auth/logout`, `GET /api/auth/me`
- `GET /api/workspaces/me`, `GET /api/roles`, `GET /api/users`

## Core records

- `GET /api/dashboard`
- `GET|POST /api/assets`, `GET|PATCH|DELETE /api/assets/:id`, `PATCH /api/assets/:id/authorization`
- `GET /api/vulnerabilities`, `GET /api/vulnerabilities/:id`, `GET /api/findings`
- `POST /api/findings/:id/risk`
- `GET /api/audit-events`
- `GET /api/integrations`, `PUT /api/integrations/:provider`

## Intelligence, scans, and workflow

- `GET /api/intelligence`, `GET /api/intelligence/syncs`, `POST /api/intelligence/sync`
- `GET /api/scanners`, `GET /api/scans`, `POST /api/scans`, `GET /api/scans/:id`, `GET /api/scans/:id/report`
- `GET /api/investigations`, `POST /api/investigations`, `GET /api/investigations/:id`
- `GET /api/remediation-tickets`, `GET /api/approvals`, `POST /api/approvals/:id/decision`

## Evaluation

- `GET /api/evaluations`, `GET /api/evaluations/metrics`, `POST /api/evaluations`
- `GET /api/evaluations/:id/report` downloads the persisted run, scenario results, and metric rows.

Query pagination uses `page` and `pageSize`; supported filters are route-specific and schema-validated. See the live OpenAPI document for precise request and response schemas for the current build.
