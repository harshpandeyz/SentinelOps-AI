# Architecture

SentinelOps is a local-first monorepo with a browser console, a Fastify API, one BullMQ worker, and shared TypeScript packages. PostgreSQL stores workspace-scoped records and LangGraph checkpoints; Redis backs queues and worker heartbeat.

```mermaid
flowchart LR
  Browser[React console] -->|same-origin REST + session cookie| API[Fastify API]
  API --> DB[(PostgreSQL / Prisma)]
  API --> Redis[(Redis / BullMQ)]
  Redis --> Worker[BullMQ worker]
  Worker --> DB
  Worker --> Scanner[Allowlisted scanner processes]
  Worker --> Sources[Validated intelligence APIs]
  Worker --> OTel[OTel Collector]
  API --> OTel
  DB --> Checkpoints[LangGraph PostgreSQL checkpoints]
```

## Modules

- `apps/web`: React, TypeScript, Vite, React Router, TanStack Query, Recharts, Lucide, Tailwind, and local accessible UI components.
- `apps/api`: Fastify REST, cookie sessions, CSRF/origin checks, role checks, OpenAPI, request IDs, rate limits, audit events, and job enqueueing.
- `apps/worker`: BullMQ jobs for intelligence syncs, scans, investigations, remediation verification, and evaluation runs.
- `packages/contracts`: shared Zod request/job schemas.
- `packages/database`: Prisma schema, migrations, connection, and synthetic demo seed.
- `packages/scanners`, `packages/intelligence`, `packages/agents`, `packages/risk`: bounded operational adapters and deterministic workflow logic.
- `packages/security`, `packages/config`, `packages/shared`, `packages/evaluation`: security helpers, validated environment config, shared utilities, and stored evaluation harness.

Every tenant-owned API read and write derives `workspaceId` from the authenticated membership. External payloads and scanner output are validated and persisted as data; they are never treated as instructions. Scanner processes use argument arrays, bounded output/time/memory, and validated authorized targets.

## Operational boundaries

The UI connects to the API through Vite in development and Nginx in Compose. The worker is reported ready only when a Redis heartbeat exists. `/health` reports API liveness; `/ready` checks database and Redis availability. OpenTelemetry exporters start only when an OTLP endpoint is configured. The local collector writes spans to its debug exporter; no remote exporter is configured by default.
