# System overview

SentinelOps provides a workspace-scoped security console backed by a Fastify API, Prisma/PostgreSQL, Redis queues, and a TypeScript worker. The API owns authentication, authorization, persistence, audit events, and queue submission. The worker runs bounded scanner and intelligence adapters, deterministic contextual risk, persisted LangGraph workflows, remediation verification, and evaluation jobs.

The user interface reads stored API records. Missing intelligence, scanner tools, agent activity, and metrics are presented as unavailable, empty, or no data. Seed rows are labeled `synthetic-demo`; fixture scans and evaluation runs carry explicit fixture/evaluation provenance.

See [ARCHITECTURE.md](../ARCHITECTURE.md), [API_REFERENCE.md](API_REFERENCE.md), and [DATABASE_SCHEMA.md](DATABASE_SCHEMA.md).
