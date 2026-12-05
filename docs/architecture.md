# Foundation architecture

## Request path

The React application uses the same-origin Vite proxy to call the Fastify REST API. Fastify derives the active workspace from a server-side session and membership; client-supplied workspace IDs are not accepted on tenant-owned routes. Prisma queries for assets, vulnerabilities, findings, integrations, and audit events include that workspace ID.

## Identity and security

- Passwords use Argon2id.
- Sessions use random opaque tokens in `HttpOnly`, `SameSite=Strict` cookies. Only a SHA-256 token hash is stored in PostgreSQL.
- Unsafe requests require a same-origin check and a CSRF token cookie/header pair.
- Admin, analyst, viewer, and non-human agent roles are stored in the database. Agent role cannot approve.
- Integration secrets are AES-256-GCM encrypted at rest using `INTEGRATION_ENCRYPTION_KEY`. API responses expose only `hasSecret`; sensitive keys are rejected from ordinary integration config.
- Every state-changing user action and authentication event writes a workspace-scoped audit event with timestamp and actor.

## Data provenance

The development seed uses only generated demonstration records. It tags them with `source=synthetic-demo` and `environment=demo`; synthetic identifiers and scores do not represent real vulnerabilities or security findings. External intelligence, scanners, and LLM providers are not configured or queried by this foundation.

## Services

`apps/api` serves OpenAPI at `/docs` and checks PostgreSQL plus Redis at `/ready`. Worker status remains `unknown`; the worker package is an idle BullMQ boundary until prompt 2 adds jobs. PostgreSQL and Redis can be started locally through `infrastructure/compose.yaml`.
