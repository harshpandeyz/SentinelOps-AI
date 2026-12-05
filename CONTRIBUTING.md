# Contributing

## Local setup

Use Node.js 24.11 or newer below 27, pnpm 10, and Docker Compose for PostgreSQL and Redis. Follow [docs/LOCAL_SETUP.md](docs/LOCAL_SETUP.md).

## Changes

- Keep tenant-owned data workspace-scoped and add migrations for schema changes.
- Validate API, job, and external inputs with shared Zod schemas.
- Keep process execution argument-array based and validate every scan target against asset authorization.
- Preserve source provenance and environment labels; never turn missing data into fabricated values.
- Require human approval for external or high-impact remediation. Agents cannot approve.
- Do not add controls that have no working behavior.
- Add tests for changed behavior and run lint, typecheck, tests, and build.

## Generated data and fixtures

Use synthetic labels and inert fake secrets. Do not put customer code, real credentials, or unreviewed downloads in `security-lab/` or `evaluation/`.

## Git and delivery

This local build was requested to remain uncommitted and unpushed. Do not trigger deployment workflows. CI files are verification-only and contain no deployment jobs.
