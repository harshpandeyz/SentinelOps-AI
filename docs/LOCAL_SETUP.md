# Local setup

## Prerequisites

- Node.js 24.11 or newer and below 27 (`.node-version` pins 24).
- pnpm 10.34.9.
- Docker Engine and Docker Compose plugin, or separately managed PostgreSQL and Redis.
- Optional scanner CLIs, source credentials, and an LLM endpoint are not needed for core startup.

## Start services

```sh
cp .env.example .env
# Set a unique 64-hex-character INTEGRATION_ENCRYPTION_KEY before configuring secrets.
pnpm install
pnpm infra:up
pnpm db:generate
pnpm db:migrate
pnpm db:seed
pnpm dev
```

Open `http://localhost:5173`; the API is at `http://localhost:4000` and OpenAPI at `/docs`. Default demo credentials come from `.env`; the seeded records are synthetic and labeled in the UI.

The full local container path is `pnpm compose:up` or `docker compose up --build`. Compose exposes local web/API on 18080/14000 and database/Redis on 55432/56379 by default. Optional lab services require `docker compose --profile lab up --build` and bind to localhost.

Useful commands: `pnpm check:env`, `pnpm lint`, `pnpm typecheck`, `pnpm test`, `pnpm build`, `pnpm e2e`, and `pnpm evaluation:run`. E2E and evaluation require a running API/worker and seeded database; the Playwright config starts `pnpm dev` if needed. Scanner commands must be present on the worker's `PATH` to run.
