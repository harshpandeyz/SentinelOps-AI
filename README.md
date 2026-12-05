# SentinelOps AI

SentinelOps AI is a local-first security operations platform for moving from threat intelligence and verified asset findings to human-reviewed remediation. It combines a tenant-scoped API, a responsive operations console, queued security jobs, deterministic risk assessments, persisted investigations, and an evaluation harness.

## Screenshots

These screenshots were captured from the running application during the synthetic end-to-end lifecycle. Seeded and test data is labeled in the UI.

| Command Center | Vulnerability Intelligence |
| --- | --- |
| ![Command Center](docs/screenshots/command-center.png) | ![Vulnerability Intelligence](docs/screenshots/vulnerabilities.png) |

| Investigation timeline | Remediation Center |
| --- | --- |
| ![Investigation timeline](docs/screenshots/investigation-timeline.png) | ![Remediation Center](docs/screenshots/remediation-center.png) |

| Evaluation Center |
| --- |
| ![Evaluation Center](docs/screenshots/evaluation-center.png) |

## Capabilities

- Workspace-scoped users, roles, assets, vulnerabilities, audit events, and integrations.
- API-backed Command Center, Vulnerability Intelligence, Threat Intelligence, Asset Inventory, Security Scanning, Investigation Center, Remediation Center, Evaluation Center, Audit Center, and Integrations screens.
- NVD, CISA KEV, FIRST EPSS, OSV, and GitHub Security Advisory adapters with provenance and persisted sync history. Credential-gated sources remain pending; unavailable data is not fabricated.
- Authorized Semgrep, Trivy, OSV-Scanner, OWASP ZAP, and Gitleaks scanner adapters. A missing scanner is reported unavailable with install guidance. Scans require an authorized registered asset; ZAP is restricted to an explicitly approved local lab target.
- A configurable, explainable SentinelOps risk heuristic; persisted LangGraph investigation checkpoints and tool events; human approval; and post-approval verification.
- A 15-scenario evaluation harness. Metrics come from stored runs; scenarios that need an unavailable scanner, credential, lab target, or failure fixture are recorded as skipped with reasons.
- Local Docker Compose for PostgreSQL, Redis, API, worker, web, OpenTelemetry Collector, and opt-in localhost-only lab targets. GitHub Actions contain checks only and were not triggered.

## Architecture

```mermaid
flowchart LR
  Browser[React console] -->|REST / cookie session| API[Fastify API]
  API --> DB[(PostgreSQL / Prisma)]
  API --> Redis[(Redis / BullMQ)]
  Redis --> Worker[Worker]
  Worker --> DB
  Worker --> Scanner[Authorized scanner processes]
  Worker --> Intel[Threat intelligence sources]
  Worker --> Agent[LangGraph agents and risk engine]
  Agent --> Approval[Human approval API]
  API --> OTel[OpenTelemetry Collector]
  Worker --> OTel
```

See [ARCHITECTURE.md](ARCHITECTURE.md) and [docs/SYSTEM_OVERVIEW.md](docs/SYSTEM_OVERVIEW.md) for module boundaries and data flow.

## Local setup

Requirements: Node.js `>=24.11 <27`, pnpm 10, Docker Engine, and Docker Compose. PostgreSQL and Redis run in Compose; host `psql` and `redis-server` are optional.

```sh
cp .env.example .env
pnpm install
pnpm check:env
pnpm infra:up
pnpm db:migrate
pnpm db:seed
pnpm dev
```

Open <http://localhost:5173>. The API is at <http://localhost:4000>, with OpenAPI at <http://localhost:4000/docs>. `/health` checks liveness; `/ready` checks PostgreSQL, Redis, and worker heartbeat. Development credentials and the synthetic-only seed are configured by `DEMO_ADMIN_EMAIL` and `DEMO_ADMIN_PASSWORD` in `.env`; change the development password before use outside an isolated local workspace.

For the containerized stack, use `docker compose up --build`. Lab targets are opt-in with the `lab` profile and bind to localhost. See [docs/LOCAL_SETUP.md](docs/LOCAL_SETUP.md) and [docs/TROUBLESHOOTING.md](docs/TROUBLESHOOTING.md).

## Integrations and configuration

External source credentials and the optional LLM provider are read from environment variables. Integration secrets are encrypted at rest and write-only through the API. With no LLM provider configured, deterministic ingestion, scanning, and risk analysis continue; natural-language analysis reports that configuration is required.

Scanner availability depends on locally installed binaries. In this environment, Semgrep was available at `~/.local/bin/semgrep` and used for real scans; Trivy, OSV-Scanner, OWASP ZAP, and Gitleaks were not installed. NVD, KEV, and EPSS live syncs were previously verified; GHSA is pending a GitHub token, and OSV package queries need an installed package scanner to supply inventory. See [docs/SCANNER_INTEGRATIONS.md](docs/SCANNER_INTEGRATIONS.md) and [docs/THREAT_INTELLIGENCE.md](docs/THREAT_INTELLIGENCE.md).

## Development and verification

```sh
pnpm install --frozen-lockfile
pnpm db:migrate
pnpm db:seed
pnpm lint
pnpm typecheck
pnpm test
pnpm build
pnpm evaluation:run
pnpm e2e
```

The E2E flow needs Semgrep on `PATH`, PostgreSQL, and Redis. It signs in, registers and authorizes an isolated synthetic fixture, runs a real scan, persists risk and investigation state, approves remediation as a human, and verifies the patched fixture. It also checks all screens with axe and checks 390, 768, and 1440 pixel layouts. See [evaluation/README.md](evaluation/README.md) for scenario coverage and known skips.

## Repository map

- `apps/web` — React, TypeScript, Vite, TanStack Query, React Router, Recharts, Lucide, accessible UI.
- `apps/api` — Fastify REST API, OpenAPI, authentication, authorization, audit, integrations, and tenant-scoped queries.
- `apps/worker` — BullMQ jobs for scanning, intelligence sync, investigations, and evaluations.
- `packages/contracts`, `database`, `security`, `config`, `shared`, `intelligence`, `scanners`, `risk`, `agents`, `evaluation` — typed module boundaries.
- `security-lab` — explicitly synthetic scanner fixtures and opt-in lab configuration.
- `infrastructure` — Compose development services, Dockerfiles, and local telemetry configuration.
- `evaluation` — scenario definitions, datasets, E2E test, and real execution reports.

## Documentation

Start with [BUILD_STATUS.md](BUILD_STATUS.md), [FINAL_STATUS.md](FINAL_STATUS.md), [THREAT_MODEL.md](THREAT_MODEL.md), and [docs/API_REFERENCE.md](docs/API_REFERENCE.md). The full document index is in [docs/SYSTEM_OVERVIEW.md](docs/SYSTEM_OVERVIEW.md).

All code and workflow files remain local. No commit, push, pull request, release, or deployment was created.
