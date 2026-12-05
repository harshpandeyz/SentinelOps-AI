# SentinelOps AI

SentinelOps AI is a local-first security operations platform. It ingests threat intelligence, scans authorized assets with standard security tools, scores the resulting findings with an explainable risk heuristic, and walks each finding through an agentic investigation workflow that ends in human-approved, independently verified remediation. A 15-scenario evaluation harness continuously checks that the whole loop behaves as documented.

## Screenshots

| Command Center | Vulnerability Intelligence |
| --- | --- |
| ![Command Center](docs/screenshots/command-center.png) | ![Vulnerability Intelligence](docs/screenshots/vulnerabilities.png) |

| Investigation timeline | Remediation Center |
| --- | --- |
| ![Investigation timeline](docs/screenshots/investigation-timeline.png) | ![Remediation Center](docs/screenshots/remediation-center.png) |

| Evaluation Center |
| --- |
| ![Evaluation Center](docs/screenshots/evaluation-center.png) |

## Core capabilities

- **Workspace-scoped console** — command center, vulnerabilities, threat intelligence, assets, security scanning, investigations, remediation, evaluation, audit, and integrations views, all served from tenant-scoped API records.
- **Threat intelligence ingestion** — adapters for NVD, CISA KEV, FIRST EPSS, OSV, and GitHub Security Advisories with source provenance and persisted sync history. Sources without credentials or data stay visibly pending instead of reporting fabricated results.
- **Authorized security scanning** — Semgrep, Trivy, OSV-Scanner, OWASP ZAP, and Gitleaks adapters with sandboxed execution, target authorization, path traversal and symlink guards, and secret redaction. ZAP runs only against an explicitly approved local lab target.
- **Explainable risk scoring** — a configurable CVSS/EPSS/KEV heuristic weighted by asset criticality, network exposure, environment, and reachability, with stored inputs and explanations. See [docs/RISK_SCORING.md](docs/RISK_SCORING.md).
- **Agentic investigation with human approval** — a persisted LangGraph workflow (enrich → scan → correlate → assess → propose → approve → verify) with allowlisted tools, PostgreSQL checkpoints, and an approval gate the requester cannot clear themselves. See [docs/AGENT_WORKFLOWS.md](docs/AGENT_WORKFLOWS.md).
- **Independent verification** — remediation is re-scanned before a ticket closes; remaining findings keep the ticket open. An evaluation harness re-executes scanners and agent tools across 15 scenarios and derives precision, recall, MTTD/MTTR, and workflow metrics from stored runs.

## Technology stack

| Layer | Choices |
| --- | --- |
| Console | React 19, TypeScript, Vite, React Router, TanStack Query, Recharts, Tailwind CSS |
| API | Fastify 5, Zod validation, cookie sessions, BullMQ queue submission, OpenAPI |
| Worker | BullMQ 5 job processors on Redis, LangGraph with PostgreSQL checkpoints |
| Data | PostgreSQL 17 + Prisma (migrations, typed client, idempotent seed), Redis 7 |
| Security | Argon2id passwords, SHA-256 session hashes, AES-256-GCM integration secrets, CSRF/origin checks, rate limiting |
| Observability | OpenTelemetry traces (API + worker), structured audit events, health/readiness endpoints |
| Delivery | pnpm workspaces, Docker Compose, multi-stage Dockerfiles, GitHub Actions checks |

## Architecture diagram

```mermaid
flowchart LR
  Browser[React console] -->|REST + session cookie| API[Fastify API]
  API --> DB[(PostgreSQL / Prisma)]
  API --> Redis[(Redis / BullMQ)]
  Redis --> Worker[BullMQ worker]
  Worker --> DB
  Worker --> Scanner[Authorized scanner processes]
  Worker --> Intel[Threat intelligence sources]
  Worker --> Agent[LangGraph agents + risk engine]
  Agent --> Approval[Human approval API]
  API --> OTel[OpenTelemetry Collector]
  Worker --> OTel
```

Module boundaries and data flow are documented in [ARCHITECTURE.md](ARCHITECTURE.md) and [docs/SYSTEM_OVERVIEW.md](docs/SYSTEM_OVERVIEW.md).

## How the system works

1. **Register and authorize** an asset (repository path, container, application, or lab URL). Scans are refused until the asset is explicitly authorized.
2. **Sync intelligence** from NVD, KEV, EPSS, OSV, or GitHub Advisories. Every record keeps provider, source URL, and fetch/ingest timestamps.
3. **Scan** the asset with an installed scanner. Findings are normalized, fingerprinted, deduplicated, and linked to vulnerability records with provenance.
4. **Score** each finding with the contextual risk engine; assessments and their inputs persist for review.
5. **Investigate** via the LangGraph workflow, which enriches, correlates, proposes an internal remediation ticket, and pauses at `AWAITING_APPROVAL`.
6. **Approve or reject** as an eligible human. Approval resumes the graph; rejection blocks the ticket. Both are audited.
7. **Verify** by re-scanning. A clean scan closes the ticket; a remaining finding reopens the loop.
8. **Evaluate** by running the 15-scenario harness, which stores expected vs. actual outcomes per run. Missing tools, credentials, or failure fixtures are recorded as skipped with reasons, never as passes.

## Installation and local setup

Requirements: Node.js `>=24.11 <27`, pnpm 10, and Docker Engine with Compose (or separately managed PostgreSQL and Redis).

```sh
cp .env.example .env
pnpm install
pnpm infra:up
pnpm db:generate
pnpm db:migrate
pnpm db:seed
pnpm dev
```

Open <http://localhost:5173>. The API listens at <http://localhost:4000> with OpenAPI at <http://localhost:4000/docs>; `/health` reports liveness and `/ready` checks PostgreSQL, Redis, and the worker heartbeat. Sign in with the demo credentials from `.env`; seeded records are synthetic and labeled in the UI.

For the containerized stack, use `docker compose up --build` (web on 18080, API on 14000). Lab targets are opt-in via the `lab` profile and bind to localhost only. Details: [docs/LOCAL_SETUP.md](docs/LOCAL_SETUP.md), [docs/TROUBLESHOOTING.md](docs/TROUBLESHOOTING.md).

## Environment variable configuration

All settings come from `.env` (see `.env.example` for the full template). The main groups:

| Group | Variables |
| --- | --- |
| Runtime | `NODE_ENV`, `API_HOST`, `API_PORT`, `WEB_ORIGIN` |
| Data | `DATABASE_URL`, `REDIS_URL` |
| Sessions and secrets | `SESSION_TTL_HOURS`, `INTEGRATION_ENCRYPTION_KEY` (64 hex chars), `DEMO_ADMIN_EMAIL`, `DEMO_ADMIN_PASSWORD` |
| Intelligence and LLM | `NVD_API_KEY`, `GITHUB_TOKEN`, `LLM_PROVIDER`, `LLM_BASE_URL`, `LLM_API_KEY`, `LLM_MODEL` |
| Scanners | `SCANNER_TIMEOUT_MS`, `SCANNER_MAX_OUTPUT_BYTES`, `SCANNER_MAX_MEMORY_MB`, `SCAN_ALLOWED_ROOTS`, `SECURITY_LAB_JUICE_SHOP_URL` |
| Workflow | `APPROVAL_TTL_HOURS`, `RISK_SCORING_CONFIG` (validated JSON weights and thresholds) |
| Compose ports | `API_HOST_PORT`, `WEB_HOST_PORT`, `POSTGRES_PORT`, `REDIS_PORT` |

With no LLM provider configured, deterministic ingestion, scanning, risk, and approval flows work normally; only natural-language analysis reports that configuration is required. Never commit `.env` or real credentials; integration secrets are encrypted at rest and write-only through the API.

## Testing and evaluation

```sh
pnpm lint          # Biome over source and scripts
pnpm typecheck     # tsc --noEmit across all workspace projects
pnpm test          # vitest suites (API, worker, web, and every package)
pnpm build         # production builds
pnpm evaluation:run  # 15-scenario harness through the worker
pnpm e2e           # Playwright lifecycle: scan, investigate, approve, verify
```

The vitest suite covers authentication and tenant isolation, scanner target safety and secret redaction, risk scoring, agent tool allowlists, database behavior, evaluation metrics, and web interactions. The evaluation harness stores per-scenario expected/actual results, skip reasons, timings, and tool traces; metrics are computed from stored runs only. The Playwright spec exercises the full lifecycle against an isolated synthetic fixture and checks every screen with axe accessibility and responsive-layout assertions. Scenario coverage and skip semantics: [evaluation/README.md](evaluation/README.md), [docs/EVALUATION_FRAMEWORK.md](docs/EVALUATION_FRAMEWORK.md).

## Repository structure

```text
apps/web        React operations console
apps/api        Fastify REST API, sessions, auth, audit, job submission
apps/worker     BullMQ processors: syncs, scans, investigations, evaluations
packages/contracts   Shared Zod API/job schemas
packages/database    Prisma schema, migrations, seed, typed client
packages/security    Password hashing, sessions, secret encryption
packages/config      Validated environment configuration
packages/shared      Shared UI/server utilities
packages/intelligence  NVD/KEV/EPSS/OSV/GHSA adapters and normalizers
packages/scanners      Scanner adapters, finding normalization, persistence
packages/risk          Contextual risk scoring engine
packages/agents        LangGraph investigation workflow and tool allowlists
packages/evaluation    Scenario harness and metric computation
security-lab      Synthetic fixtures, Semgrep rules, opt-in DAST lab
infrastructure    Compose services, Dockerfiles, telemetry config
evaluation        Scenario definitions, datasets, E2E spec
docs              Technical documentation and screenshots
```

## Security considerations

SentinelOps AI is a local development project, not a hardened production control: no independent penetration test has been performed. Run it against isolated synthetic targets only, keep `.env` local, rotate development credentials before sharing a machine, and never configure a real repository write token (GitHub access is read-only; agents cannot commit, push, merge, or deploy). Scan only registered, explicitly authorized targets under `SCAN_ALLOWED_ROOTS`, and use only the approved local DAST lab. Run `pnpm audit` and review advisories as part of regular maintenance. To report a suspected vulnerability, contact the repository maintainer privately with the affected component and reproduction steps. See [SECURITY.md](SECURITY.md) and [THREAT_MODEL.md](THREAT_MODEL.md).
